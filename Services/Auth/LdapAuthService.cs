using System.Collections.Concurrent;
using System.DirectoryServices.Protocols;
using System.Net;
using Microsoft.EntityFrameworkCore;
using OpensshUI.Data;
using OpensshUI.Models;
using OpensshUI.Services.Localization;
using OpensshUI.Services.Security;

namespace OpensshUI.Services.Auth;

internal sealed record LdapSearchEntry(
    string DistinguishedName,
    IReadOnlyDictionary<string, List<string>> Attributes);

internal interface ILdapConnectionAdapter : IDisposable
{
    void Bind();
    void Bind(NetworkCredential credential);
    List<LdapSearchEntry> Search(string baseDn, string filter, SearchScope scope, int sizeLimit, params string[] attributes);
}

internal sealed class SystemLdapConnectionAdapter : ILdapConnectionAdapter
{
    private readonly LdapConnection _connection;

    public SystemLdapConnectionAdapter(LdapConnection connection)
    {
        _connection = connection;
    }

    public void Bind() => _connection.Bind();
    public void Bind(NetworkCredential credential) => _connection.Bind(credential);

    public List<LdapSearchEntry> Search(string baseDn, string filter, SearchScope scope, int sizeLimit, params string[] attributes)
    {
        var req = new SearchRequest(baseDn, filter, scope, attributes) { SizeLimit = sizeLimit };
        var resp = (SearchResponse)_connection.SendRequest(req);
        var entries = new List<LdapSearchEntry>();
        foreach (SearchResultEntry entry in resp.Entries)
        {
            var attrs = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (string attrName in attributes)
            {
                var list = new List<string>();
                var attr = entry.Attributes[attrName];
                if (attr != null)
                {
                    for (int i = 0; i < attr.Count; i++)
                    {
                        var val = attr[i]?.ToString();
                        if (val != null) list.Add(val);
                    }
                }
                attrs[attrName] = list;
            }
            entries.Add(new LdapSearchEntry(entry.DistinguishedName ?? string.Empty, attrs));
        }
        return entries;
    }

    public void Dispose() => _connection.Dispose();
}

public class LdapAuthService : ILdapAuthService
{
    private const int MaxFailedAttempts = 5;
    private const int MaxTrackedLoginUsers = 1000;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);
    private static readonly ConcurrentDictionary<string, (int FailedCount, DateTime? LockoutUntilUtc, DateTime LastAttemptUtc)> LoginAttempts = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object _loginAttemptsPruneLock = new();

    private readonly IDbContextFactory<AppDbContext> _dbFactory;
    private readonly IProtectionService _protectionService;
    private readonly ILogger<LdapAuthService> _logger;
    private readonly ILocalizationService? _localizer;
    private readonly Func<LdapConfig, ILdapConnectionAdapter>? _connectionFactory;
    private readonly Func<string, int, bool>? _tcpReachabilityProbe;

    private string Lang => _localizer?.CurrentLanguage ?? AppStrings.DefaultLanguage;

    public LdapAuthService(
        IDbContextFactory<AppDbContext> dbFactory,
        IProtectionService protectionService,
        ILogger<LdapAuthService> logger,
        ILocalizationService? localizer = null)
        : this(dbFactory, protectionService, logger, localizer, null, null)
    {
    }

    internal LdapAuthService(
        IDbContextFactory<AppDbContext> dbFactory,
        IProtectionService protectionService,
        ILogger<LdapAuthService> logger,
        ILocalizationService? localizer,
        Func<LdapConfig, ILdapConnectionAdapter>? connectionFactory,
        Func<string, int, bool>? tcpReachabilityProbe = null)
    {
        _dbFactory = dbFactory;
        _protectionService = protectionService;
        _logger = logger;
        _localizer = localizer;
        _connectionFactory = connectionFactory;
        _tcpReachabilityProbe = tcpReachabilityProbe;
    }

    private static string NormalizeRateLimitKey(string username)
    {
        var canonical = SecurityValidator.ExtractCanonicalUsername(username);
        return string.IsNullOrWhiteSpace(canonical) ? username.Trim() : canonical;
    }

    public static void ResetLockoutForUser(string username)
    {
        if (!string.IsNullOrWhiteSpace(username))
        {
            var key = NormalizeRateLimitKey(username);
            LoginAttempts.TryRemove(key, out _);
            LoginAttempts.TryRemove(username.Trim(), out _);
        }
    }

    public static int GetTrackedAttemptCount() => LoginAttempts.Count;

    public static void ClearAllLoginAttempts() => LoginAttempts.Clear();

    public static void RecordFailedAttemptForTesting(string username, DateTime? simulatedTimeUtc = null)
    {
        RecordFailedAttemptCore(NormalizeRateLimitKey(username), simulatedTimeUtc ?? DateTime.UtcNow);
    }

    private string? UnprotectOrFallback(string? value)
    {
        if (string.IsNullOrEmpty(value)) return value;
        return _protectionService.Unprotect(value) ?? value;
    }

    public async Task<LdapConfig> GetConfigAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        var config = await db.LdapConfigs.OrderBy(c => c.Id).FirstOrDefaultAsync();
        if (config == null)
        {
            config = new LdapConfig
            {
                Id = 1,
                Server = "127.0.0.1",
                Port = 389,
                UseSsl = false,
                TrustSslCertificates = false,
                Domain = "corp.local",
                BaseDn = "DC=corp,DC=local",
                AdminGroup = "SFTP-Admins",
                FallbackAdminUsername = "admin",
                FallbackAdminPasswordHash = PasswordHasher.HashPassword("Admin@123456") // default fallback
            };
            db.LdapConfigs.Add(config);
            await db.SaveChangesAsync();
        }
        else if (!string.IsNullOrEmpty(config.EncryptedBindDn))
        {
            config.EncryptedBindDn = UnprotectOrFallback(config.EncryptedBindDn);
        }
        return config;
    }

    public async Task SaveConfigAsync(LdapConfig config, string? newBindPassword = null, string? newFallbackAdminPassword = null)
    {
        if (!string.IsNullOrEmpty(newFallbackAdminPassword) && newFallbackAdminPassword.Length < 8)
        {
            throw new ArgumentException("Fallback administrator password must be at least 8 characters long.");
        }

        config.Server = SecurityValidator.SanitizeSingleLine(config.Server);
        config.Domain = SecurityValidator.SanitizeSingleLine(config.Domain);
        config.BaseDn = SecurityValidator.SanitizeSingleLine(config.BaseDn);
        config.AdminGroup = SecurityValidator.SanitizeSingleLine(config.AdminGroup);
        var cleanFallbackUser = SecurityValidator.ExtractCanonicalUsername(SecurityValidator.SanitizeSingleLine(config.FallbackAdminUsername));
        config.FallbackAdminUsername = string.IsNullOrWhiteSpace(cleanFallbackUser) ? "admin" : cleanFallbackUser;
        if (!SecurityValidator.IsValidAdminUsername(config.FallbackAdminUsername))
        {
            throw new ArgumentException("Fallback administrator username must be 3-50 characters and contain only letters, digits, '_', '-', or '.'.");
        }

        if (config.IsLdapEnabled)
        {
            var (isValidHost, hostErr) = SecurityValidator.ValidateLdapHost(config.Server, config.Port);
            if (!isValidHost)
            {
                throw new ArgumentException($"Invalid LDAP server configuration: {hostErr}");
            }
        }

        await using var db = await _dbFactory.CreateDbContextAsync();
        var fallbackLower = config.FallbackAdminUsername.ToLowerInvariant();
        bool collidesWithAd = await db.WebAdminUsers.AnyAsync(
            u => u.AccountType == WebAdminType.ActiveDirectory && u.Username.ToLower() == fallbackLower);
        if (collidesWithAd)
        {
            throw new ArgumentException($"Fallback administrator username '{config.FallbackAdminUsername}' conflicts with an existing Active Directory Web Admin.");
        }

        var existing = await db.LdapConfigs.FirstOrDefaultAsync(c => c.Id == config.Id);
        var oldFallbackUsername = existing?.FallbackAdminUsername;
        if (existing == null)
        {
            existing = config;
            if (!string.IsNullOrEmpty(existing.EncryptedBindDn))
            {
                var plainDn = UnprotectOrFallback(existing.EncryptedBindDn);
                existing.EncryptedBindDn = _protectionService.Protect(plainDn);
            }
            db.LdapConfigs.Add(existing);
        }
        else
        {
            existing.Server = config.Server;
            existing.Port = config.Port;
            existing.UseSsl = config.UseSsl;
            existing.TrustSslCertificates = config.TrustSslCertificates;
            existing.Domain = config.Domain;
            existing.BaseDn = config.BaseDn;
            existing.AdminGroup = config.AdminGroup;
            existing.IsLdapEnabled = config.IsLdapEnabled;
            existing.FallbackAdminUsername = config.FallbackAdminUsername;
            if (!string.IsNullOrEmpty(config.EncryptedBindDn))
            {
                var plainDn = UnprotectOrFallback(config.EncryptedBindDn);
                existing.EncryptedBindDn = _protectionService.Protect(plainDn);
            }
            else
            {
                existing.EncryptedBindDn = null;
            }
        }

        if (!string.IsNullOrEmpty(newBindPassword))
        {
            existing.EncryptedBindPassword = _protectionService.Protect(newBindPassword);
        }

        if (!string.IsNullOrEmpty(newFallbackAdminPassword))
        {
            existing.FallbackAdminPasswordHash = PasswordHasher.HashPassword(newFallbackAdminPassword);

            var webAdmin = await db.WebAdminUsers.FirstOrDefaultAsync(
                u => u.AccountType == WebAdminType.Local && u.Username.ToLower() == fallbackLower);
            if (webAdmin != null)
            {
                webAdmin.PasswordHash = existing.FallbackAdminPasswordHash;
            }
        }

        if (!string.IsNullOrWhiteSpace(oldFallbackUsername) &&
            !string.Equals(oldFallbackUsername, existing.FallbackAdminUsername, StringComparison.OrdinalIgnoreCase))
        {
            var oldLower = oldFallbackUsername.ToLowerInvariant();
            var targetAdmin = await db.WebAdminUsers.FirstOrDefaultAsync(
                u => u.AccountType == WebAdminType.Local && u.Username.ToLower() == fallbackLower);
            if (targetAdmin == null)
            {
                var oldAdmin = await db.WebAdminUsers.FirstOrDefaultAsync(
                    u => u.AccountType == WebAdminType.Local && u.Username.ToLower() == oldLower);
                if (oldAdmin != null)
                {
                    oldAdmin.Username = existing.FallbackAdminUsername;
                    if (!string.IsNullOrEmpty(existing.FallbackAdminPasswordHash))
                    {
                        oldAdmin.PasswordHash = existing.FallbackAdminPasswordHash;
                    }
                    UserSessionState.NotifyUserStatusChanged(oldFallbackUsername, false, WebAdminRole.Auditor);
                }
                else if (await db.WebAdminUsers.AnyAsync())
                {
                    db.WebAdminUsers.Add(new WebAdminUser
                    {
                        Username = existing.FallbackAdminUsername,
                        DisplayName = "Local Administrator",
                        AccountType = WebAdminType.Local,
                        PasswordHash = existing.FallbackAdminPasswordHash,
                        Role = WebAdminRole.SuperAdmin,
                        IsActive = true,
                        CreatedAt = DateTime.UtcNow,
                        CreatedBy = "System"
                    });
                }
            }
        }

        await db.SaveChangesAsync();
    }

    private static bool IsLockedOut(string username, out TimeSpan remaining)
    {
        remaining = TimeSpan.Zero;
        if (LoginAttempts.TryGetValue(username, out var state) && state.LockoutUntilUtc.HasValue)
        {
            var now = DateTime.UtcNow;
            if (state.LockoutUntilUtc.Value > now)
            {
                remaining = state.LockoutUntilUtc.Value - now;
                return true;
            }
            LoginAttempts.TryRemove(username, out _);
        }
        return false;
    }

    private static void RecordFailedAttempt(string username)
    {
        RecordFailedAttemptCore(username, DateTime.UtcNow);
    }

    private static void RecordFailedAttemptCore(string username, DateTime nowUtc)
    {
        lock (_loginAttemptsPruneLock)
        {
            if (LoginAttempts.Count >= MaxTrackedLoginUsers)
            {
                PruneExpiredAttempts(nowUtc);
            }
        }

        LoginAttempts.AddOrUpdate(
            username,
            _ => (1, null, nowUtc),
            (_, current) =>
            {
                int nextCount = current.FailedCount + 1;
                DateTime? lockoutUntil = nextCount >= MaxFailedAttempts
                    ? nowUtc.Add(LockoutDuration)
                    : current.LockoutUntilUtc;
                return (nextCount, lockoutUntil, nowUtc);
            });
    }

    private static void PruneExpiredAttempts(DateTime nowUtc)
    {
        var expirationCutoff = nowUtc - LockoutDuration;
        var snapshot = LoginAttempts.ToArray();
        foreach (var kvp in snapshot)
        {
            var isExpiredLockout = kvp.Value.LockoutUntilUtc.HasValue && kvp.Value.LockoutUntilUtc.Value <= nowUtc;
            var isStaleAttempt = !kvp.Value.LockoutUntilUtc.HasValue && kvp.Value.LastAttemptUtc <= expirationCutoff;
            if (isExpiredLockout || isStaleAttempt)
            {
                LoginAttempts.TryRemove(kvp.Key, out _);
            }
        }

        // Hard cap safeguard if still above MaxTrackedLoginUsers during an active flood
        if (LoginAttempts.Count >= MaxTrackedLoginUsers)
        {
            var oldestNonLocked = LoginAttempts.ToArray()
                .Where(kvp => !kvp.Value.LockoutUntilUtc.HasValue || kvp.Value.LockoutUntilUtc.Value <= nowUtc)
                .OrderBy(kvp => kvp.Value.LastAttemptUtc)
                .Take(MaxTrackedLoginUsers / 4)
                .Select(kvp => kvp.Key)
                .ToList();

            foreach (var key in oldestNonLocked)
            {
                LoginAttempts.TryRemove(key, out _);
            }
        }

        // Evict oldest locked entries if a distributed flood locked out >= MaxTrackedLoginUsers accounts
        if (LoginAttempts.Count >= MaxTrackedLoginUsers)
        {
            var oldestOverall = LoginAttempts.ToArray()
                .OrderBy(kvp => kvp.Value.LastAttemptUtc)
                .Take(MaxTrackedLoginUsers / 4)
                .Select(kvp => kvp.Key)
                .ToList();

            foreach (var key in oldestOverall)
            {
                LoginAttempts.TryRemove(key, out _);
            }
        }
    }

    public async Task<AuthResult> AuthenticateAsync(string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            return new AuthResult
            {
                IsSuccess = false,
                ErrorMessage = "Username and password are required."
            };
        }

        var cleanUsername = username.Trim();
        var safeLogUser = SecurityValidator.SanitizeSingleLine(cleanUsername);
        var canonicalUsername = SecurityValidator.ExtractCanonicalUsername(cleanUsername);
        var rateLimitKey = NormalizeRateLimitKey(cleanUsername);

        // Brute-force lockout check (normalized by canonical username so user@domain / DOMAIN\user share the same quota)
        if (IsLockedOut(rateLimitKey, out var remaining))
        {
            _logger.LogWarning("Rejected login attempt for locked-out user {User}. Remaining lockout: {Seconds}s", safeLogUser, (int)remaining.TotalSeconds);
            return new AuthResult
            {
                IsSuccess = false,
                ErrorMessage = $"Too many failed login attempts. Account is temporarily locked for {Math.Max(1, (int)Math.Ceiling(remaining.TotalMinutes))} minute(s)."
            };
        }

        var config = await GetConfigAsync();

        // 1. Check if user is registered in WebAdminUsers table (match both full and canonical username)
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var cleanLower = cleanUsername.ToLowerInvariant();
            var canonicalLower = canonicalUsername.ToLowerInvariant();
            var adminRecord = await db.WebAdminUsers.FirstOrDefaultAsync(
                u => u.Username.ToLower() == cleanLower || u.Username.ToLower() == canonicalLower);

            if (adminRecord != null)
            {
                if (!adminRecord.IsActive)
                {
                    _logger.LogWarning("Login attempt for deactivated web admin {User}", safeLogUser);
                    return new AuthResult
                    {
                        IsSuccess = false,
                        ErrorMessage = AppStrings.Get("Svc.Ldap.AccountDisabled", Lang)
                    };
                }

                if (adminRecord.AccountType == WebAdminType.Local)
                {
                    if (!string.IsNullOrEmpty(adminRecord.PasswordHash) && PasswordHasher.VerifyPassword(password, adminRecord.PasswordHash))
                    {
                        ResetLockoutForUser(rateLimitKey);
                        if (PasswordHasher.NeedsRehash(adminRecord.PasswordHash))
                        {
                            var upgradedHash = PasswordHasher.HashPassword(password);
                            adminRecord.PasswordHash = upgradedHash;

                            if (string.Equals(adminRecord.Username, config.FallbackAdminUsername, StringComparison.OrdinalIgnoreCase))
                            {
                                var ldapConfigToUpdate = await db.LdapConfigs.FirstOrDefaultAsync(c => c.Id == config.Id);
                                if (ldapConfigToUpdate != null)
                                {
                                    ldapConfigToUpdate.FallbackAdminPasswordHash = upgradedHash;
                                }
                            }
                        }
                        adminRecord.LastLoginAt = DateTime.UtcNow;
                        await db.SaveChangesAsync();

                        return new AuthResult
                        {
                            IsSuccess = true,
                            Username = adminRecord.Username,
                            DisplayName = adminRecord.DisplayName,
                            IsAdmin = true,
                            Role = adminRecord.Role
                        };
                    }

                    RecordFailedAttempt(rateLimitKey);
                    return new AuthResult
                    {
                        IsSuccess = false,
                        ErrorMessage = "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"
                    };
                }
                else if (adminRecord.AccountType == WebAdminType.ActiveDirectory)
                {
                    if (!config.IsLdapEnabled)
                    {
                        return new AuthResult
                        {
                            IsSuccess = false,
                            ErrorMessage = "Active Directory ถูกปิดใช้งานในระบบ จึงไม่สามารถเข้าสู่ระบบด้วยบัญชีโดเมนได้"
                        };
                    }

                    var adAuth = await Task.Run(() => PerformLdapAuth(config, cleanUsername, password, checkAdminGroup: false));
                    if (adAuth.IsSuccess)
                    {
                        ResetLockoutForUser(rateLimitKey);
                        adminRecord.LastLoginAt = DateTime.UtcNow;
                        await db.SaveChangesAsync();

                        return new AuthResult
                        {
                            IsSuccess = true,
                            Username = adminRecord.Username,
                            DisplayName = string.IsNullOrEmpty(adminRecord.DisplayName) ? adminRecord.Username : adminRecord.DisplayName,
                            IsAdmin = true,
                            Role = adminRecord.Role
                        };
                    }

                    RecordFailedAttempt(rateLimitKey);
                    return adAuth;
                }
            }
        }

        // 2. Fallback Local Admin Login (Disaster recovery only when no active Local SuperAdmin exists in WebAdminUsers)
        if (string.Equals(cleanUsername, config.FallbackAdminUsername, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(canonicalUsername, config.FallbackAdminUsername, StringComparison.OrdinalIgnoreCase))
        {
            bool hasActiveLocalSuperAdmin;
            await using (var db = await _dbFactory.CreateDbContextAsync())
            {
                hasActiveLocalSuperAdmin = await db.WebAdminUsers.AnyAsync(
                    u => u.AccountType == WebAdminType.Local && u.Role == WebAdminRole.SuperAdmin && u.IsActive);
            }

            if (!hasActiveLocalSuperAdmin && PasswordHasher.VerifyPassword(password, config.FallbackAdminPasswordHash))
            {
                ResetLockoutForUser(rateLimitKey);
                if (PasswordHasher.NeedsRehash(config.FallbackAdminPasswordHash))
                {
                    await using var db = await _dbFactory.CreateDbContextAsync();
                    var ldapConfigToUpdate = await db.LdapConfigs.FirstOrDefaultAsync(c => c.Id == config.Id);
                    if (ldapConfigToUpdate != null)
                    {
                        ldapConfigToUpdate.FallbackAdminPasswordHash = PasswordHasher.HashPassword(password);
                        await db.SaveChangesAsync();
                    }
                }
                return new AuthResult
                {
                    IsSuccess = true,
                    Username = config.FallbackAdminUsername,
                    DisplayName = "Local Administrator",
                    IsAdmin = true,
                    Role = WebAdminRole.SuperAdmin
                };
            }

            if (!config.IsLdapEnabled)
            {
                RecordFailedAttempt(rateLimitKey);
                return new AuthResult
                {
                    IsSuccess = false,
                    ErrorMessage = "Invalid administrator credentials."
                };
            }
        }

        // 3. Fallback Active Directory Group Membership
        if (!config.IsLdapEnabled)
        {
            RecordFailedAttempt(rateLimitKey);
            return new AuthResult
            {
                IsSuccess = false,
                ErrorMessage = "Active Directory authentication is currently disabled and credentials do not match local administrator."
            };
        }

        // Least Privilege by Default (AGENT.md §8 A01): Unregistered AD users cannot log in via fallback if AdminGroup is blank
        if (string.IsNullOrWhiteSpace(config.AdminGroup))
        {
            RecordFailedAttempt(rateLimitKey);
            return new AuthResult
            {
                IsSuccess = false,
                ErrorMessage = "User is not registered as a Web Administrator and no fallback AD Admin Group is configured."
            };
        }

        return await Task.Run(() =>
        {
            var res = PerformLdapAuth(config, cleanUsername, password, checkAdminGroup: true);
            if (!res.IsSuccess)
            {
                RecordFailedAttempt(rateLimitKey);
            }
            else
            {
                ResetLockoutForUser(rateLimitKey);
            }
            return res;
        });
    }

    private ILdapConnectionAdapter CreateLdapConnectionAdapter(LdapConfig config)
    {
        if (_connectionFactory != null)
        {
            return _connectionFactory(config);
        }

        return new SystemLdapConnectionAdapter(CreateLdapConnection(config));
    }

    private AuthResult PerformLdapAuth(LdapConfig config, string cleanUsername, string password, bool checkAdminGroup)
    {
        try
        {
            var canonicalUser = SecurityValidator.ExtractCanonicalUsername(cleanUsername);
            var effectiveSam = string.IsNullOrEmpty(canonicalUser) ? cleanUsername : canonicalUser;
            var userDn = cleanUsername.Contains('@') || cleanUsername.Contains('\\')
                ? cleanUsername
                : $"{effectiveSam}@{config.Domain}";
            using var connection = CreateLdapConnectionAdapter(config);

            var credential = new NetworkCredential(userDn, password);
            connection.Bind(credential); // Throws if invalid password

            // Check if user is in admin group (never grant SuperAdmin if checkAdminGroup is true and AdminGroup is blank)
            bool isAdmin = !checkAdminGroup;
            if (checkAdminGroup && !string.IsNullOrWhiteSpace(config.AdminGroup))
            {
                isAdmin = CheckUserGroupMembership(connection, config, effectiveSam);
            }

            if (!isAdmin)
            {
                return new AuthResult
                {
                    IsSuccess = false,
                    Username = effectiveSam,
                    DisplayName = effectiveSam,
                    IsAdmin = false,
                    ErrorMessage = "User authenticated but does not belong to the authorized Admin group."
                };
            }

            return new AuthResult
            {
                IsSuccess = true,
                Username = effectiveSam,
                DisplayName = effectiveSam,
                IsAdmin = true,
                Role = WebAdminRole.SuperAdmin
            };
        }
        catch (LdapException lex)
        {
            _logger.LogWarning(lex, "LDAP authentication failed for user {User}", SecurityValidator.SanitizeSingleLine(cleanUsername));
            return new AuthResult { IsSuccess = false, ErrorMessage = $"LDAP Error ({lex.ErrorCode}): {lex.Message}" };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error authenticating user {User}", SecurityValidator.SanitizeSingleLine(cleanUsername));
            return new AuthResult { IsSuccess = false, ErrorMessage = ex.Message };
        }
    }

    private LdapConnection CreateLdapConnection(LdapConfig config)
    {
        var (isValidHost, hostError) = SecurityValidator.ValidateLdapHost(config.Server, config.Port);
        if (!isValidHost)
        {
            throw new ArgumentException($"Invalid LDAP server configuration: {hostError}");
        }

        var identifier = new LdapDirectoryIdentifier(config.Server.Trim(), config.Port);
        var connection = new LdapConnection(identifier)
        {
            Timeout = TimeSpan.FromSeconds(8)
        };

        connection.SessionOptions.ProtocolVersion = 3;

        if (config.UseSsl)
        {
            connection.SessionOptions.SecureSocketLayer = true;
            if (config.TrustSslCertificates)
            {
                connection.SessionOptions.VerifyServerCertificate = (conn, cert) => true;
            }
            connection.AuthType = AuthType.Basic;
        }
        else
        {
            // For Windows Active Directory on cleartext port 389, Negotiate with Signing & Sealing protects against tampering/downgrade
            connection.AuthType = AuthType.Negotiate;
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
        }

        return connection;
    }

    public async Task<LdapConnectionTestResult> TestConnectionAsync(LdapConfig config, string? plainBindPassword = null)
    {
        var result = new LdapConnectionTestResult();

        var (isValidHost, hostError) = SecurityValidator.ValidateLdapHost(config.Server, config.Port);
        if (!isValidHost)
        {
            result.Success = false;
            result.Message = hostError ?? "LDAP Server host or port is invalid.";
            return result;
        }

        var targetServer = config.Server?.Trim() ?? string.Empty;
        bool allowStoredBindSecret = false;
        if (string.IsNullOrEmpty(plainBindPassword) && !string.IsNullOrEmpty(config.EncryptedBindPassword))
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            var saved = await db.LdapConfigs.AsNoTracking().FirstOrDefaultAsync(c => c.Id == config.Id);
            allowStoredBindSecret = saved != null &&
                string.Equals(saved.Server?.Trim(), targetServer, StringComparison.OrdinalIgnoreCase) &&
                saved.Port == config.Port;
        }

        return await Task.Run(() =>
        {
            // Step 1: TCP Socket Ping (Network Reachability)
            try
            {
                bool connected;
                if (_tcpReachabilityProbe != null)
                {
                    connected = _tcpReachabilityProbe(targetServer, config.Port);
                }
                else
                {
                    using var tcp = new System.Net.Sockets.TcpClient();
                    var connectTask = tcp.ConnectAsync(targetServer, config.Port);
                    connected = connectTask.Wait(TimeSpan.FromSeconds(3)) && tcp.Connected;
                }

                if (connected)
                {
                    result.HostReachable = true;
                    result.Details.Add($"เชื่อมต่อเครือข่ายไปยัง '{config.Server}:{config.Port}' สำเร็จ (TCP Open)");
                }
                else
                {
                    result.HostReachable = false;
                    result.Message = $"ไม่สามารถเชื่อมต่อไปยัง Host '{config.Server}:{config.Port}' ได้ (Connection Timeout หรือ Host ไม่ตอบสนอง)";
                    result.Details.Add($"ตรวจสอบว่า Host '{config.Server}' เปิดใช้งานและ Firewall อนุญาตพอร์ต {config.Port}");
                    return result;
                }
            }
            catch (Exception ex)
            {
                result.HostReachable = false;
                result.Message = $"ไม่สามารถเชื่อมต่อระดับเครือข่ายไปยัง '{config.Server}:{config.Port}': {ex.Message}";
                result.Details.Add($"TCP Connection Error: {ex.Message}");
                return result;
            }

            // Step 2: LDAP Protocol Connection & Bind
            string? bindUser = UnprotectOrFallback(config.EncryptedBindDn);
            string? bindPass = plainBindPassword;
            if (string.IsNullOrEmpty(bindPass) && !string.IsNullOrEmpty(config.EncryptedBindPassword))
            {
                if (allowStoredBindSecret)
                {
                    bindPass = _protectionService.Unprotect(config.EncryptedBindPassword);
                }
                else
                {
                    result.Details.Add("Server หรือ Port เปลี่ยนจากค่าที่บันทึกไว้ — งดส่ง Bind Password เดิมอัตโนมัติ (กรุณากรอกรหัสผ่านใหม่หากต้องการทดสอบ Bind)");
                }
            }

            ILdapConnectionAdapter? connection = null;
            try
            {
                connection = CreateLdapConnectionAdapter(config);

                if (!string.IsNullOrEmpty(bindUser) && !string.IsNullOrEmpty(bindPass))
                {
                    var cred = new NetworkCredential(bindUser, bindPass);
                    connection.Bind(cred);
                    result.BindSuccessful = true;
                    result.Details.Add($"ยืนยันสิทธิ์บัญชี Bind สำเร็จ: '{bindUser}'");
                }
                else
                {
                    connection.Bind();
                    result.BindSuccessful = true;
                    result.Details.Add("เชื่อมต่อ LDAP สำเร็จ (Anonymous / Unauthenticated)");
                }
            }
            catch (LdapException lex)
            {
                result.BindSuccessful = false;
                result.Message = $"การยืนยันสิทธิ์ LDAP ผิดพลาด ({lex.ErrorCode}): {lex.Message}";
                result.Details.Add($"รหัสข้อผิดพลาด LDAP {lex.ErrorCode}: {lex.Message}");
                if (string.IsNullOrEmpty(bindUser))
                {
                    result.Details.Add("คำแนะนำ: Active Directory ส่วนใหญ่ไม่อนุญาต Anonymous Bind กรุณาระบุ Admin Bind Account และ Password");
                }
                return result;
            }
            catch (Exception ex)
            {
                result.BindSuccessful = false;
                result.Message = $"การยืนยันสิทธิ์ LDAP ผิดพลาด: {ex.Message}";
                result.Details.Add(ex.Message);
                return result;
            }

            using (connection)
            {
                // Step 3: Base DN Verification (if provided)
                if (!string.IsNullOrWhiteSpace(config.BaseDn))
                {
                    try
                    {
                        var baseEntries = connection.Search(
                            config.BaseDn.Trim(),
                            "(objectClass=*)",
                            SearchScope.Base,
                            1,
                            "namingContexts", "subschemaSubentry");
                        result.BaseDnVerified = baseEntries.Count > 0;
                        if (result.BaseDnVerified.Value)
                        {
                            result.Details.Add($"ตรวจพบ Base DN: '{config.BaseDn}' ถูกต้องในไดเรกทอรี");
                        }
                    }
                    catch (Exception ex)
                    {
                        result.BaseDnVerified = false;
                        result.Details.Add($"ไม่พบ Base DN '{config.BaseDn}': {ex.Message}");
                    }
                }

                // Step 4: Admin Group Verification (if provided and Base DN valid)
                if (!string.IsNullOrWhiteSpace(config.AdminGroup) && result.BaseDnVerified != false && !string.IsNullOrWhiteSpace(config.BaseDn))
                {
                    try
                    {
                        var targetGroup = SecurityValidator.EscapeLdapFilter(config.AdminGroup.Trim());
                        var grpEntries = connection.Search(
                            config.BaseDn.Trim(),
                            $"(&(objectCategory=group)(|(cn={targetGroup})(sAMAccountName={targetGroup})))",
                            SearchScope.Subtree,
                            5,
                            "cn", "distinguishedName");
                        result.AdminGroupVerified = grpEntries.Count > 0;
                        if (result.AdminGroupVerified.Value)
                        {
                            var grpDn = grpEntries[0].DistinguishedName;
                            result.Details.Add($"พบกลุ่ม Admin Group '{config.AdminGroup}' ใน AD: {grpDn}");
                        }
                        else
                        {
                            result.Details.Add($"คำเตือน: ไม่พบกลุ่ม '{config.AdminGroup}' ภายใต้ Base DN (โปรดตรวจสอบชื่อกลุ่มใน AD)");
                        }
                    }
                    catch (Exception ex)
                    {
                        result.AdminGroupVerified = false;
                        result.Details.Add($"ตรวจสอบกลุ่ม '{config.AdminGroup}' ไม่สำเร็จ: {ex.Message}");
                    }
                }

                result.Success = result.HostReachable && result.BindSuccessful && (result.BaseDnVerified != false);
                if (result.Success)
                {
                    if (result.AdminGroupVerified == false)
                    {
                        result.Message = "เชื่อมต่อและยืนยันสิทธิ์ LDAP สำเร็จ แต่ไม่พบกลุ่ม Admin Group ใน AD ตามที่ระบุ";
                    }
                    else
                    {
                        result.Message = "เชื่อมต่อและตรวจสอบการตั้งค่า Active Directory / LDAP สำเร็จครบถ้วน";
                    }
                }

                return result;
            }
        });
    }

    public async Task<AdSearchResult> SearchAdUsersAsync(string query)
    {
        var config = await GetConfigAsync();

        if (!config.IsLdapEnabled)
        {
            return new AdSearchResult
            {
                Success = false,
                Message = AppStrings.Get("Svc.Ldap.NotEnabled", Lang)
            };
        }

        if (string.IsNullOrWhiteSpace(config.Server))
        {
            return new AdSearchResult
            {
                Success = false,
                Message = AppStrings.Get("Svc.Ldap.NoServer", Lang)
            };
        }

        return await Task.Run(() =>
        {
            var results = new List<AdUserInfo>();
            try
            {
                using var connection = CreateLdapConnectionAdapter(config);

                var bindPass = _protectionService.Unprotect(config.EncryptedBindPassword);
                if (!string.IsNullOrEmpty(config.EncryptedBindDn) && !string.IsNullOrEmpty(bindPass))
                {
                    connection.Bind(new NetworkCredential(config.EncryptedBindDn, bindPass));
                }
                else
                {
                    connection.Bind();
                }

                var safeQuery = SecurityValidator.EscapeLdapFilter((query ?? "").Trim());
                var filter = string.IsNullOrWhiteSpace(safeQuery)
                    ? "(&(objectCategory=person)(objectClass=user))"
                    : $"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=*{safeQuery}*)(displayName=*{safeQuery}*)))";

                var entries = connection.Search(
                    config.BaseDn,
                    filter,
                    SearchScope.Subtree,
                    50,
                    "sAMAccountName", "displayName", "mail");
                foreach (var entry in entries)
                {
                    var sam = entry.Attributes.TryGetValue("sAMAccountName", out var samVals) && samVals.Count > 0 ? samVals[0] : "";
                    var display = entry.Attributes.TryGetValue("displayName", out var dispVals) && dispVals.Count > 0 ? dispVals[0] : sam;
                    var mail = entry.Attributes.TryGetValue("mail", out var mailVals) && mailVals.Count > 0 ? mailVals[0] : "";

                    if (!string.IsNullOrEmpty(sam))
                    {
                        results.Add(new AdUserInfo
                        {
                            SamAccountName = sam,
                            DisplayName = display,
                            Email = mail
                        });
                    }
                }

                return new AdSearchResult
                {
                    Success = true,
                    Message = results.Count > 0 ? $"พบผู้ใช้งาน {results.Count} รายการ" : "ไม่พบบัญชีผู้ใช้ใน Active Directory ที่ตรงกับเงื่อนไข",
                    Users = results
                };
            }
            catch (LdapException lex)
            {
                _logger.LogError(lex, "Failed to search AD users due to LDAP error {Code}", lex.ErrorCode);
                return new AdSearchResult
                {
                    Success = false,
                    Message = $"เกิดข้อผิดพลาดในการเชื่อมต่อ LDAP ({lex.ErrorCode}): {lex.Message}"
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to search AD users.");
                return new AdSearchResult
                {
                    Success = false,
                    Message = $"ไม่สามารถค้นหาผู้ใช้จาก Active Directory ได้: {ex.Message}"
                };
            }
        });
    }

    public async Task<bool> IsUsingDefaultFallbackPasswordAsync()
    {
        var config = await GetConfigAsync();
        return PasswordHasher.VerifyPassword("Admin@123456", config.FallbackAdminPasswordHash);
    }

    private bool CheckUserGroupMembership(ILdapConnectionAdapter connection, LdapConfig config, string username)
    {
        try
        {
            const int SizeLimit = 5;
            var safeUsername = SecurityValidator.EscapeLdapFilter(username);
            var filter = $"(&(objectCategory=person)(objectClass=user)(sAMAccountName={safeUsername}))";
            var entries = connection.Search(config.BaseDn, filter, SearchScope.Subtree, SizeLimit, "memberOf");

            if (entries.Count == 0) return false;
            var entry = entries[0];
            if (!entry.Attributes.TryGetValue("memberOf", out var memberOf) || memberOf.Count == 0) return false;

            var targetGroup = config.AdminGroup.Trim();
            for (int i = 0; i < memberOf.Count; i++)
            {
                var groupDn = (memberOf[i] ?? "").Trim();
                if (groupDn.Equals(targetGroup, StringComparison.OrdinalIgnoreCase) ||
                    groupDn.StartsWith($"CN={targetGroup},", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            // Nested AD group fallback via LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)
            string? resolvedGroupDn = targetGroup.Contains('=') ? targetGroup : null;
            if (string.IsNullOrEmpty(resolvedGroupDn))
            {
                var safeGroup = SecurityValidator.EscapeLdapFilter(targetGroup);
                var grpEntries = connection.Search(
                    config.BaseDn,
                    $"(&(objectCategory=group)(|(cn={safeGroup})(sAMAccountName={safeGroup})))",
                    SearchScope.Subtree,
                    1,
                    "distinguishedName");
                if (grpEntries.Count > 0)
                {
                    resolvedGroupDn = grpEntries[0].DistinguishedName;
                }
            }

            if (!string.IsNullOrWhiteSpace(resolvedGroupDn))
            {
                var safeGroupDn = SecurityValidator.EscapeLdapFilter(resolvedGroupDn);
                var nestedEntries = connection.Search(
                    config.BaseDn,
                    $"(&(objectCategory=person)(objectClass=user)(sAMAccountName={safeUsername})(memberOf:1.2.840.113556.1.4.1941:={safeGroupDn}))",
                    SearchScope.Subtree,
                    1,
                    "sAMAccountName");
                return nestedEntries.Count > 0;
            }

            return false;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not determine group membership for {User}", SecurityValidator.SanitizeSingleLine(username));
            return false;
        }
    }
}
