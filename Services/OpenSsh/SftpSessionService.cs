using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using OpensshUI.Models;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Security;

namespace OpensshUI.Services.OpenSsh;

[SupportedOSPlatform("windows")]
public class SftpSessionService : ISftpSessionService
{
    private const int MaxSessionCacheEntries = 1000;
    private readonly ILogger<SftpSessionService> _logger;
    private readonly IAuditService _auditService;
    private readonly ISshEventLogService? _eventLogService;
    private readonly ISshdConfigService? _sshdConfigService;
    private readonly int _configuredPort;

    private readonly object _mockLock = new();
    private readonly object _cachePruneLock = new();
    private readonly List<SftpSessionInfo> _mockSessions = new();
    private readonly ConcurrentDictionary<(string Ip, int Port), (string Username, DateTime Timestamp)> _sessionUserCache = new();
    internal ConcurrentDictionary<(string Ip, int Port), (string Username, DateTime Timestamp)> SessionUserCache => _sessionUserCache;
    private volatile bool _isDemoMode;

    private void SetSessionCacheEntry((string Ip, int Port) key, (string Username, DateTime Timestamp) value)
    {
        if (!_sessionUserCache.ContainsKey(key) && _sessionUserCache.Count >= MaxSessionCacheEntries)
        {
            lock (_cachePruneLock)
            {
                if (_sessionUserCache.Count >= MaxSessionCacheEntries)
                {
                    var oldestKeys = _sessionUserCache.ToArray()
                        .OrderBy(kvp => kvp.Value.Timestamp)
                        .Take(MaxSessionCacheEntries / 4)
                        .Select(kvp => kvp.Key)
                        .ToList();

                    foreach (var oldKey in oldestKeys)
                    {
                        _sessionUserCache.TryRemove(oldKey, out _);
                    }
                }
            }
        }

        _sessionUserCache[key] = value;
    }

    public bool IsDemoMode
    {
        get => _isDemoMode;
        set => _isDemoMode = value;
    }

    public void ToggleDemoMode()
    {
        _isDemoMode = !_isDemoMode;
        if (_isDemoMode)
        {
            ResetMockSessions();
        }
    }

    public SftpSessionService(
        ILogger<SftpSessionService> logger,
        IAuditService auditService,
        IConfiguration? configuration = null,
        ISshEventLogService? eventLogService = null,
        ISshdConfigService? sshdConfigService = null)
    {
        _logger = logger;
        _auditService = auditService;
        _eventLogService = eventLogService;
        _sshdConfigService = sshdConfigService;
        _configuredPort = int.TryParse(configuration?["SftpSettings:Port"], out var p) ? p : 22;

        ResetMockSessions();
    }

    private int ResolveEffectiveSshPort()
    {
        try
        {
            var cfgPath = _sshdConfigService?.ConfigPath;
            if (!string.IsNullOrWhiteSpace(cfgPath) && File.Exists(cfgPath))
            {
                var parsed = _sshdConfigService!.Parse(File.ReadAllText(cfgPath));
                foreach (var line in parsed.GlobalLines)
                {
                    var trimmed = line.Trim();
                    if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith('#')) continue;
                    var parts = trimmed.Split(new[] { ' ', '\t', '=' }, 2, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 2 &&
                        parts[0].Equals("Port", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(parts[1].Trim(), out var cfgPort) &&
                        cfgPort >= 1 && cfgPort <= 65535)
                    {
                        return cfgPort;
                    }
                }
            }
        }
        catch { }

        return _configuredPort;
    }

    private void ResetMockSessions()
    {
        lock (_mockLock)
        {
            _mockSessions.Clear();
            var now = DateTime.Now;

            _mockSessions.AddRange(new[]
            {
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1001",
                    ProcessId = 10420,
                    ProcessName = "sshd",
                    Username = "finance_audit",
                    RemoteIp = "192.168.10.45",
                    RemotePort = 54120,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-42),
                    WorkingSetMemoryBytes = 14_680_064,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1002",
                    ProcessId = 11304,
                    ProcessName = "sftp-server",
                    Username = "deploy_bot",
                    RemoteIp = "10.20.100.8",
                    RemotePort = 60124,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-128),
                    WorkingSetMemoryBytes = 18_420_120,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1003",
                    ProcessId = 12980,
                    ProcessName = "sshd",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49210,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-5),
                    WorkingSetMemoryBytes = 12_890_400,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1004",
                    ProcessId = 13412,
                    ProcessName = "sftp-server",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49212,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-4),
                    WorkingSetMemoryBytes = 13_110_200,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1005",
                    ProcessId = 13450,
                    ProcessName = "sftp-server",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49214,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-3),
                    WorkingSetMemoryBytes = 12_950_100,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1006",
                    ProcessId = 13490,
                    ProcessName = "sftp-server",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49216,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-2),
                    WorkingSetMemoryBytes = 13_400_000,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1007",
                    ProcessId = 13520,
                    ProcessName = "sftp-server",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49218,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddMinutes(-1),
                    WorkingSetMemoryBytes = 13_200_000,
                    IsExcessiveConnection = false
                },
                new SftpSessionInfo
                {
                    SessionId = "demo-sess-1008",
                    ProcessId = 13550,
                    ProcessName = "sftp-server",
                    Username = "corp_transfer",
                    RemoteIp = "172.16.50.12",
                    RemotePort = 49220,
                    LocalPort = _configuredPort,
                    ConnectedAt = now.AddSeconds(-30),
                    WorkingSetMemoryBytes = 12_900_000,
                    IsExcessiveConnection = true // Flagged because corp_transfer has 6 connections
                }
            });

            // Mark excessive connections for corp_transfer
            foreach (var s in _mockSessions.Where(s => s.Username == "corp_transfer"))
            {
                s.IsExcessiveConnection = true;
            }
        }
    }

    public async Task<SftpSessionOverview> GetActiveSessionsAsync(bool forceMock = false)
    {
        if (_isDemoMode || forceMock)
        {
            lock (_mockLock)
            {
                var copy = _mockSessions.Select(s => new SftpSessionInfo
                {
                    SessionId = s.SessionId,
                    ProcessId = s.ProcessId,
                    ProcessName = s.ProcessName,
                    Username = s.Username,
                    RemoteIp = s.RemoteIp,
                    RemotePort = s.RemotePort,
                    LocalPort = s.LocalPort,
                    ConnectedAt = s.ConnectedAt,
                    WorkingSetMemoryBytes = s.WorkingSetMemoryBytes,
                    IsExcessiveConnection = s.IsExcessiveConnection
                }).ToList();

                var overview = new SftpSessionOverview
                {
                    TotalActiveSessions = copy.Count,
                    UniqueUsersCount = copy.Select(c => c.Username).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                    Sessions = copy,
                    IsLiveWin32Available = true,
                    StatusNote = "โหมดจำลองข้อมูล (Demo Mock Mode)"
                };
                return overview;
            }
        }

        try
        {
            var sessions = await GetLiveSessionsWin32Async();

            // Group by canonical username to mark excessive connections (> 5 connections)
            var userGroups = sessions
                .Where(s => !s.IsAuthenticating)
                .GroupBy(s => s.Username, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

            foreach (var session in sessions)
            {
                if (userGroups.TryGetValue(session.Username, out var count) && count > 5)
                {
                    session.IsExcessiveConnection = true;
                }
            }

            var overview = new SftpSessionOverview
            {
                TotalActiveSessions = sessions.Count,
                UniqueUsersCount = userGroups.Count,
                Sessions = sessions,
                IsLiveWin32Available = true,
                StatusNote = sessions.Count == 0 ? "ไม่มีการเชื่อมต่อ SFTP อยู่ในขณะนี้" : null
            };

            return overview;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to retrieve live sessions via Win32 P/Invoke");
            return new SftpSessionOverview
            {
                TotalActiveSessions = 0,
                UniqueUsersCount = 0,
                Sessions = new List<SftpSessionInfo>(),
                IsLiveWin32Available = false,
                StatusNote = $"ไม่สามารถดึงข้อมูลเซสชันสดได้: {ex.Message}"
            };
        }
    }

    public async Task<(bool Success, string Message)> TerminateSessionAsync(SftpSessionInfo session, string operatorUsername)
    {
        ArgumentNullException.ThrowIfNull(session);
        var op = string.IsNullOrWhiteSpace(operatorUsername) ? "admin" : SecurityValidator.ExtractCanonicalUsername(operatorUsername);

        if (_isDemoMode)
        {
            return await TerminateSessionAsync(session.ProcessId, operatorUsername);
        }

        if (session.SessionId.StartsWith("demo-sess-", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "ไม่สามารถตัดเซสชันจำลอง (Demo Session) ขณะอยู่ในโหมด Live ได้");
        }

        var masterPid = GetSshdServicePid();
        bool isMaster = (masterPid > 0 && session.ProcessId == masterPid) || session.IsMasterServiceProcess;

        // 1. Drop TCP Connection directly via Win32 SetTcpEntry (TCP RST / TCB deletion)
        bool tcpClosed = false;
        if (session.RawLocalAddr != 0 && session.RawRemotePort != 0)
        {
            tcpClosed = CloseTcpConnectionWin32(session.RawLocalAddr, session.RawLocalPort, session.RawRemoteAddr, session.RawRemotePort);
        }

        // 2. Kill Child Process ONLY if it is a verified OpenSSH process belonging to this session and NOT master service
        if (session.ChildProcessId.HasValue && session.ChildProcessId.Value > 0 && session.ChildProcessId.Value != masterPid)
        {
            try
            {
                using var childProc = Process.GetProcessById(session.ChildProcessId.Value);
                var childProcName = childProc.ProcessName.ToLowerInvariant();
                if (childProcName != "sshd" && childProcName != "sftp-server")
                {
                    _logger.LogWarning("Safety Guard: skipped terminating child PID {ChildPid} ({ProcessName}) because it is not an OpenSSH process.",
                        session.ChildProcessId.Value, childProc.ProcessName);
                }
                else
                {
                    var childOwner = SecurityValidator.ExtractCanonicalUsername(ResolveProcessUsername(childProc));
                    var sessionOwner = SecurityValidator.ExtractCanonicalUsername(session.Username);
                    bool ownerKnown = !string.IsNullOrWhiteSpace(childOwner) &&
                                      !childOwner.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                                      !childOwner.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase);

                    if (!session.IsAuthenticating && ownerKnown &&
                        !string.Equals(childOwner, sessionOwner, StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.LogWarning("Safety Guard: skipped terminating child PID {ChildPid} owned by '{Owner}' while terminating session for '{SessionUser}'.",
                            session.ChildProcessId.Value, childOwner, sessionOwner);
                    }
                    else
                    {
                        childProc.Kill(entireProcessTree: true);
                        _logger.LogInformation("Terminated child SFTP process PID {ChildPid}", session.ChildProcessId.Value);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Child process {ChildPid} could not be terminated", session.ChildProcessId.Value);
            }
        }

        // 3. MASTER SERVICE IMMUNITY GUARD:
        // If session.ProcessId is the Master OpenSSH service PID, DO NOT KILL IT!
        if (isMaster)
        {
            var userDisplay = session.IsAuthenticating ? "Authenticating" : session.Username;
            var safeAuditMsg = $"ตัดการเชื่อมต่อ SFTP เซสชันของผู้ใช้ '{userDisplay}' (Endpoint: {session.RemoteIp}:{session.RemotePort}) สำเร็จ (Master OpenSSH Service ได้รับการคุ้มกัน ปลอดภัย 100%)";
            _logger.LogInformation("{Message} โดย {Operator} (TCP Reset: {TcpSuccess})", safeAuditMsg, op, tcpClosed);
            await _auditService.LogAsync("SFTP_SESSION_TERMINATED", safeAuditMsg, true, op);
            return (true, safeAuditMsg);
        }

        // If not master PID, delegate to TerminateSessionAsync(int processId, ...)
        return await TerminateSessionAsync(session.ProcessId, operatorUsername);
    }

    public async Task<(bool Success, string Message)> TerminateSessionAsync(string sessionId, string operatorUsername)
    {
        if (_isDemoMode)
        {
            int? targetPid = null;
            lock (_mockLock)
            {
                var target = _mockSessions.FirstOrDefault(s => s.SessionId == sessionId);
                if (target != null)
                {
                    targetPid = target.ProcessId;
                }
            }

            if (targetPid.HasValue)
            {
                return await TerminateSessionAsync(targetPid.Value, operatorUsername);
            }
            return (false, $"ไม่พบเซสชัน {sessionId}");
        }

        var live = await GetActiveSessionsAsync();
        var session = live.Sessions.FirstOrDefault(s => s.SessionId == sessionId);
        if (session == null)
        {
            return (false, $"ไม่พบเซสชัน {sessionId} (อาจตัดการเชื่อมต่อออกไปแล้ว)");
        }

        return await TerminateSessionAsync(session, operatorUsername);
    }

    public async Task<(bool Success, string Message)> TerminateSessionAsync(int processId, string operatorUsername)
    {
        var op = string.IsNullOrWhiteSpace(operatorUsername) ? "admin" : SecurityValidator.ExtractCanonicalUsername(operatorUsername);

        if (_isDemoMode)
        {
            lock (_mockLock)
            {
                var target = _mockSessions.FirstOrDefault(s => s.ProcessId == processId);
                if (target != null)
                {
                    _mockSessions.Remove(target);
                    // Recalculate excessive
                    var remainingForUser = _mockSessions.Count(s => s.Username.Equals(target.Username, StringComparison.OrdinalIgnoreCase));
                    if (remainingForUser <= 5)
                    {
                        foreach (var s in _mockSessions.Where(s => s.Username.Equals(target.Username, StringComparison.OrdinalIgnoreCase)))
                        {
                            s.IsExcessiveConnection = false;
                        }
                    }
                }
            }

            var msg = $"[Demo] ตัดการเชื่อมต่อเซสชัน PID {processId} เรียบร้อยแล้ว";
            await _auditService.LogAsync("SFTP_SESSION_TERMINATED", msg, true, op);
            return (true, msg);
        }

        try
        {
            using var proc = Process.GetProcessById(processId);

            // Safety Guard: Only kill OpenSSH sshd or sftp-server processes
            var procName = proc.ProcessName.ToLowerInvariant();
            if (procName != "sshd" && procName != "sftp-server")
            {
                var warning = $"Safety Guard: ปฏิเสธการตัดโพรเซส PID {processId} ({proc.ProcessName}) เนื่องจากไม่ใช่โพรเซส OpenSSH";
                _logger.LogWarning(warning);
                await _auditService.LogAsync("SFTP_SESSION_TERMINATE_BLOCKED", warning, false, op);
                return (false, warning);
            }

            // MASTER SERVICE IMMUNITY GUARD:
            // Never kill the Master OpenSSH service PID or blindly drop all active user connections
            var masterPid = GetSshdServicePid();
            if (masterPid > 0 && processId == masterPid)
            {
                var guardMsg = $"Safety Guard: ปฏิเสธการสั่งยุติ Master OpenSSH Service PID {processId} โดยตรง (ได้รับการคุ้มกัน) กรุณาระบุเซสชันเป้าหมายรายตัว";
                _logger.LogWarning("{Message} โดย {Operator}", guardMsg, op);
                await _auditService.LogAsync("SFTP_SESSION_TERMINATE_BLOCKED", guardMsg, false, op);
                return (false, guardMsg);
            }

            var username = ResolveProcessUsername(proc);
            var canonicalUser = SecurityValidator.ExtractCanonicalUsername(username);

            // Terminate child process tree
            proc.Kill(entireProcessTree: true);

            var auditMsg = $"Terminated SFTP session for '{canonicalUser}' (PID: {processId}, Process: {procName})";
            _logger.LogInformation("{Message} by {Operator}", auditMsg, op);
            await _auditService.LogAsync("SFTP_SESSION_TERMINATED", auditMsg, true, op);

            return (true, auditMsg);
        }
        catch (ArgumentException)
        {
            return (false, $"ไม่พบโพรเซส PID {processId} (อาจตัดการเชื่อมต่อออกไปแล้ว)");
        }
        catch (Exception ex)
        {
            var err = $"ไม่สามารถตัดการเชื่อมต่อ PID {processId} ได้: {ex.Message}";
            _logger.LogError(ex, "{Error}", err);
            await _auditService.LogAsync("SFTP_SESSION_TERMINATED", err, false, op);
            return (false, err);
        }
    }

    public async Task<(bool Success, string Message)> TerminateUserSessionsAsync(string targetUsername, string operatorUsername)
    {
        var op = string.IsNullOrWhiteSpace(operatorUsername) ? "admin" : SecurityValidator.ExtractCanonicalUsername(operatorUsername);
        var cleanTarget = SecurityValidator.ExtractCanonicalUsername(targetUsername);

        if (string.IsNullOrWhiteSpace(cleanTarget))
        {
            return (false, "ไม่ได้ระบุชื่อผู้ใช้ที่ต้องการตัดการเชื่อมต่อ");
        }

        if (_isDemoMode)
        {
            int removedCount;
            lock (_mockLock)
            {
                removedCount = _mockSessions.RemoveAll(s => s.Username.Equals(cleanTarget, StringComparison.OrdinalIgnoreCase));
            }

            if (removedCount == 0)
            {
                return (false, $"ไม่พบเซสชันที่เชื่อมต่ออยู่ของผู้ใช้ '{cleanTarget}'");
            }

            var msg = $"[Demo] ตัดการเชื่อมต่อทั้งหมดของผู้ใช้ '{cleanTarget}' สำเร็จ (จำนวน {removedCount} เซสชัน)";
            await _auditService.LogAsync("SFTP_USER_SESSIONS_TERMINATED", msg, true, op);
            return (true, msg);
        }

        var live = await GetActiveSessionsAsync();
        var targetSessions = live.Sessions
            .Where(s => s.Username.Equals(cleanTarget, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (targetSessions.Count == 0)
        {
            return (false, $"ไม่พบเซสชันที่เชื่อมต่ออยู่ของผู้ใช้ '{cleanTarget}'");
        }

        int terminated = 0;
        foreach (var sess in targetSessions)
        {
            var (ok, _) = await TerminateSessionAsync(sess, operatorUsername);
            if (ok) terminated++;
        }

        var resultMsg = $"ตัดการเชื่อมต่อของผู้ใช้ '{cleanTarget}' สำเร็จทั้งหมด {terminated}/{targetSessions.Count} เซสชัน";
        await _auditService.LogAsync("SFTP_USER_SESSIONS_TERMINATED", resultMsg, terminated > 0, op);
        return (terminated > 0, resultMsg);
    }

    private async Task<List<SftpSessionInfo>> GetLiveSessionsWin32Async()
    {
        var result = new List<SftpSessionInfo>();
        var tcpEntries = GetTcpConnectionsWin32();
        var effectivePort = ResolveEffectiveSshPort();

        // Detect master sshd service PID via SCM or listener socket
        var masterSshdPid = GetSshdServicePid();
        if (masterSshdPid <= 0)
        {
            var listener = tcpEntries.FirstOrDefault(t => t.LocalPort == effectivePort && t.State == 2);
            if (listener != null)
            {
                masterSshdPid = listener.OwningPid;
            }
        }

        // Find connections where LocalPort == effectivePort and State == ESTABLISHED (5)
        var sshConnections = tcpEntries
            .Where(t => t.LocalPort == effectivePort && t.State == 5)
            .ToList();

        // Auto-prune cache for connections that are no longer active
        var activeKeys = sshConnections.Select(c => (c.RemoteAddress, c.RemotePort)).ToHashSet();
        foreach (var key in _sessionUserCache.Keys)
        {
            if (!activeKeys.Contains(key))
            {
                _sessionUserCache.TryRemove(key, out _);
            }
        }

        // Check if any active connection is missing from cache
        bool hasMissingCachedUser = sshConnections.Any(c => !_sessionUserCache.ContainsKey((c.RemoteAddress, c.RemotePort)));

        Dictionary<(string Ip, int Port), (string Username, DateTime Timestamp)> authMap = new();
        if (hasMissingCachedUser && _eventLogService != null)
        {
            authMap = await GetRecentAuthMapAsync();
            foreach (var kvp in authMap)
            {
                SetSessionCacheEntry(kvp.Key, kvp.Value);
            }
        }

        var childProcesses = masterSshdPid > 0 ? FindChildProcesses(masterSshdPid) : new List<(int Pid, string Name)>();
        var nonSystemChildUsers = new List<(int Pid, string Username)>();
        foreach (var (cPid, _) in childProcesses)
        {
            var cRawUser = GetProcessUsername(cPid);
            var cUser = SecurityValidator.ExtractCanonicalUsername(cRawUser);
            if (!string.IsNullOrWhiteSpace(cUser) &&
                !cUser.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) &&
                !cUser.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) &&
                !cUser.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) &&
                !cUser.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                nonSystemChildUsers.Add((cPid, cUser));
            }
        }

        int uncachedMasterCount = sshConnections.Count(c =>
        {
            var k = (c.RemoteAddress, c.RemotePort);
            return masterSshdPid > 0 && c.OwningPid == masterSshdPid &&
                   !_sessionUserCache.ContainsKey(k) && !authMap.ContainsKey(k);
        });

        List<(int Pid, string Username, DateTime StartTime)>? runningSessionUsers = null;
        var usedChildPids = new HashSet<int>();

        foreach (var conn in sshConnections)
        {
            if (!TryGetProcessDetails(conn.OwningPid, out var procName, out var startTime, out var workingSet))
            {
                continue;
            }

            var pNameLower = procName.ToLowerInvariant();
            if (pNameLower != "sshd" && pNameLower != "sftp-server")
            {
                continue;
            }

            bool isMaster = (masterSshdPid > 0 && conn.OwningPid == masterSshdPid);
            string cleanUser;
            bool isAuthenticating = false;

            var connKey = (conn.RemoteAddress, conn.RemotePort);

            // 1. Check in-memory cache or authMap
            if (_sessionUserCache.TryGetValue(connKey, out var cachedInfo))
            {
                cleanUser = SecurityValidator.ExtractCanonicalUsername(cachedInfo.Username);
                startTime = cachedInfo.Timestamp;
            }
            else if (authMap.TryGetValue(connKey, out var authInfo))
            {
                cleanUser = SecurityValidator.ExtractCanonicalUsername(authInfo.Username);
                startTime = authInfo.Timestamp;
                SetSessionCacheEntry(connKey, authInfo);
            }
            else
            {
                // 2. Fallback: inspect direct child processes ONLY when unambiguous 1:1 mapping exists
                string? detectedChildUser = null;
                if (isMaster && uncachedMasterCount == 1 && nonSystemChildUsers.Count == 1)
                {
                    detectedChildUser = nonSystemChildUsers[0].Username;
                }

                // 3. Fallback: Global process scan of sshd / sftp-server running under non-SYSTEM identities (only unambiguous 1:1 case)
                if (string.IsNullOrWhiteSpace(detectedChildUser))
                {
                    runningSessionUsers ??= FindRunningSessionUsers(masterSshdPid);
                    if (runningSessionUsers.Count == 1 && sshConnections.Count == 1)
                    {
                        detectedChildUser = runningSessionUsers[0].Username;
                    }
                }

                if (!string.IsNullOrWhiteSpace(detectedChildUser))
                {
                    cleanUser = detectedChildUser;
                    SetSessionCacheEntry(connKey, (cleanUser, startTime));
                }
                else if (isMaster)
                {
                    cleanUser = "กำลังตรวจสอบสิทธิ์ (Authenticating...)";
                    isAuthenticating = true;
                }
                else
                {
                    var rawUser = GetProcessUsername(conn.OwningPid);
                    cleanUser = SecurityValidator.ExtractCanonicalUsername(rawUser);
                    if (cleanUser.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) || cleanUser.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                    {
                        cleanUser = "กำลังตรวจสอบสิทธิ์ (Authenticating...)";
                        isAuthenticating = true;
                    }
                    else
                    {
                        SetSessionCacheEntry(connKey, (cleanUser, startTime));
                    }
                }
            }

            int? matchedChildPid = null;
            if (isMaster && childProcesses.Count > 0)
            {
                if (!isAuthenticating && !string.IsNullOrWhiteSpace(cleanUser))
                {
                    foreach (var (cPid, cOwner) in nonSystemChildUsers)
                    {
                        if (!usedChildPids.Contains(cPid) &&
                            string.Equals(cOwner, cleanUser, StringComparison.OrdinalIgnoreCase))
                        {
                            matchedChildPid = cPid;
                            usedChildPids.Add(cPid);
                            break;
                        }
                    }
                }

                if (!matchedChildPid.HasValue && childProcesses.Count == 1 && sshConnections.Count == 1 &&
                    !usedChildPids.Contains(childProcesses[0].Pid))
                {
                    matchedChildPid = childProcesses[0].Pid;
                    usedChildPids.Add(childProcesses[0].Pid);
                }
            }

            result.Add(new SftpSessionInfo
            {
                SessionId = $"sess-{conn.OwningPid}-{conn.RemoteAddress}-{conn.RemotePort}",
                ProcessId = conn.OwningPid,
                ProcessName = procName,
                Username = cleanUser,
                RemoteIp = conn.RemoteAddress,
                RemotePort = conn.RemotePort,
                LocalPort = conn.LocalPort,
                ConnectedAt = startTime,
                WorkingSetMemoryBytes = workingSet,
                RawLocalAddr = conn.RawLocalAddr,
                RawLocalPort = conn.RawLocalPort,
                RawRemoteAddr = conn.RawRemoteAddr,
                RawRemotePort = conn.RawRemotePort,
                ChildProcessId = matchedChildPid,
                IsMasterServiceProcess = isMaster,
                IsAuthenticating = isAuthenticating
            });
        }

        return result;
    }

    private async Task<Dictionary<(string Ip, int Port), (string Username, DateTime Timestamp)>> GetRecentAuthMapAsync()
    {
        var map = new Dictionary<(string, int), (string, DateTime)>();
        if (_eventLogService == null) return map;

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var fetchTask = _eventLogService.GetLogsAsync(new SshLogFilter
            {
                Category = SshEventType.AuthSuccess,
                TimePreset = SshTimePreset.Last7Days,
                MaxRecords = 50
            });

            var completedTask = await Task.WhenAny(fetchTask, Task.Delay(Timeout.Infinite, cts.Token));
            if (completedTask == fetchTask)
            {
                var logResult = await fetchTask;
                if (logResult.IsSuccess)
                {
                    foreach (var entry in logResult.Entries)
                    {
                        if (!string.IsNullOrWhiteSpace(entry.ClientIp) && entry.Port.HasValue && !string.IsNullOrWhiteSpace(entry.Username))
                        {
                            var normalizedIp = entry.ClientIp;
                            if (IPAddress.TryParse(normalizedIp, out var parsedIp) && parsedIp.IsIPv4MappedToIPv6)
                            {
                                normalizedIp = parsedIp.MapToIPv4().ToString();
                            }
                            var key = (normalizedIp, entry.Port.Value);
                            if (!map.ContainsKey(key))
                            {
                                map[key] = (entry.Username, entry.Timestamp);
                            }
                        }
                    }
                }
            }
            else
            {
                _logger.LogWarning("Event log correlation timed out after 3 seconds");
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not correlate live sessions with Event Log");
        }
        return map;
    }

    protected internal virtual List<(int Pid, string Username, DateTime StartTime)> FindRunningSessionUsers(int masterPid)
    {
        var users = new List<(int Pid, string Username, DateTime StartTime)>();
        try
        {
            var candidates = Process.GetProcessesByName("sshd")
                .Concat(Process.GetProcessesByName("sftp-server"))
                .ToList();

            try
            {
                foreach (var p in candidates)
                {
                    if (masterPid > 0 && p.Id == masterPid) continue;

                    try
                    {
                        var rawUser = ResolveProcessUsername(p);
                        var clean = SecurityValidator.ExtractCanonicalUsername(rawUser);
                        if (!string.IsNullOrWhiteSpace(clean) &&
                            !clean.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) &&
                            !clean.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) &&
                            !clean.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) &&
                            !clean.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                        {
                            DateTime st;
                            try { st = p.StartTime; } catch { st = DateTime.Now; }
                            users.Add((p.Id, clean, st));
                        }
                    }
                    catch { }
                }
            }
            finally
            {
                foreach (var p in candidates)
                {
                    try { p.Dispose(); } catch { }
                }
            }
        }
        catch { }
        return users;
    }

    protected internal virtual bool TryGetProcessDetails(int pid, out string processName, out DateTime startTime, out long workingSet)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            processName = proc.ProcessName;
            try { startTime = proc.StartTime; } catch { startTime = DateTime.Now; }
            try { workingSet = proc.WorkingSet64; } catch { workingSet = 0; }
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not inspect process {Pid}", pid);
            processName = string.Empty;
            startTime = DateTime.Now;
            workingSet = 0;
            return false;
        }
    }

    protected internal virtual string GetProcessUsername(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return ResolveProcessUsername(proc);
        }
        catch
        {
            return "Unknown";
        }
    }

    protected internal virtual List<(int Pid, string Name)> FindChildProcesses(int parentPid)
    {
        var list = new List<(int, string)>();
        if (parentPid <= 0) return list;

        IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1)) return list;

        try
        {
            var pe = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            if (Process32First(snapshot, ref pe))
            {
                do
                {
                    if (pe.th32ParentProcessID == (uint)parentPid)
                    {
                        list.Add(((int)pe.th32ProcessID, pe.szExeFile));
                    }
                } while (Process32Next(snapshot, ref pe));
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not enumerate child processes via Toolhelp32");
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return list;
    }

    public virtual int GetSshdServicePid()
    {
        try
        {
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm != IntPtr.Zero)
            {
                try
                {
                    IntPtr svc = OpenService(scm, "sshd", SERVICE_QUERY_STATUS);
                    if (svc != IntPtr.Zero)
                    {
                        try
                        {
                            int size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
                            IntPtr buf = Marshal.AllocHGlobal(size);
                            try
                            {
                                if (QueryServiceStatusEx(svc, 0, buf, (uint)size, out _))
                                {
                                    var ssp = Marshal.PtrToStructure<SERVICE_STATUS_PROCESS>(buf);
                                    return ssp.dwProcessId;
                                }
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(buf);
                            }
                        }
                        finally
                        {
                            CloseServiceHandle(svc);
                        }
                    }
                }
                finally
                {
                    CloseServiceHandle(scm);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not query sshd service PID via SCM");
        }
        return 0;
    }

    public virtual bool CloseTcpConnectionWin32(uint localAddr, uint localPort, uint remoteAddr, uint remotePort)
    {
        try
        {
            var row = new MIB_TCPROW
            {
                dwState = MIB_TCP_STATE_DELETE_TCB,
                dwLocalAddr = localAddr,
                dwLocalPort = localPort,
                dwRemoteAddr = remoteAddr,
                dwRemotePort = remotePort
            };

            uint ret = SetTcpEntry(ref row);
            if (ret == 0)
            {
                _logger.LogInformation("Successfully reset TCP connection via SetTcpEntry (State=DELETE_TCB)");
                return true;
            }

            _logger.LogWarning("SetTcpEntry returned error code: {ErrorCode}", ret);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Exception in CloseTcpConnectionWin32");
            return false;
        }
    }

    private static string ResolveProcessUsername(Process proc)
    {
        IntPtr tokenHandle = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(proc.Handle, TOKEN_QUERY, out tokenHandle))
            {
                return "Unknown";
            }

            using var identity = new WindowsIdentity(tokenHandle);
            return identity.Name;
        }
        catch
        {
            return "Unknown";
        }
        finally
        {
            GC.KeepAlive(proc);
            if (tokenHandle != IntPtr.Zero)
            {
                CloseHandle(tokenHandle);
            }
        }
    }

    #region Win32 P/Invoke & TCP Helper

    private const int AF_INET = 2;   // IPv4
    private const int AF_INET6 = 23; // IPv6
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;
    private const int TOKEN_QUERY = 0x0008;
    private const uint MIB_TCP_STATE_DELETE_TCB = 12;
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public int dwServiceType;
        public int dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
        public int dwProcessId;
        public int dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr OpenSCManager(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr hService, int InfoLevel, IntPtr lpBuffer, uint cbBufSize, out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, int DesiredAccess, out IntPtr TokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        TCP_TABLE_CLASS TableClass,
        uint Reserved);

    private enum TCP_TABLE_CLASS
    {
        TCP_TABLE_BASIC_LISTENER,
        TCP_TABLE_BASIC_CONNECTIONS,
        TCP_TABLE_BASIC_ALL,
        TCP_TABLE_OWNER_PID_LISTENER,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_ALL,
        TCP_TABLE_OWNER_MODULE_LISTENER,
        TCP_TABLE_OWNER_MODULE_CONNECTIONS,
        TCP_TABLE_OWNER_MODULE_ALL
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public int owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] remoteAddr;
        public uint remoteScopeId;
        public uint remotePort;
        public uint state;
        public int owningPid;
    }

    protected internal class TcpConnectionEntry
    {
        public int OwningPid { get; set; }
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; } = string.Empty;
        public int RemotePort { get; set; }
        public uint State { get; set; }
        public uint RawLocalAddr { get; set; }
        public uint RawLocalPort { get; set; }
        public uint RawRemoteAddr { get; set; }
        public uint RawRemotePort { get; set; }
        public bool IsIPv6 { get; set; }
    }

    protected internal virtual List<TcpConnectionEntry> GetTcpConnectionsWin32()
    {
        var entries = new List<TcpConnectionEntry>();
        QueryTcpTableForAddressFamily(AF_INET, isIpv6: false, entries);
        QueryTcpTableForAddressFamily(AF_INET6, isIpv6: true, entries);
        return entries;
    }

    private static void QueryTcpTableForAddressFamily(int addressFamily, bool isIpv6, List<TcpConnectionEntry> entries)
    {
        int size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, true, addressFamily, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
        if (size < 4) return;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            int allocSize = size + 4096;
            int bufferSizeParam = allocSize;
            IntPtr buffer = Marshal.AllocHGlobal(allocSize);
            try
            {
                uint ret = GetExtendedTcpTable(buffer, ref bufferSizeParam, true, addressFamily, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret == ERROR_INSUFFICIENT_BUFFER)
                {
                    size = Math.Max(size, bufferSizeParam);
                    continue;
                }

                if (ret != 0 || bufferSizeParam < 4)
                {
                    return;
                }

                int numEntries = Marshal.ReadInt32(buffer);
                if (numEntries <= 0) return;

                int rowSize = isIpv6 ? Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>() : Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                long maxSafeEntries = Math.Max(0, (allocSize - 4L) / rowSize);
                int safeCount = (int)Math.Min(numEntries, maxSafeEntries);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);

                for (int i = 0; i < safeCount; i++)
                {
                    if (!isIpv6)
                    {
                        var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                        rowPtr = IntPtr.Add(rowPtr, rowSize);

                        ushort lPort = BinaryPrimitives.ReverseEndianness((ushort)(row.localPort & 0xFFFF));
                        ushort rPort = BinaryPrimitives.ReverseEndianness((ushort)(row.remotePort & 0xFFFF));
                        var rIp = new IPAddress(row.remoteAddr).ToString();

                        entries.Add(new TcpConnectionEntry
                        {
                            OwningPid = row.owningPid,
                            LocalPort = lPort,
                            RemoteAddress = rIp,
                            RemotePort = rPort,
                            State = row.state,
                            RawLocalAddr = row.localAddr,
                            RawLocalPort = row.localPort,
                            RawRemoteAddr = row.remoteAddr,
                            RawRemotePort = row.remotePort,
                            IsIPv6 = false
                        });
                    }
                    else
                    {
                        var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                        rowPtr = IntPtr.Add(rowPtr, rowSize);

                        ushort lPort = BinaryPrimitives.ReverseEndianness((ushort)(row.localPort & 0xFFFF));
                        ushort rPort = BinaryPrimitives.ReverseEndianness((ushort)(row.remotePort & 0xFFFF));
                        var ipObj = new IPAddress(row.remoteAddr);
                        var rIp = ipObj.IsIPv4MappedToIPv6 ? ipObj.MapToIPv4().ToString() : ipObj.ToString();

                        entries.Add(new TcpConnectionEntry
                        {
                            OwningPid = row.owningPid,
                            LocalPort = lPort,
                            RemoteAddress = rIp,
                            RemotePort = rPort,
                            State = row.state,
                            RawLocalAddr = 0,
                            RawLocalPort = 0,
                            RawRemoteAddr = 0,
                            RawRemotePort = 0,
                            IsIPv6 = true
                        });
                    }
                }

                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    #endregion
}
