using System.Net;
using System.Reflection;
using System.Security;
using System.Security.AccessControl;
using System.Text;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Data;
using OpensshUI.Models;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Auth;
using OpensshUI.Services.Files;
using OpensshUI.Services.Groups;
using OpensshUI.Services.Localization;
using OpensshUI.Services.OpenSsh;
using OpensshUI.Services.Security;
using OpensshUI.Services.Users;
using Xunit;

namespace OpensshUI.Tests;

[CollectionDefinition("StaticSecurityState", DisableParallelization = true)]
public class StaticSecurityStateCollectionDefinition
{
}

[Collection("StaticSecurityState")]
public class SecurityAndCompatibilityRemediationTests : IDisposable
{
    private readonly string _tempDir;

    public SecurityAndCompatibilityRemediationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"OpensshUI_Remediation_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch { }
    }

    private static string FindProjectRoot()
    {
        var current = Directory.GetCurrentDirectory();
        while (!string.IsNullOrEmpty(current))
        {
            if (File.Exists(Path.Combine(current, "OpensshUI.csproj")))
            {
                return current;
            }
            var parent = Directory.GetParent(current);
            if (parent == null) break;
            current = parent.FullName;
        }
        throw new DirectoryNotFoundException("Could not locate OpensshUI project root.");
    }

    private static (SqliteConnection Conn, IDbContextFactory<AppDbContext> Factory) CreateInMemoryDb()
    {
        var conn = new SqliteConnection("DataSource=:memory:");
        conn.Open();
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(conn).Options;
        using (var db = new AppDbContext(options))
        {
            db.Database.EnsureCreated();
        }
        var factory = Substitute.For<IDbContextFactory<AppDbContext>>();
        factory.CreateDbContextAsync(Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromResult(new AppDbContext(options)));
        factory.CreateDbContext()
            .Returns(_ => new AppDbContext(options));
        return (conn, factory);
    }

    // =========================================================================
    // CRIT-01: async void Timer & Event Handler Crash Risks
    // =========================================================================

    [Fact]
    public void CRIT01_OpenSshLogPage_And_SessionManagement_MustNotUseAsyncVoidTimersOrHandlers()
    {
        var root = FindProjectRoot();
        var logPage = File.ReadAllText(Path.Combine(root, "Components", "Pages", "Logs", "OpenSshLogPage.razor"));
        var sessionPage = File.ReadAllText(Path.Combine(root, "Components", "Pages", "Sessions", "SessionManagement.razor"));

        logPage.Should().NotContain("new Timer(async _", "async void Timer callbacks crash the IIS worker process on disposed circuits");
        logPage.Should().NotContain("async void OnLanguageChanged", "async void event handlers crash on disposed circuits");
        logPage.Should().Contain("PeriodicTimer");

        sessionPage.Should().NotContain("new Timer(async _", "async void Timer callbacks crash the IIS worker process on disposed circuits");
        sessionPage.Should().Contain("PeriodicTimer");
    }

    // =========================================================================
    // CRIT-02 & HIGH-04: Locale-Independent Privileged Group Check & No net.exe
    // =========================================================================

    [Fact]
    public void CRIT02_WindowsUserManager_MustUseNativeWin32AndWellKnownSids_NotEnglishNetExe()
    {
        var root = FindProjectRoot();
        var code = File.ReadAllText(Path.Combine(root, "Services", "OpenSsh", "WindowsUserManager.cs"));
        var interopCode = File.ReadAllText(Path.Combine(root, "Services", "OpenSsh", "Interop", "Win32NetApiInterop.cs"));

        code.Should().NotContain("\"net.exe\"", "raw net.exe spawning exposes plaintext passwords in process command lines and fails on non-English Windows");
        code.Should().NotContain("The command completed", "parsing English net.exe footer fails on non-English Windows");
        code.Should().Contain("WellKnownSidType");
        code.Should().Contain("Win32NetApiInterop");
        interopCode.Should().Contain("netapi32.dll");
    }

    [Fact]
    public void HIGH04_ValidateWindowsPassword_MustRejectLeadingAsterisk()
    {
        var (isValid, _) = SecurityValidator.ValidateWindowsPassword("*secret123");
        isValid.Should().BeFalse("passwords starting with '*' trigger interactive prompts in net.exe");
    }

    // =========================================================================
    // CRIT-03 & HIGH-09: Auditor Blocked from File Explorer + Download Safety
    // =========================================================================

    [Fact]
    public void CRIT03_NavMenu_And_FileExplorerPage_MustBlockAuditorAccess()
    {
        var root = FindProjectRoot();
        var navMenu = File.ReadAllText(Path.Combine(root, "Components", "Layout", "NavMenu.razor"));
        var fileExplorer = File.ReadAllText(Path.Combine(root, "Components", "Pages", "Files", "FileExplorerPage.razor"));

        // NavMenu must gate the "files" link with CanManageSftp
        var filesNavIdx = navMenu.IndexOf("href=\"files\"", StringComparison.Ordinal);
        filesNavIdx.Should().BeGreaterThan(0);
        var surroundingNav = navMenu.Substring(Math.Max(0, filesNavIdx - 250), Math.Min(350, navMenu.Length - Math.Max(0, filesNavIdx - 250)));
        surroundingNav.Should().Contain("SessionState.CanManageSftp");

        // FileExplorerPage must gate DownloadFile and LoadPhysicalPath with CanManageSftp
        fileExplorer.Should().Contain("@if (!SessionState.CanManageSftp)");
        var downloadIdx = fileExplorer.IndexOf("private async Task DownloadFile(", StringComparison.Ordinal);
        downloadIdx.Should().BeGreaterThan(0);
        var downloadBlock = fileExplorer.Substring(downloadIdx, Math.Min(1400, fileExplorer.Length - downloadIdx));
        downloadBlock.Should().Contain("SessionState.CanManageSftp");
        downloadBlock.Should().Contain("SanitizeSafeFileName");
    }

    // =========================================================================
    // HIGH-01 & HIGH-02 & HIGH-03: NtfsAclService ACL Protection & Native Junction
    // =========================================================================

    [Fact]
    public void HIGH01_NtfsAclService_VirtualFolderProvisioning_MustBreakNtfsInheritance()
    {
        var svc = new NtfsAclService(NullLogger<NtfsAclService>.Instance);
        var shareDir = Path.Combine(_tempDir, "VirtualReadOnlyShare");
        Directory.CreateDirectory(shareDir);

        svc.ProvisionPathAcl(shareDir, Environment.UserName, SftpPermissionType.ReadOnly, isDirectChroot: false);

        var dirInfo = new DirectoryInfo(shareDir);
        var security = dirInfo.GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue(
            "VirtualFolder shares must break NTFS inheritance so inherited Authenticated Users / Users Modify rights do not bypass ReadOnly");
    }

    [Fact]
    public void HIGH02_NtfsAclService_WriteUserKeysFile_MustProtectDaclSeparatelyFromSetOwner()
    {
        var root = FindProjectRoot();
        var code = File.ReadAllText(Path.Combine(root, "Services", "OpenSsh", "NtfsAclService.cs"));

        // EnsureKeysDirectory and WriteUserKeysFile must NOT bundle SetOwner into the same SetAccessControl call as DACL rules
        var ensureIdx = code.IndexOf("public void EnsureKeysDirectory(", StringComparison.Ordinal);
        var writeIdx = code.IndexOf("public void WriteUserKeysFile(", StringComparison.Ordinal);
        ensureIdx.Should().BeGreaterThan(0);
        writeIdx.Should().BeGreaterThan(ensureIdx);

        var ensureBlock = code.Substring(ensureIdx, writeIdx - ensureIdx);
        var setAclCountEnsure = ensureBlock.Split("SetAccessControl(").Length - 1;
        setAclCountEnsure.Should().BeGreaterThanOrEqualTo(2, "EnsureKeysDirectory must apply DACL and SetOwner in separate SetAccessControl calls");

        var writeBlock = code.Substring(writeIdx);
        var setAclCountWrite = writeBlock.Split("SetAccessControl(").Length - 1;
        setAclCountWrite.Should().BeGreaterThanOrEqualTo(2, "WriteUserKeysFile must apply DACL and SetOwner in separate SetAccessControl calls");

        // Runtime verification on keys file
        var svc = new NtfsAclService(NullLogger<NtfsAclService>.Instance);
        var keysDir = Path.Combine(_tempDir, "keys");
        svc.WriteUserKeysFile(keysDir, "testuser1", new[] { "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@local" });

        var keyFile = new FileInfo(Path.Combine(keysDir, "testuser1"));
        keyFile.Exists.Should().BeTrue();
        keyFile.GetAccessControl().AreAccessRulesProtected.Should().BeTrue();
    }

    [Fact]
    public void HIGH03_NtfsAclService_MustUseNativeWin32ReparsePoint_NotCmdExeMklink()
    {
        var root = FindProjectRoot();
        var code = File.ReadAllText(Path.Combine(root, "Services", "OpenSsh", "NtfsAclService.cs"));

        code.Should().NotContain("\"cmd.exe\"", "CreateDirectoryJunction must not spawn cmd.exe /c mklink (violates AGENT.md §3.1 and fails on commas/equals)");
        code.Should().Contain("DeviceIoControl");
    }

    // =========================================================================
    // HIGH-05, HIGH-06, HIGH-07: SftpSessionService IPv6, SessionId, Attribution, Handles
    // =========================================================================

    [Fact]
    public async Task HIGH05_SftpSessionService_SessionIdsMustBeUniqueAcrossIps_AndNotMisattributeUnrelatedConnections()
    {
        var mockEventLog = Substitute.For<ISshEventLogService>();
        mockEventLog.GetLogsAsync(Arg.Any<SshLogFilter>()).Returns(Task.FromResult(new OpenSshLogQueryResult
        {
            IsSuccess = true,
            Entries = new List<OpenSshLogEntry>()
        }));

        var svc = new ProbeableSessionService(mockEventLog)
        {
            MockServicePid = 1000
        };
        svc.MockProcessDetails[1000] = ("sshd", DateTime.UtcNow.AddMinutes(-5), 10_000_000);
        svc.MockChildProcesses = new List<(int Pid, string Name)> { (2001, "sftp-server") };
        svc.MockProcessUsernames[2001] = @"CORP\alice";

        // Two distinct clients connect on the exact same ephemeral remote port 50000
        svc.MockTcpConnections = new List<SftpSessionService.TcpConnectionEntry>
        {
            new() { OwningPid = 1000, LocalPort = 22, RemoteAddress = "10.0.0.1", RemotePort = 50000, State = 5 },
            new() { OwningPid = 1000, LocalPort = 22, RemoteAddress = "10.0.0.2", RemotePort = 50000, State = 5 }
        };

        var overview = await svc.GetActiveSessionsAsync(forceMock: false);
        overview.Sessions.Should().HaveCount(2);
        overview.Sessions.Select(s => s.SessionId).Distinct().Should().HaveCount(2,
            "SessionId must include RemoteAddress so two IPs with the same ephemeral port never collide");

        // Must NOT attribute BOTH unrelated connections to 'alice' when there are 2 connections and only 1 child process!
        overview.Sessions.Count(s => s.Username.Equals("alice", StringComparison.OrdinalIgnoreCase))
            .Should().BeLessThanOrEqualTo(1, "ambiguous 1-child to N-connection fallback must not attribute all connections to alice");
    }

    [Fact]
    public async Task HIGH05_SftpSessionService_MustSupportIpv6Connections()
    {
        var mockEventLog = Substitute.For<ISshEventLogService>();
        mockEventLog.GetLogsAsync(Arg.Any<SshLogFilter>()).Returns(Task.FromResult(new OpenSshLogQueryResult
        {
            IsSuccess = true,
            Entries = new List<OpenSshLogEntry>
            {
                new()
                {
                    EventType = SshEventType.AuthSuccess,
                    Username = "ipv6user",
                    ClientIp = "::1",
                    Port = 51234,
                    Timestamp = DateTime.UtcNow.AddMinutes(-1)
                }
            }
        }));

        var svc = new ProbeableSessionService(mockEventLog) { MockServicePid = 1000 };
        svc.MockProcessDetails[1000] = ("sshd", DateTime.UtcNow.AddMinutes(-2), 10_000_000);
        svc.MockTcpConnections = new List<SftpSessionService.TcpConnectionEntry>
        {
            new() { OwningPid = 1000, LocalPort = 22, RemoteAddress = "::1", RemotePort = 51234, State = 5 }
        };

        var overview = await svc.GetActiveSessionsAsync(forceMock: false);
        overview.Sessions.Should().ContainSingle(s => s.RemoteIp == "::1" && s.Username == "ipv6user");

        var root = FindProjectRoot();
        var code = File.ReadAllText(Path.Combine(root, "Services", "OpenSsh", "SftpSessionService.cs"));
        code.Should().Contain("AF_INET6");
        code.Should().Contain("MIB_TCP6ROW_OWNER_PID");
        code.Should().Contain("ERROR_INSUFFICIENT_BUFFER");
    }

    // =========================================================================
    // HIGH-06: SQLite Case-Insensitive User & Group Uniqueness + DirectChroot
    // =========================================================================

    [Fact]
    public async Task HIGH06_UserAndGroupCreation_MustBeCaseInsensitive_And_DirectChrootLookupMustMatchCaseInsensitively()
    {
        var (conn, dbFactory) = CreateInMemoryDb();
        using var _ = conn;

        var acl = Substitute.For<INativeAclProvisioner>();
        var winMgr = Substitute.For<IWindowsUserManager>();
        var sshMgr = Substitute.For<IOpenSshServiceManager>();
        var audit = Substitute.For<IAuditService>();
        var keyGen = Substitute.For<ISshKeyGenerator>();
        var config = Substitute.For<ISshdConfigService>();

        var sftpRoot = Path.Combine(_tempDir, "SftpRoot");
        var keysRoot = Path.Combine(_tempDir, "Keys");
        Directory.CreateDirectory(sftpRoot);
        Directory.CreateDirectory(keysRoot);
        sshMgr.SftpRoot.Returns(sftpRoot);
        sshMgr.KeysPath.Returns(keysRoot);

        var groupSvc = new SftpGroupService(dbFactory, winMgr, acl, sshMgr, audit, NullLogger<SftpGroupService>.Instance);
        var userSvc = new SftpUserService(dbFactory, acl, winMgr, sshMgr, groupSvc, audit, keyGen, NullLogger<SftpUserService>.Instance);

        // 1. AD users differing only by case must be rejected as duplicate
        var u1 = await userSvc.CreateUserAsync(new CreateUserRequest
        {
            Username = "alice",
            AccountType = SftpAccountType.ActiveDirectory
        });
        u1.Success.Should().BeTrue();

        var u2 = await userSvc.CreateUserAsync(new CreateUserRequest
        {
            Username = "Alice",
            AccountType = SftpAccountType.ActiveDirectory
        });
        u2.Success.Should().BeFalse("Windows usernames are case-insensitive; duplicate 'Alice' must be rejected");

        // 2. Groups differing only by case must be rejected as duplicate
        var grpPath1 = Path.Combine(_tempDir, "ShareFin1");
        var grpPath2 = Path.Combine(_tempDir, "ShareFin2");
        var g1 = await groupSvc.CreateGroupAsync(new CreateGroupRequest { Name = "Finance", RootPath = grpPath1 });
        g1.Success.Should().BeTrue();

        var g2 = await groupSvc.CreateGroupAsync(new CreateGroupRequest { Name = "finance", RootPath = grpPath2 });
        g2.Success.Should().BeFalse("Windows local groups are case-insensitive; duplicate 'finance' must be rejected");

        // 3. DirectChroot user lookup in SecureFileBrowserService must match case-insensitively
        var directRoot = Path.Combine(_tempDir, "DirectBob");
        Directory.CreateDirectory(Path.Combine(directRoot, "files"));
        var uBob = await userSvc.CreateUserAsync(new CreateUserRequest
        {
            Username = "bob_dc",
            AccountType = SftpAccountType.ActiveDirectory,
            AccessMode = SftpAccessMode.DirectChroot,
            CustomRootPath = directRoot
        });
        uBob.Success.Should().BeTrue();

        var browser = new SecureFileBrowserService(NullLogger<SecureFileBrowserService>.Instance, sftpRoot, dbFactory, sshMgr);
        Func<Task> act = () => browser.DeleteItemAsync("Bob_DC", "files");
        await act.Should().ThrowAsync<InvalidOperationException>(
            "DirectChroot protection for 'files' must apply regardless of username casing");
    }

    // =========================================================================
    // HIGH-08: SecureFileBrowserService Atomic Upload, subPath ADS/8.3, DirectChroot Write Guard
    // =========================================================================

    [Fact]
    public async Task HIGH08_SecureFileBrowser_MustPreserveExistingFileOnFailedUpload_BlockAdsSubPath_AndBlockDirectChrootRootWrites()
    {
        var (conn, dbFactory) = CreateInMemoryDb();
        using var _ = conn;

        var sftpRoot = Path.Combine(_tempDir, "SftpRoot");
        var userFiles = Path.Combine(sftpRoot, "uploaduser", "files");
        Directory.CreateDirectory(userFiles);

        var sshMgr = Substitute.For<IOpenSshServiceManager>();
        sshMgr.SftpRoot.Returns(sftpRoot);

        var browser = new SecureFileBrowserService(NullLogger<SecureFileBrowserService>.Instance, sftpRoot, dbFactory, sshMgr);

        // Create existing important file
        var existingFile = Path.Combine(userFiles, "important.txt");
        await File.WriteAllTextAsync(existingFile, "ORIGINAL_CONTENT");

        // 1. Oversized upload with same filename must NOT overwrite/destroy existing file
        using (var bigStream = new MemoryStream(new byte[2048]))
        {
            Func<Task> actBig = () => browser.UploadFileAsync("uploaduser", "", "important.txt", bigStream, maxSizeBytes: 512);
            await actBig.Should().ThrowAsync<InvalidOperationException>();
        }
        File.Exists(existingFile).Should().BeTrue("failed oversized upload must not delete pre-existing file");
        (await File.ReadAllTextAsync(existingFile)).Should().Be("ORIGINAL_CONTENT");

        // 2. Interrupted stream throwing IOException mid-upload must NOT corrupt pre-existing file
        using (var failingStream = new FaultingReadStream(Encoding.UTF8.GetBytes("CORRUPT")))
        {
            Func<Task> actIo = () => browser.UploadFileAsync("uploaduser", "", "important.txt", failingStream, maxSizeBytes: 1024 * 1024);
            await actIo.Should().ThrowAsync<IOException>();
        }
        (await File.ReadAllTextAsync(existingFile)).Should().Be("ORIGINAL_CONTENT");

        // 3. subPath containing NTFS ADS ':' or 8.3 '~' must be rejected
        Func<Task> actAds = () => browser.OpenReadStreamAsync("uploaduser", "important.txt:Zone.Identifier");
        await actAds.Should().ThrowAsync<SecurityException>();

        Func<Task> actShort = () => browser.ListItemsAsync("uploaduser", "PROGRA~1");
        await actShort.Should().ThrowAsync<SecurityException>();

        // 4. DirectChroot user must NOT be allowed to upload or create folders at Chroot root ("")
        var dcRoot = Path.Combine(_tempDir, "DcRoot");
        Directory.CreateDirectory(Path.Combine(dcRoot, "files"));
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.SftpUsers.Add(new SftpUser
            {
                Username = "dcuser",
                HomeDirectory = Path.Combine(sftpRoot, "dcuser"),
                CustomRootPath = dcRoot,
                AccessMode = SftpAccessMode.DirectChroot
            });
            await db.SaveChangesAsync();
        }

        using var smallStream = new MemoryStream(Encoding.UTF8.GetBytes("data"));
        Func<Task> actDcUpload = () => browser.UploadFileAsync("dcuser", "", "hack.txt", smallStream);
        await actDcUpload.Should().ThrowAsync<InvalidOperationException>("DirectChroot root must stay read-only; uploads go into 'files'");

        Func<Task> actDcMkdir = () => browser.CreateDirectoryAsync("dcuser", "", "badfolder");
        await actDcMkdir.Should().ThrowAsync<InvalidOperationException>("DirectChroot root must not allow new root-level directories");
    }

    // =========================================================================
    // HIGH-10, HIGH-11, HIGH-12: Clipboard, Error Layout, ForwardedHeaders, CSP, App.razor
    // =========================================================================

    [Fact]
    public void HIGH10_11_12_UiPipeline_MustHaveClipboardFallback_ErrorLayout_ForwardedHeaders_AndStrictScriptOrder()
    {
        var root = FindProjectRoot();
        var appJs = File.ReadAllText(Path.Combine(root, "wwwroot", "app.js"));
        var userMgmt = File.ReadAllText(Path.Combine(root, "Components", "Pages", "Users", "UserManagement.razor"));
        var errorRazor = File.ReadAllText(Path.Combine(root, "Components", "Pages", "Error.razor"));
        var programCs = File.ReadAllText(Path.Combine(root, "Program.cs"));
        var appRazor = File.ReadAllText(Path.Combine(root, "Components", "App.razor"));

        appJs.Should().Contain("execCommand", "HTTP intranet deployments lack navigator.clipboard and require a safe fallback");
        userMgmt.Should().Contain("InvokeAsync<bool>(\"copyTextToClipboard\"");

        errorRazor.Should().Contain("@layout", "Error.razor must use an unauthenticated layout so MainLayout does not shadow /Error with the Login page");

        programCs.Should().Contain("UseForwardedHeaders");
        programCs.Should().Contain("object-src 'none'");
        programCs.Should().Contain("base-uri 'self'");
        programCs.Should().Contain("form-action 'self'");

        int appJsIdx = appRazor.IndexOf("app.js", StringComparison.Ordinal);
        int blazorJsIdx = appRazor.IndexOf("_framework/blazor.web.js", StringComparison.Ordinal);
        appJsIdx.Should().BeGreaterThan(0);
        appJsIdx.Should().BeLessThan(blazorJsIdx, "app.js must execute before blazor.web.js initializes circuits");
    }

    // =========================================================================
    // MED-02: SshdConfigService Parser, Key=Value, LoginGraceTime 2m, Backup Order
    // =========================================================================

    [Fact]
    public void MED02_SshdConfigService_MustParseTabs_KeyEqualsValue_TimeUnits_AndSortBackupsByFilenameTimestamp()
    {
        var sshdSvc = new SshdConfigService(NullLogger<SshdConfigService>.Instance);

        // 1. Tab-delimited Match and Key=Value syntax
        var configContent = "Port=2222\nLoginGraceTime 2m\nMatch\tGroup SFTP-Users\n    ForceCommand internal-sftp\n";
        var parsed = sshdSvc.Parse(configContent);
        parsed.MatchBlocks.Should().ContainSingle(b => b.MatchType == "Group" && b.Pattern == "SFTP-Users");
        parsed.GlobalLines.Should().Contain(l => l.Contains("Port=2222"));

        // 2. LoginGraceTime 2m -> 120 seconds (not 2!)
        var tmpCfg = Path.Combine(_tempDir, "sshd_config_time");
        File.WriteAllText(tmpCfg, "Port 22\nLoginGraceTime 2m\nMaxStartups 10:30:100\n");
        var settings = sshdSvc.GetConcurrencySettings(tmpCfg);
        settings.LoginGraceTime.Should().Be(120);

        // 3. Backup sorting when NTFS CreationTimeUtc is identical (simulating NTFS tunneling)
        var cfgPath = Path.Combine(_tempDir, "sshd_config_bak");
        File.WriteAllText(cfgPath, "Port 22");
        var older = Path.Combine(_tempDir, "sshd_config_bak.bak_20260101_080000_aaaa");
        var newer = Path.Combine(_tempDir, "sshd_config_bak.bak_20260201_080000_bbbb");
        File.WriteAllText(newer, "new");
        File.WriteAllText(older, "old");

        // Force identical CreationTimeUtc AND reverse creation order
        var sameTime = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetCreationTimeUtc(older, sameTime);
        File.SetCreationTimeUtc(newer, sameTime);

        var cfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["SftpSettings:SshdConfigPath"] = cfgPath })
            .Build();
        var cfgSvcWithBackups = new SshdConfigService(NullLogger<SshdConfigService>.Instance, cfg);
        var backups = cfgSvcWithBackups.GetBackupFiles(5);
        backups.Should().HaveCount(2);
        backups[0].Should().Be(newer, "backup sorting must prioritize filename timestamp over NTFS CreationTimeUtc");
    }

    // =========================================================================
    // MED-05, MED-06: SshEventLogService Bilingual & Timezone, SshKeyConverter, AdminGroupPlaceholder
    // =========================================================================

    [Fact]
    public void MED05_SshEventLogService_MustSupportLanguageParameterAndLocalTodayBoundary()
    {
        var langProp = typeof(SshLogFilter).GetProperty("Language");
        langProp.Should().NotBeNull("SshLogFilter must expose a Language property for bilingual log summaries");

        var logSvc = new SshEventLogService(NullLogger<SshEventLogService>.Instance);
        var filter = new SshLogFilter { TimePreset = SshTimePreset.Last7Days, MaxRecords = 50 };
        langProp!.SetValue(filter, "en");

        var res = logSvc.GetMockLogs(filter);
        res.IsSuccess.Should().BeTrue();
        res.Entries.Should().NotBeEmpty();
        res.Entries.First().SummaryMessage.Should().NotContain("ตรวจสอบสิทธิ์",
            "when Language='en', Event Log summaries must be rendered in English");
    }

    [Fact]
    public void MED06_AdminGroupPlaceholder_MustNotClaimBlankAllowsAllAdUsers()
    {
        var en = AppStrings.Get("Settings.AdminGroupPlaceholder", "en");
        en.Should().NotContain("allow all AD users", "contradicts Commandment [C8] which rejects fallback AD login when AdminGroup is blank");
    }

    [Fact]
    public void MED08_SshKeyConverter_MustRejectTrailingBytes_InvalidEcdsaPointLength_AndSupportRfc4716Continuation()
    {
        // 1. Ed25519 with extra trailing garbage bytes in wire payload
        using var ms = new MemoryStream();
        void WriteField(byte[] data)
        {
            var lenBytes = BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness((uint)data.Length));
            ms.Write(lenBytes);
            ms.Write(data);
        }
        WriteField(Encoding.ASCII.GetBytes("ssh-ed25519"));
        WriteField(new byte[32]); // valid 32-byte key
        ms.Write(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }); // trailing garbage
        var badEd = $"ssh-ed25519 {Convert.ToBase64String(ms.ToArray())} test";
        SshKeyConverter.ParseAndNormalizeKey(badEd).IsSuccess.Should().BeFalse("trailing bytes in RFC 4251 payload must be rejected");

        // 2. ECDSA P-256 with invalid 40-byte point (must be 65 bytes uncompressed SEC1 starting with 0x04)
        using var msEc = new MemoryStream();
        void WriteEc(byte[] data)
        {
            var lenBytes = BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness((uint)data.Length));
            msEc.Write(lenBytes);
            msEc.Write(data);
        }
        WriteEc(Encoding.ASCII.GetBytes("ecdsa-sha2-nistp256"));
        WriteEc(Encoding.ASCII.GetBytes("nistp256"));
        WriteEc(new byte[40]);
        var badEc = $"ecdsa-sha2-nistp256 {Convert.ToBase64String(msEc.ToArray())} test";
        SshKeyConverter.ParseAndNormalizeKey(badEc).IsSuccess.Should().BeFalse("ECDSA nistp256 point must be 65 bytes starting with 0x04");

        // 3. RFC 4716 with header continuation '\'
        using var msGoodEd = new MemoryStream();
        void WriteGood(byte[] data)
        {
            var lenBytes = BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness((uint)data.Length));
            msGoodEd.Write(lenBytes);
            msGoodEd.Write(data);
        }
        WriteGood(Encoding.ASCII.GetBytes("ssh-ed25519"));
        WriteGood(Enumerable.Repeat((byte)0x42, 32).ToArray());
        var b64 = Convert.ToBase64String(msGoodEd.ToArray());
        var rfc4716 = $"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"very long comment \\\ncontinuation line without colon\"\n{b64}\n---- END SSH2 PUBLIC KEY ----";
        SshKeyConverter.ParseAndNormalizeKey(rfc4716).IsSuccess.Should().BeTrue("RFC 4716 multi-line header continuation ending with '\\' must not corrupt Base64 payload");
    }

    private sealed class FaultingReadStream : Stream
    {
        private readonly byte[] _chunk;
        private bool _sentOnce;

        public FaultingReadStream(byte[] chunk) => _chunk = chunk;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (!_sentOnce)
            {
                _sentOnce = true;
                int n = Math.Min(count, _chunk.Length);
                Array.Copy(_chunk, 0, buffer, offset, n);
                return n;
            }
            throw new IOException("Simulated network disconnect mid-upload");
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_sentOnce)
            {
                _sentOnce = true;
                int n = Math.Min(buffer.Length, _chunk.Length);
                _chunk.AsSpan(0, n).CopyTo(buffer.Span);
                return ValueTask.FromResult(n);
            }
            throw new IOException("Simulated network disconnect mid-upload");
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ProbeableSessionService : SftpSessionService
    {
        public int MockServicePid { get; set; }
        public List<TcpConnectionEntry>? MockTcpConnections { get; set; }
        public List<(int Pid, string Name)>? MockChildProcesses { get; set; }
        public Dictionary<int, (string ProcessName, DateTime StartTime, long WorkingSet)> MockProcessDetails { get; } = new();
        public Dictionary<int, string> MockProcessUsernames { get; } = new();

        public ProbeableSessionService(ISshEventLogService eventLogService)
            : base(NullLogger<SftpSessionService>.Instance, Substitute.For<IAuditService>(), null, eventLogService)
        {
        }

        public override int GetSshdServicePid() => MockServicePid > 0 ? MockServicePid : base.GetSshdServicePid();
        protected internal override List<TcpConnectionEntry> GetTcpConnectionsWin32() => MockTcpConnections ?? new();
        protected internal override List<(int Pid, string Name)> FindChildProcesses(int parentPid) => MockChildProcesses ?? new();
        protected internal override bool TryGetProcessDetails(int pid, out string processName, out DateTime startTime, out long workingSet)
        {
            if (MockProcessDetails.TryGetValue(pid, out var d))
            {
                processName = d.ProcessName;
                startTime = d.StartTime;
                workingSet = d.WorkingSet;
                return true;
            }
            processName = string.Empty;
            startTime = DateTime.UtcNow;
            workingSet = 0;
            return false;
        }
        protected internal override string GetProcessUsername(int pid) =>
            MockProcessUsernames.TryGetValue(pid, out var u) ? u : "Unknown";
        protected internal override List<(int Pid, string Username, DateTime StartTime)> FindRunningSessionUsers(int masterPid) => new();
    }
}
