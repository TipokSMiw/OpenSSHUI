using Bunit;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Models;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Auth;
using OpensshUI.Services.Files;
using OpensshUI.Services.Groups;
using OpensshUI.Services.Localization;
using OpensshUI.Services.OpenSsh;
using OpensshUI.Services.UI;
using OpensshUI.Services.Users;

namespace OpensshUI.Tests.UI;

public abstract class BunitTestBase : BunitContext
{
    protected ISftpUserService UserService { get; }
    protected ISftpGroupService GroupService { get; }
    protected IOpenSshServiceManager SshManager { get; }
    protected ISftpSessionService SessionService { get; }
    protected ISecureFileBrowserService FileBrowser { get; }
    protected IAuditService AuditService { get; }
    protected IWebAdminService WebAdminService { get; }
    protected ILdapAuthService LdapAuth { get; }
    protected ISshdConfigService SshdConfig { get; }
    protected INtfsAclService NtfsAcl { get; }
    protected INativeAclProvisioner AclProvisioner { get; }
    protected ISshKeyGenerator KeyGenerator { get; }
    protected ISshEventLogService EventLogService { get; }
    protected IOpenSshLogService OpenSshLogService { get; }
    protected IToastService ToastService { get; }
    protected ILocalizationService Localizer { get; }
    protected UserSessionState SessionState { get; }

    protected BunitTestBase()
    {
        UserSessionState.ClearAllOverrides();
        JSInterop.Mode = JSRuntimeMode.Loose;

        UserService = Substitute.For<ISftpUserService>();
        GroupService = Substitute.For<ISftpGroupService>();
        SshManager = Substitute.For<IOpenSshServiceManager>();
        SessionService = Substitute.For<ISftpSessionService>();
        FileBrowser = Substitute.For<ISecureFileBrowserService>();
        AuditService = Substitute.For<IAuditService>();
        WebAdminService = Substitute.For<IWebAdminService>();
        LdapAuth = Substitute.For<ILdapAuthService>();
        SshdConfig = Substitute.For<ISshdConfigService>();
        NtfsAcl = Substitute.For<INtfsAclService>();
        AclProvisioner = Substitute.For<INativeAclProvisioner>();
        KeyGenerator = Substitute.For<ISshKeyGenerator>();
        EventLogService = Substitute.For<ISshEventLogService>();
        OpenSshLogService = Substitute.For<IOpenSshLogService>();
        ToastService = new ToastService();
        Localizer = new LocalizationService();
        SessionState = new UserSessionState();

        // Sensible defaults so pages render cleanly on initial load
        UserService.GetAllUsersAsync().Returns(new List<SftpUser>());
        GroupService.GetAllGroupsAsync().Returns(new List<SftpGroup>());
        SshManager.GetStatus().Returns(new ServiceStatusInfo { IsInstalled = true, Status = "Running", CanStop = true, HasZeroConfigBlock = true, ServiceName = "sshd" });
        SshManager.GetAgentStatus().Returns(new ServiceStatusInfo { IsInstalled = true, Status = "Stopped", CanStart = true, ServiceName = "ssh-agent" });
        SshManager.SftpRoot.Returns(@"C:\SFTPRoot");
        SshManager.KeysPath.Returns(@"C:\ProgramData\ssh\keys");
        SshManager.ConfigPath.Returns(@"C:\ProgramData\ssh\sshd_config");
        SessionService.GetActiveSessionsAsync(Arg.Any<bool>()).Returns(new SftpSessionOverview());
        FileBrowser.GetTotalUserStorageBytes(Arg.Any<string>()).Returns(0L);
        FileBrowser.GetTotalUserStorageBytesAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(0L);
        FileBrowser.ListItemsAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(new List<FileItemInfo>());
        FileBrowser.ListGroupItemsAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(new List<FileItemInfo>());
        AuditService.GetRecentLogsAsync(Arg.Any<int>()).Returns(new List<AuditLog>());
        AuditService.QueryLogsAsync(Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<DateTime?>(), Arg.Any<DateTime?>()).Returns(new List<AuditLog>());
        WebAdminService.GetAllAdminsAsync().Returns(new List<WebAdminUser>());
        LdapAuth.GetConfigAsync().Returns(new LdapConfig());
        LdapAuth.IsUsingDefaultFallbackPasswordAsync().Returns(false);
        SshdConfig.GetConcurrencySettings(Arg.Any<string?>()).Returns(new SshdConcurrencySettings());
        EventLogService.GetLogsAsync(Arg.Any<SshLogFilter>()).Returns(new OpenSshLogQueryResult());
        OpenSshLogService.GetLogsAsync(Arg.Any<SshLogFilter>()).Returns(new OpenSshLogQueryResult());

        Services.AddSingleton(UserService);
        Services.AddSingleton(GroupService);
        Services.AddSingleton(SshManager);
        Services.AddSingleton(SessionService);
        Services.AddSingleton(FileBrowser);
        Services.AddSingleton(AuditService);
        Services.AddSingleton(WebAdminService);
        Services.AddSingleton(LdapAuth);
        Services.AddSingleton(SshdConfig);
        Services.AddSingleton(NtfsAcl);
        Services.AddSingleton(AclProvisioner);
        Services.AddSingleton(KeyGenerator);
        Services.AddSingleton(EventLogService);
        Services.AddSingleton(OpenSshLogService);
        Services.AddSingleton(ToastService);
        Services.AddSingleton(Localizer);
        Services.AddSingleton(SessionState);
        Services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor());
        Services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
    }

    protected void SignInAs(WebAdminRole role, string username = "admin")
    {
        SessionState.SetUser(username, $"{role} User", isAdmin: true, role: role);
    }
}
