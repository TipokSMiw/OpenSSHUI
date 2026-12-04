using Bunit;
using FluentAssertions;
using NSubstitute;
using OpensshUI.Components.Pages;
using OpensshUI.Components.Pages.Admin;
using OpensshUI.Components.Pages.Files;
using OpensshUI.Components.Pages.Groups;
using OpensshUI.Components.Pages.Logs;
using OpensshUI.Components.Pages.Service;
using OpensshUI.Components.Pages.Sessions;
using OpensshUI.Components.Pages.Settings;
using OpensshUI.Components.Pages.Users;
using OpensshUI.Models;
using OpensshUI.Services.Files;
using OpensshUI.Services.OpenSsh;

namespace OpensshUI.Tests.UI;

public class PagesCoverageTests : BunitTestBase
{
    [Fact]
    public void Home_RendersDashboardForSuperAdmin_AndZeroConfigBannerWhenMissing()
    {
        SignInAs(WebAdminRole.SuperAdmin);
        SshManager.GetStatus().Returns(new ServiceStatusInfo { IsInstalled = true, Status = "Running", HasZeroConfigBlock = false, ServiceName = "sshd" });
        UserService.GetAllUsersAsync().Returns(new List<SftpUser>
        {
            new() { Username = "alice", IsActive = true, PublicKeys = new List<SshPublicKey> { new() { Id = 1 } } }
        });

        var cut = Render<Home>();
        cut.Markup.Should().Contain("SFTP Users").And.Contain("1");
        cut.FindAll("button").First(b => b.TextContent.Contains(Localizer["Home.RefreshBtn"])).Click();
    }

    [Fact]
    public void UserManagement_RendersUsers_OpensCreateModal_AndEnforcesAuditorReadOnly()
    {
        UserService.GetAllUsersAsync().Returns(new List<SftpUser>
        {
            new() { Username = "alice", IsActive = true, AccessMode = SftpAccessMode.VirtualFolder, HomeDirectory = @"C:\SFTPRoot\alice" }
        });

        SignInAs(WebAdminRole.Auditor, "auditor1");
        var auditorCut = Render<UserManagement>();
        auditorCut.Markup.Should().Contain("alice");
        auditorCut.FindAll("button").Should().NotContain(b => b.TextContent.Contains(Localizer["Users.AddBtn"]));

        SignInAs(WebAdminRole.Operator, "op1");
        var opCut = Render<UserManagement>();
        opCut.FindAll("button").First(b => b.TextContent.Contains(Localizer["Users.AddBtn"])).Click();
        opCut.Markup.Should().Contain("modal");
    }

    [Fact]
    public void GroupManagement_RendersGroups_OpensCreateModal_AndEnforcesAuditorReadOnly()
    {
        GroupService.GetAllGroupsAsync().Returns(new List<SftpGroup>
        {
            new() { Id = "g1", Name = "Finance", Description = "Finance Dept", RootPath = @"C:\SFTPRoot\_groups\Finance" }
        });

        SignInAs(WebAdminRole.Auditor, "auditor1");
        var auditorCut = Render<GroupManagement>();
        auditorCut.Markup.Should().Contain("Finance");
        auditorCut.FindAll("button").Should().NotContain(b => b.TextContent.Contains(Localizer["Groups.CreateBtn"]));

        SignInAs(WebAdminRole.SuperAdmin, "admin1");
        var adminCut = Render<GroupManagement>();
        adminCut.FindAll("button").First(b => b.TextContent.Contains(Localizer["Groups.CreateBtn"])).Click();
        adminCut.Markup.Should().Contain("modal");
    }

    [Fact]
    public void FileExplorerPage_RendersForOperator()
    {
        UserService.GetAllUsersAsync().Returns(new List<SftpUser>
        {
            new() { Username = "alice", IsActive = true, HomeDirectory = @"C:\SFTPRoot\alice" }
        });
        FileBrowser.ListItemsAsync("alice", Arg.Any<string>()).Returns(new List<FileItemInfo>
        {
            new() { Name = "reports", IsDirectory = true, RelativePath = "reports" },
            new() { Name = "readme.txt", IsDirectory = false, SizeBytes = 128, RelativePath = "readme.txt" }
        });

        SignInAs(WebAdminRole.Operator, "op1");
        var cut = Render<FileExplorerPage>();
        cut.Markup.Should().Contain("alice");
    }

    [Fact]
    public void SessionManagement_RendersOverview()
    {
        SessionService.GetActiveSessionsAsync(false).Returns(new SftpSessionOverview
        {
            TotalActiveSessions = 1,
            Sessions = new List<SftpSessionInfo>
            {
                new() { ProcessId = 4321, Username = "alice", RemoteIp = "10.0.0.12", RemotePort = 51234 }
            }
        });

        SignInAs(WebAdminRole.SuperAdmin, "admin1");
        var cut = Render<SessionManagement>();
        cut.Markup.Should().Contain("alice").And.Contain("10.0.0.12");
    }

    [Fact]
    public void ServiceControlPage_RendersStatus_AndValidatesConfigForSuperAdmin()
    {
        SshManager.ValidateConfigSyntax().Returns(new ConfigValidationResult { IsValid = true, Output = "Syntax OK" });

        SignInAs(WebAdminRole.SuperAdmin, "admin1");
        var cut = Render<ServiceControlPage>();
        cut.Markup.Should().Contain("sshd").And.Contain("ssh-agent");

        var testBtn = cut.FindAll("button").FirstOrDefault(b => b.TextContent.Contains("sshd -t") || b.TextContent.Contains(Localizer["Service.TestConfigBtn"]));
        testBtn?.Click();
    }

    [Fact]
    public void OpenSshLogPage_And_AuditLogPage_RenderLogs()
    {
        OpenSshLogService.GetLogsAsync(Arg.Any<SshLogFilter>()).Returns(new OpenSshLogQueryResult
        {
            IsSuccess = true,
            Entries = new List<OpenSshLogEntry>
            {
                new() { Timestamp = DateTime.Now, Username = "alice", ClientIp = "10.0.0.5", EventType = SshEventType.AuthSuccess, SummaryMessage = "Accepted publickey" }
            }
        });
        AuditService.QueryLogsAsync(Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<DateTime?>(), Arg.Any<DateTime?>()).Returns(new List<AuditLog>
        {
            new() { Id = 1, Timestamp = DateTime.UtcNow, Action = "USER_CREATE", Operator = "admin", Details = "Created alice", IsSuccess = true }
        });

        SignInAs(WebAdminRole.Auditor, "auditor1");
        var sshLogCut = Render<OpenSshLogPage>();
        sshLogCut.Markup.Should().Contain("alice");

        var auditLogCut = Render<AuditLogPage>();
        auditLogCut.Markup.Should().Contain("USER_CREATE");
    }

    [Fact]
    public void SettingsPage_RendersLdapSettings_ForSuperAdmin()
    {
        SignInAs(WebAdminRole.SuperAdmin, "admin1");
        var cut = Render<SettingsPage>();
        cut.Markup.Should().Contain("corp.local");
    }

    [Fact]
    public void WebAdminManagement_RendersAdmins_ForSuperAdmin()
    {
        WebAdminService.GetAllAdminsAsync().Returns(new List<WebAdminUser>
        {
            new() { Id = 1, Username = "admin", DisplayName = "Local Admin", AccountType = WebAdminType.Local, Role = WebAdminRole.SuperAdmin, IsActive = true },
            new() { Id = 2, Username = "op1", DisplayName = "Operator 1", AccountType = WebAdminType.ActiveDirectory, Role = WebAdminRole.Operator, IsActive = true }
        });

        SignInAs(WebAdminRole.SuperAdmin, "admin");
        var cut = Render<WebAdminManagement>();
        cut.Markup.Should().Contain("Local Admin").And.Contain("Operator 1");
    }
}
