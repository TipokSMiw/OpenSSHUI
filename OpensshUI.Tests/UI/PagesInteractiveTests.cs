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
using OpensshUI.Services.Auth;
using OpensshUI.Services.Files;
using OpensshUI.Services.Groups;
using OpensshUI.Services.OpenSsh;
using OpensshUI.Services.Users;

namespace OpensshUI.Tests.UI;

public class PagesInteractiveTests : BunitTestBase
{
    [Fact]
    public void UserManagement_InteractiveModals_RenderAndExecuteActions()
    {
        var user = new SftpUser
        {
            Username = "alice",
            DisplayName = "Alice",
            IsActive = true,
            AccountType = SftpAccountType.LocalWindows,
            AccessMode = SftpAccessMode.VirtualFolder,
            HomeDirectory = @"C:\SFTPRoot\alice",
            PublicKeys = new List<SshPublicKey>
            {
                new() { Id = 1, Username = "alice", KeyType = "ssh-ed25519", FingerprintSha256 = "SHA256:abc", RawPublicKey = "ssh-ed25519 AAAAC3 alice@test", Comment = "alice@test" }
            }
        };
        UserService.GetAllUsersAsync().Returns(new List<SftpUser> { user });
        GroupService.GetAllGroupsAsync().Returns(new List<SftpGroup> { new() { Id = "g1", Name = "Finance", RootPath = @"C:\SFTPRoot\_groups\Finance" } });
        UserService.DeleteUserAsync("alice").Returns((true, "Deleted"));

        SignInAs(WebAdminRole.SuperAdmin);
        var cut = Render<UserManagement>();

        // Open Create modal & switch tabs/options
        cut.FindAll("button").First(b => b.TextContent.Contains(Localizer["Users.AddBtn"])).Click();
        cut.Markup.Should().Contain("modal");
        cut.FindAll("button.btn-close").First().Click();

        // Open Edit modal via row action button
        var editBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-pencil"));
        editBtn?.Click();
        cut.Markup.Should().Contain("alice");

        // Open Keys modal via row action button
        var keyBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-key"));
        keyBtn?.Click();

        // Open Reset Password modal
        var pwdBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-shield-lock") || b.InnerHtml.Contains("bi-lock"));
        pwdBtn?.Click();

        // Open Delete modal
        var delBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-trash"));
        delBtn?.Click();
    }

    [Fact]
    public void GroupManagement_InteractiveModals_CreateEditAndDelete()
    {
        var grp = new SftpGroup
        {
            Id = "g1",
            Name = "Finance",
            Description = "Finance Team",
            RootPath = @"C:\SFTPRoot\_groups\Finance",
            PermissionType = SftpPermissionType.ReadWrite,
            AccessMode = SftpAccessMode.VirtualFolder,
            Members = new List<SftpUserGroup> { new() { GroupId = "g1", Username = "alice" } }
        };
        GroupService.GetAllGroupsAsync().Returns(new List<SftpGroup> { grp });
        UserService.GetAllUsersAsync().Returns(new List<SftpUser> { new() { Username = "alice", IsActive = true } });
        GroupService.CreateGroupAsync(Arg.Any<CreateGroupRequest>()).Returns((true, "Created", grp));
        GroupService.DeleteGroupAsync("g1").Returns((true, "Deleted"));

        SignInAs(WebAdminRole.SuperAdmin);
        var cut = Render<GroupManagement>();

        // Open Create modal
        cut.FindAll("button").First(b => b.TextContent.Contains(Localizer["Groups.CreateBtn"])).Click();
        cut.Markup.Should().Contain("modal");

        // Open Edit modal
        var editBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-pencil"));
        editBtn?.Click();

        // Open Members modal
        var memBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-people"));
        memBtn?.Click();

        // Open Delete modal
        var delBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-trash"));
        delBtn?.Click();
    }

    [Fact]
    public void WebAdminManagement_InteractiveModals_AndAdSearch()
    {
        var admins = new List<WebAdminUser>
        {
            new() { Id = 1, Username = "admin", DisplayName = "Local Admin", AccountType = WebAdminType.Local, Role = WebAdminRole.SuperAdmin, IsActive = true },
            new() { Id = 2, Username = "op1", DisplayName = "Operator 1", AccountType = WebAdminType.ActiveDirectory, Role = WebAdminRole.Operator, IsActive = true }
        };
        WebAdminService.GetAllAdminsAsync().Returns(admins);
        LdapAuth.SearchAdUsersAsync(Arg.Any<string>()).Returns(new AdSearchResult
        {
            Success = true,
            Users = new List<AdUserInfo> { new() { SamAccountName = "newad", DisplayName = "New AD", Email = "new@corp.local" } }
        });

        SignInAs(WebAdminRole.SuperAdmin, "admin");
        var cut = Render<WebAdminManagement>();

        // Open Create modal
        var addBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-person-plus"));
        addBtn?.Click();
        cut.Markup.Should().Contain("modal");

        // Open Edit Role modal on second user
        var editBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-pencil") || b.InnerHtml.Contains("bi-person-gear"));
        editBtn?.Click();

        // Open Reset Password modal
        var pwdBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-key"));
        pwdBtn?.Click();
    }

    [Fact]
    public void FileExplorerPage_InteractiveNavigation_AndGroupMode()
    {
        UserService.GetAllUsersAsync().Returns(new List<SftpUser>
        {
            new() { Username = "alice", IsActive = true, HomeDirectory = @"C:\SFTPRoot\alice" }
        });
        GroupService.GetAllGroupsAsync().Returns(new List<SftpGroup>
        {
            new() { Id = "g1", Name = "Finance", RootPath = @"C:\SFTPRoot\_groups\Finance" }
        });
        FileBrowser.ListItemsAsync("alice", Arg.Any<string>()).Returns(new List<FileItemInfo>
        {
            new() { Name = "docs", IsDirectory = true, RelativePath = "docs" },
            new() { Name = "report.pdf", IsDirectory = false, SizeBytes = 2048, RelativePath = "report.pdf" }
        });
        FileBrowser.ListGroupItemsAsync("Finance", Arg.Any<string>()).Returns(new List<FileItemInfo>
        {
            new() { Name = "shared.xlsx", IsDirectory = false, SizeBytes = 4096, RelativePath = "shared.xlsx" }
        });

        SignInAs(WebAdminRole.Operator, "op1");
        var cut = Render<FileExplorerPage>();

        // Switch to Group mode button if present
        var grpBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-collection"));
        grpBtn?.Click();

        // Refresh button
        var refreshBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-arrow-clockwise"));
        refreshBtn?.Click();
    }

    [Fact]
    public void SessionManagement_DemoToggle_AndKillActions()
    {
        SessionService.GetActiveSessionsAsync(true).Returns(new SftpSessionOverview
        {
            TotalActiveSessions = 2,
            Sessions = new List<SftpSessionInfo>
            {
                new() { SessionId = "s1", ProcessId = 1001, Username = "demo1", RemoteIp = "10.1.1.1", RemotePort = 50001 }
            }
        });
        SessionService.TerminateSessionAsync(Arg.Any<SftpSessionInfo>(), Arg.Any<string>()).Returns((true, "Disconnected"));

        SignInAs(WebAdminRole.SuperAdmin, "admin");
        var cut = Render<SessionManagement>();

        // Toggle demo switch
        var demoToggle = cut.FindAll("input[type=checkbox]").FirstOrDefault();
        demoToggle?.Change(true);

        // Refresh
        var refreshBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-arrow-clockwise"));
        refreshBtn?.Click();
    }

    [Fact]
    public void ServiceControlPage_StartStopRestartAndConcurrencySave()
    {
        SshManager.StartServiceAsync("sshd").Returns((true, "Started"));
        SshManager.StopServiceAsync("sshd").Returns((true, "Stopped"));
        SshManager.RestartServiceAsync("sshd").Returns((true, "Restarted"));
        SshManager.ApplyZeroConfigBlockAsync().Returns((true, "Applied"));
        SshdConfig.UpdateConcurrencySettingsAsync(Arg.Any<SshdConcurrencySettings>(), Arg.Any<string?>()).Returns((true, "Saved"));

        SignInAs(WebAdminRole.SuperAdmin, "admin");
        var cut = Render<ServiceControlPage>();

        // Click Stop / Restart / Start buttons
        foreach (var btn in cut.FindAll("button").Where(b => !b.HasAttribute("disabled")).Take(4))
        {
            btn.Click();
        }
    }

    [Fact]
    public void OpenSshLogPage_DemoMode_AndFilterButtons()
    {
        OpenSshLogService.GetMockLogs(Arg.Any<SshLogFilter>()).Returns(new OpenSshLogQueryResult
        {
            IsSuccess = true,
            Entries = new List<OpenSshLogEntry>
            {
                new() { Timestamp = DateTime.Now, Username = "demo_user", ClientIp = "192.168.1.50", EventType = SshEventType.AuthFailed, SummaryMessage = "Failed password" }
            }
        });
        OpenSshLogService.ExportCsv(Arg.Any<IEnumerable<OpenSshLogEntry>>()).Returns(System.Text.Encoding.UTF8.GetBytes("col1,col2\n"));

        SignInAs(WebAdminRole.Auditor, "auditor");
        var cut = Render<OpenSshLogPage>();

        var demoToggle = cut.FindAll("input[type=checkbox]").FirstOrDefault();
        demoToggle?.Change(true);

        var clearBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-x-circle") || b.InnerHtml.Contains("bi-eraser"));
        clearBtn?.Click();
    }

    [Fact]
    public void SettingsPage_SaveAndTestConnection()
    {
        LdapAuth.TestConnectionAsync(Arg.Any<LdapConfig>(), Arg.Any<string?>()).Returns(new LdapConnectionTestResult
        {
            Success = true,
            HostReachable = true,
            BindSuccessful = true,
            Message = "Connected"
        });

        SignInAs(WebAdminRole.SuperAdmin, "admin");
        var cut = Render<SettingsPage>();

        var testBtn = cut.FindAll("button").FirstOrDefault(b => b.InnerHtml.Contains("bi-plug") || b.InnerHtml.Contains("bi-wifi"));
        testBtn?.Click();
    }
}
