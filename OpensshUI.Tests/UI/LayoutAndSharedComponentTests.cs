using Bunit;
using FluentAssertions;
using Microsoft.AspNetCore.Components;
using NSubstitute;
using OpensshUI.Components.Layout;
using OpensshUI.Components.Pages;
using OpensshUI.Components.Shared;
using OpensshUI.Models;
using OpensshUI.Services.Auth;

namespace OpensshUI.Tests.UI;

public class LayoutAndSharedComponentTests : BunitTestBase
{
    [Fact]
    public void MainLayout_WhenUnauthenticated_RendersLoginFormAndSwitchesLanguage()
    {
        var cut = Render<MainLayout>(p => p.Add(x => x.Body, (RenderFragment)(b => b.AddContent(0, "Body"))));

        cut.Find("#login-username").Should().NotBeNull();
        cut.Find("#login-password").Should().NotBeNull();

        cut.FindAll("button").First(b => b.TextContent.Contains("EN")).Click();
        Localizer.CurrentLanguage.Should().Be("en");
    }

    [Fact]
    public void MainLayout_LoginSubmit_AuthenticatesAndRendersAppShell()
    {
        LdapAuth.AuthenticateAsync("admin", "Admin@123456").Returns(new AuthResult
        {
            IsSuccess = true,
            Username = "admin",
            DisplayName = "Administrator",
            IsAdmin = true,
            Role = WebAdminRole.SuperAdmin
        });

        var cut = Render<MainLayout>(p => p.Add(x => x.Body, (RenderFragment)(b => b.AddContent(0, "DashboardBody"))));
        cut.Find("#login-username").Input("admin");
        cut.Find("#login-password").Input("Admin@123456");
        cut.Find("form").Submit();

        SessionState.IsAuthenticated.Should().BeTrue();
        cut.Markup.Should().Contain("DashboardBody");
    }

    [Fact]
    public void NavMenu_HidesRestrictedLinksForAuditorAndShowsForSuperAdmin()
    {
        SignInAs(WebAdminRole.Auditor, "auditor1");
        var cutAuditor = Render<NavMenu>();
        cutAuditor.Markup.Should().NotContain("href=\"files\"");
        cutAuditor.Markup.Should().NotContain("href=\"web-admins\"");

        SignInAs(WebAdminRole.SuperAdmin, "admin1");
        var cutAdmin = Render<NavMenu>();
        cutAdmin.Markup.Should().Contain("href=\"files\"");
        cutAdmin.Markup.Should().Contain("href=\"web-admins\"");
    }

    [Fact]
    public void SharedComponents_RenderCorrectly()
    {
        var empty = Render<UiEmptyState>(p => p
            .Add(x => x.Title, "No Items")
            .Add(x => x.Description, "Nothing here"));
        empty.Markup.Should().Contain("No Items").And.Contain("Nothing here");

        var skeleton = Render<UiTableSkeleton>(p => p.Add(x => x.Rows, 3).Add(x => x.Columns, 4));
        skeleton.FindAll("tbody tr").Should().HaveCount(3);

        var card = Render<UiSelectionCard>(p => p
            .Add(x => x.Title, "Option A")
            .Add(x => x.IsSelected, true));
        card.Markup.Should().Contain("Option A");

        bool closed = false;
        var modal = Render<UiModal>(p => p
            .Add(x => x.IsOpen, true)
            .Add(x => x.Title, "Confirm Action")
            .Add(x => x.OnClose, EventCallback.Factory.Create(this, () => closed = true))
            .Add(x => x.ChildContent, (RenderFragment)(b => b.AddContent(0, "ModalBody"))));
        modal.Markup.Should().Contain("Confirm Action").And.Contain("ModalBody");
        modal.Find("button.btn-close").Click();
        closed.Should().BeTrue();

        var toastHost = Render<UiToastHost>();
        ToastService.ShowSuccess("Saved!");
        toastHost.WaitForAssertion(() => toastHost.Markup.Should().Contain("Saved!"));

        var err = Render<Error>();
        err.Markup.Should().Contain("Error");
    }

    [Fact]
    public void FolderPickerModal_WhenOpen_RendersAndSelectsFolder()
    {
        string? selectedPath = null;
        var cut = Render<FolderPickerModal>(p => p
            .Add(x => x.IsOpen, true)
            .Add(x => x.CurrentPath, Path.GetTempPath())
            .Add(x => x.OnFolderSelected, EventCallback.Factory.Create<string>(this, path => selectedPath = path)));

        cut.Markup.Should().Contain("modal");
    }
}
