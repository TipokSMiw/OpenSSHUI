using System.Net;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NSubstitute;
using OpensshUI.Data;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Auth;
using OpensshUI.Services.Files;
using OpensshUI.Services.Groups;
using OpensshUI.Services.Localization;
using OpensshUI.Services.OpenSsh;
using OpensshUI.Services.Security;
using OpensshUI.Services.UI;
using OpensshUI.Services.Users;

namespace OpensshUI.Tests;

public class ProgramIntegrationTests : IDisposable
{
    private readonly string _tempRoot;

    public ProgramIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"OpensshUI_IntTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch
        {
            // Ignore SQLite file lock cleanup on Windows
        }
    }

    private WebApplicationFactory<Program> CreateFactory()
    {
        var dbPath = Path.Combine(_tempRoot, "app_data", "test_sftp_admin.db");
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseContentRoot(_tempRoot);
            builder.UseEnvironment("Production");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:DefaultConnection"] = $"Data Source={dbPath}",
                    ["SftpSettings:SftpRoot"] = Path.Combine(_tempRoot, "SFTPRoot"),
                    ["SftpSettings:KeysPath"] = Path.Combine(_tempRoot, "ssh", "keys"),
                    ["SftpSettings:SshdConfigPath"] = Path.Combine(_tempRoot, "ssh", "sshd_config"),
                    ["SecuritySettings:RequireHttps"] = "false"
                });
            });
            builder.ConfigureServices(services =>
            {
                var aclMock = Substitute.For<INtfsAclService>();
                services.RemoveAll<INtfsAclService>();
                services.AddSingleton(aclMock);

                var sshMock = Substitute.For<IOpenSshServiceManager>();
                sshMock.GetStatus().Returns(new ServiceStatusInfo { IsInstalled = false, Status = "Stopped", ServiceName = "sshd" });
                sshMock.GetAgentStatus().Returns(new ServiceStatusInfo { IsInstalled = false, Status = "Stopped", ServiceName = "ssh-agent" });
                services.RemoveAll<IOpenSshServiceManager>();
                services.AddSingleton(sshMock);
            });
        });
    }

    [Fact]
    public async Task Application_Starts_ResolvesAllServices_And_InitializesSqliteWal()
    {
        using var factory = CreateFactory();
        using var scope = factory.Services.CreateScope();
        var sp = scope.ServiceProvider;

        sp.GetRequiredService<IProtectionService>().Should().NotBeNull();
        sp.GetRequiredService<IAuditService>().Should().NotBeNull();
        sp.GetRequiredService<ILdapAuthService>().Should().NotBeNull();
        sp.GetRequiredService<IWebAdminService>().Should().NotBeNull();
        sp.GetRequiredService<UserSessionState>().Should().NotBeNull();
        sp.GetRequiredService<ILocalizationService>().Should().NotBeNull();
        sp.GetRequiredService<IToastService>().Should().NotBeNull();
        sp.GetRequiredService<ISshdConfigService>().Should().NotBeNull();
        sp.GetRequiredService<INtfsAclService>().Should().NotBeNull();
        sp.GetRequiredService<INativeAclProvisioner>().Should().NotBeNull();
        sp.GetRequiredService<IWindowsUserManager>().Should().NotBeNull();
        sp.GetRequiredService<IOpenSshServiceManager>().Should().NotBeNull();
        sp.GetRequiredService<ISshEventLogService>().Should().NotBeNull();
        sp.GetRequiredService<IOpenSshLogService>().Should().NotBeNull();
        sp.GetRequiredService<ISftpSessionService>().Should().NotBeNull();
        sp.GetRequiredService<ISshKeyGenerator>().Should().NotBeNull();
        sp.GetRequiredService<ISecureFileBrowserService>().Should().NotBeNull();
        sp.GetRequiredService<ISftpGroupService>().Should().NotBeNull();
        sp.GetRequiredService<ISftpUserService>().Should().NotBeNull();

        var dbFactory = sp.GetRequiredService<IDbContextFactory<AppDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        (await db.LdapConfigs.CountAsync()).Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task HttpGet_Root_ReturnsOk_WithOwaspSecurityHeaders()
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.TryGetValues("X-Content-Type-Options", out var nosniff).Should().BeTrue();
        nosniff.Should().Contain("nosniff");
        response.Headers.TryGetValues("X-Frame-Options", out var xfo).Should().BeTrue();
        xfo.Should().Contain("DENY");
        response.Headers.TryGetValues("Referrer-Policy", out var rp).Should().BeTrue();
        rp.Should().Contain("strict-origin-when-cross-origin");
        response.Headers.TryGetValues("Permissions-Policy", out _).Should().BeTrue();
        response.Headers.TryGetValues("Content-Security-Policy", out var csp).Should().BeTrue();
        csp!.First().Should().Contain("script-src 'self'").And.Contain("frame-ancestors 'none'");
    }
}
