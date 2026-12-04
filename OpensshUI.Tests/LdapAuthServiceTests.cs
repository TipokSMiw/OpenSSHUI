using System.DirectoryServices.Protocols;
using System.Net;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Data;
using OpensshUI.Models;
using OpensshUI.Services.Auth;
using OpensshUI.Services.Security;

namespace OpensshUI.Tests;

[Collection("LdapRateLimitSequential")]
public class LdapAuthServiceTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<AppDbContext> _dbFactory;
    private readonly IProtectionService _protection;
    private readonly ILdapConnectionAdapter _ldapAdapter;
    private readonly LdapAuthService _sut;

    public LdapAuthServiceTests()
    {
        LdapAuthService.ClearAllLoginAttempts();

        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;

        _dbFactory = new TestDbContextFactory(options);
        using var db = _dbFactory.CreateDbContext();
        db.Database.EnsureCreated();

        _protection = Substitute.For<IProtectionService>();
        _protection.Protect(Arg.Any<string?>()).Returns(x => x.Arg<string?>() is null ? null : $"ENC:{x.Arg<string?>()}");
        _protection.Unprotect(Arg.Any<string?>()).Returns(x =>
        {
            var val = x.Arg<string?>();
            return val != null && val.StartsWith("ENC:", StringComparison.Ordinal) ? val[4..] : val;
        });

        _ldapAdapter = Substitute.For<ILdapConnectionAdapter>();
        _sut = new LdapAuthService(
            _dbFactory,
            _protection,
            NullLogger<LdapAuthService>.Instance,
            null,
            _ => _ldapAdapter,
            (_, _) => true);
    }

    public void Dispose()
    {
        LdapAuthService.ClearAllLoginAttempts();
        _connection.Dispose();
    }

    private sealed class TestDbContextFactory(DbContextOptions<AppDbContext> options) : IDbContextFactory<AppDbContext>
    {
        public AppDbContext CreateDbContext() => new(options);
    }

    [Fact]
    public async Task AuthenticateAsync_EmptyCredentials_ReturnsFailure()
    {
        var res = await _sut.AuthenticateAsync("", "");
        res.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task AuthenticateAsync_FallbackAdmin_SuccessAndWrongPasswordLockout()
    {
        var config = await _sut.GetConfigAsync();
        config.IsLdapEnabled = false;
        config.FallbackAdminUsername = "fallback_lockout_test";
        await _sut.SaveConfigAsync(config);

        var ok = await _sut.AuthenticateAsync("fallback_lockout_test", "Admin@123456");
        ok.IsSuccess.Should().BeTrue();
        ok.Role.Should().Be(WebAdminRole.SuperAdmin);

        for (int i = 0; i < 5; i++)
        {
            var fail = await _sut.AuthenticateAsync("fallback_lockout_test", "WrongPassword!");
            fail.IsSuccess.Should().BeFalse();
        }

        var locked = await _sut.AuthenticateAsync("fallback_lockout_test", "Admin@123456");
        locked.IsSuccess.Should().BeFalse();
        locked.ErrorMessage.Should().Contain("5");
    }

    [Fact]
    public async Task AuthenticateAsync_LdapEnabled_DirectGroupMembership_GrantsAccess()
    {
        var config = await _sut.GetConfigAsync();
        config.IsLdapEnabled = true;
        config.Server = "dc01.corp.local";
        config.Port = 389;
        config.BaseDn = "DC=corp,DC=local";
        config.AdminGroup = "SFTP-Admins";
        await _sut.SaveConfigAsync(config);

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.WebAdminUsers.Add(new WebAdminUser
            {
                Username = "jdoe",
                AccountType = WebAdminType.ActiveDirectory,
                Role = WebAdminRole.Operator,
                IsActive = true
            });
            await db.SaveChangesAsync();
        }

        _ldapAdapter.Search("DC=corp,DC=local", Arg.Any<string>(), SearchScope.Subtree, 5, "memberOf")
            .Returns(new List<LdapSearchEntry>
            {
                new("CN=John Doe,DC=corp,DC=local", new Dictionary<string, List<string>>
                {
                    ["memberOf"] = new() { "CN=SFTP-Admins,OU=Groups,DC=corp,DC=local" }
                })
            });

        var res = await _sut.AuthenticateAsync(@"CORP\jdoe", "UserPass123!");
        res.IsSuccess.Should().BeTrue();
        res.Username.Should().Be("jdoe");
        res.Role.Should().Be(WebAdminRole.Operator);
    }

    [Fact]
    public async Task AuthenticateAsync_LdapEnabled_NotInWebAdminAndBlankAdminGroup_DeniesC8()
    {
        var config = await _sut.GetConfigAsync();
        config.IsLdapEnabled = true;
        config.Server = "dc01.corp.local";
        config.Port = 389;
        config.BaseDn = "DC=corp,DC=local";
        config.AdminGroup = "";
        await _sut.SaveConfigAsync(config);

        var res = await _sut.AuthenticateAsync("outsider", "Pass123!");
        res.IsSuccess.Should().BeFalse();
        res.IsAdmin.Should().BeFalse();
    }

    [Fact]
    public async Task TestConnectionAsync_WhenReachableAndBindSucceeds_VerifiesBaseDnAndGroup()
    {
        var config = new LdapConfig
        {
            Id = 1,
            Server = "dc01.corp.local",
            Port = 389,
            BaseDn = "DC=corp,DC=local",
            AdminGroup = "SFTP-Admins",
            EncryptedBindDn = "ENC:svc_ldap"
        };

        _ldapAdapter.Search("DC=corp,DC=local", "(objectClass=*)", SearchScope.Base, 1, "namingContexts", "subschemaSubentry")
            .Returns(new List<LdapSearchEntry> { new("DC=corp,DC=local", new Dictionary<string, List<string>>()) });
        _ldapAdapter.Search("DC=corp,DC=local", Arg.Is<string>(f => f.Contains("objectCategory=group")), SearchScope.Subtree, 5, "cn", "distinguishedName")
            .Returns(new List<LdapSearchEntry> { new("CN=SFTP-Admins,DC=corp,DC=local", new Dictionary<string, List<string>>()) });

        var res = await _sut.TestConnectionAsync(config, "SecretBindPass!");
        res.Success.Should().BeTrue();
        res.HostReachable.Should().BeTrue();
        res.BindSuccessful.Should().BeTrue();
        res.BaseDnVerified.Should().BeTrue();
        res.AdminGroupVerified.Should().BeTrue();
    }

    [Fact]
    public async Task TestConnectionAsync_WhenTcpUnreachable_ReturnsHostUnreachable()
    {
        var unreachableSut = new LdapAuthService(
            _dbFactory,
            _protection,
            NullLogger<LdapAuthService>.Instance,
            null,
            _ => _ldapAdapter,
            (_, _) => false);

        var res = await unreachableSut.TestConnectionAsync(new LdapConfig { Server = "10.0.0.99", Port = 389 });
        res.Success.Should().BeFalse();
        res.HostReachable.Should().BeFalse();
    }

    [Fact]
    public async Task SearchUsersAsync_ReturnsMatchingAdUsers()
    {
        var config = await _sut.GetConfigAsync();
        config.IsLdapEnabled = true;
        config.Server = "dc01.corp.local";
        config.Port = 389;
        config.BaseDn = "DC=corp,DC=local";
        await _sut.SaveConfigAsync(config);

        _ldapAdapter.Search("DC=corp,DC=local", Arg.Any<string>(), SearchScope.Subtree, 50, "sAMAccountName", "displayName", "mail")
            .Returns(new List<LdapSearchEntry>
            {
                new("CN=Alice,DC=corp,DC=local", new Dictionary<string, List<string>>
                {
                    ["sAMAccountName"] = new() { "alice" },
                    ["displayName"] = new() { "Alice Smith" },
                    ["mail"] = new() { "alice@corp.local" }
                })
            });

        var res = await _sut.SearchAdUsersAsync("alice");
        res.Success.Should().BeTrue();
        res.Users.Should().ContainSingle(u => u.SamAccountName == "alice" && u.Email == "alice@corp.local");
    }
}
