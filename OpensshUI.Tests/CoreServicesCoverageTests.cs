using FluentAssertions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.JSInterop;
using Microsoft.JSInterop.Infrastructure;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using OpensshUI.Data;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Localization;
using OpensshUI.Services.Security;

namespace OpensshUI.Tests;

public class CoreServicesCoverageTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<AppDbContext> _dbFactory;

    public CoreServicesCoverageTests()
    {
        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;

        _dbFactory = new TestDbContextFactory(options);
        using var db = _dbFactory.CreateDbContext();
        db.Database.EnsureCreated();
    }

    public void Dispose() => _connection.Dispose();

    private sealed class TestDbContextFactory(DbContextOptions<AppDbContext> options) : IDbContextFactory<AppDbContext>
    {
        public AppDbContext CreateDbContext() => new(options);
    }

    [Fact]
    public void ProtectionService_RoundTripsAndHandlesNullOrTamperedData()
    {
        var provider = new EphemeralDataProtectionProvider();
        var sut = new ProtectionService(provider);

        sut.Protect(null).Should().BeNull();
        sut.Protect("").Should().BeEmpty();
        sut.Unprotect(null).Should().BeNull();
        sut.Unprotect("").Should().BeEmpty();

        var cipher = sut.Protect("SuperSecret!123");
        cipher.Should().NotBeNullOrEmpty().And.NotBe("SuperSecret!123");
        sut.Unprotect(cipher).Should().Be("SuperSecret!123");
        sut.Unprotect("tampered-cipher-text").Should().BeNull();
    }

    [Fact]
    public async Task AuditService_LogsSanitizesTruncatesAndQueries()
    {
        var sut = new AuditService(_dbFactory, NullLogger<AuditService>.Instance);

        var longDetails = new string('A', 4500);
        await sut.LogAsync("USER_CREATE\r\nINJECT", longDetails, isSuccess: true, op: @"CORP\admin1", clientIp: "10.0.0.5");
        await sut.LogAsync("LOGIN_FAIL", "Bad password", isSuccess: false, op: "bob", clientIp: "10.0.0.6");

        var recent = await sut.GetRecentLogsAsync(10);
        recent.Should().HaveCount(2);
        var first = recent.First(l => l.Operator == "admin1");
        first.Action.Should().NotContain("\n");
        first.Details.Length.Should().Be(4000);
        first.ClientIp.Should().Be("10.0.0.5");

        var filtered = await sut.QueryLogsAsync(action: "LOGIN", op: "bob", from: DateTime.UtcNow.AddHours(-1), to: DateTime.UtcNow.AddHours(1));
        filtered.Should().ContainSingle(l => l.Action == "LOGIN_FAIL");
    }

    [Fact]
    public async Task LocalizationService_InitializesAndPersistsViaJsRuntime()
    {
        var js = Substitute.For<IJSRuntime>();
        js.InvokeAsync<string?>("getAppLanguage", Arg.Any<object?[]>())
            .Returns(new ValueTask<string?>("en"));

        var sut = new LocalizationService(js);
        int changedCount = 0;
        sut.OnLanguageChanged += () => changedCount++;

        await sut.InitializeAsync();
        sut.CurrentLanguage.Should().Be("en");
        sut.IsThai.Should().BeFalse();
        changedCount.Should().Be(1);

        await sut.SetLanguageAndPersistAsync("th");
        sut.IsThai.Should().BeTrue();
        await js.Received(1).InvokeAsync<IJSVoidResult>("setAppLanguage", Arg.Is<object?[]>(a => a.Length == 1 && (string?)a[0] == "th"));
    }

    [Fact]
    public async Task LocalizationService_HandlesPrerenderingAndFormatErrorsGracefully()
    {
        var js = Substitute.For<IJSRuntime>();
        js.InvokeAsync<string?>("getAppLanguage", Arg.Any<object?[]>())
            .Throws(new InvalidOperationException("Prerendering"));

        var sut = new LocalizationService(js);
        await sut.InitializeAsync(); // Should not throw and should remain uninitialized
        sut.CurrentLanguage.Should().Be("th");

        sut.Get("BadFormat_{0}_{", "arg").Should().Be("BadFormat_{0}_{");
    }
}
