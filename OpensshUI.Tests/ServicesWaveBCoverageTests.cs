using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Models;
using OpensshUI.Services.Audit;
using OpensshUI.Services.OpenSsh;

namespace OpensshUI.Tests;

public class ServicesWaveBCoverageTests : IDisposable
{
    private readonly string _tempDir;

    public ServicesWaveBCoverageTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"OpensshUI_WaveB_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public async Task SftpSessionService_DemoModeAndSafetyGuards_WorkCorrectly()
    {
        var audit = Substitute.For<IAuditService>();
        var sut = new SftpSessionService(NullLogger<SftpSessionService>.Instance, audit);

        // Demo session rejected in Live mode
        var demoInLive = new SftpSessionInfo { SessionId = "demo-sess-1", ProcessId = 999999, ProcessName = "sshd", Username = "demo" };
        var (okDemo, msgDemo) = await sut.TerminateSessionAsync(demoInLive, "admin");
        okDemo.Should().BeFalse();
        msgDemo.Should().NotBeNullOrEmpty();

        // Non-existent PID
        var (okPid, _) = await sut.TerminateSessionAsync(-1, "admin");
        okPid.Should().BeFalse();

        // Invalid username for TerminateUserSessionsAsync
        var (okUser, _) = await sut.TerminateUserSessionsAsync("bad;user", "admin");
        okUser.Should().BeFalse();

        var overview = await sut.GetActiveSessionsAsync(forceMock: true);
        overview.TotalActiveSessions.Should().BeGreaterThan(0);
        overview.Sessions.Should().NotBeEmpty();
    }

    [Fact]
    public void NtfsAclService_DirectoryHelpers_Breadcrumbs_And_KeysFile_WorkOnTempDir()
    {
        var sut = new NtfsAclService(NullLogger<NtfsAclService>.Instance);

        var sub = Path.Combine(_tempDir, "sub", "child");
        sut.CreateDirectory(sub).Should().BeTrue();
        sut.DirectoryExists(sub).Should().BeTrue();

        var parent = sut.GetParentDirectory(sub);
        parent.Should().NotBeNullOrEmpty();

        var crumbs = sut.GetDirectoryBreadcrumbs(sub);
        crumbs.Should().NotBeEmpty();
        crumbs.Last().IsLast.Should().BeTrue();

        var dirs = sut.ListDirectories(_tempDir);
        dirs.Should().ContainSingle(d => d.Name == "sub");

        var drives = sut.ListAvailableDrives();
        drives.Should().NotBeEmpty();

        sut.ValidatePathSafety(_tempDir, "sub\\child").Should().BeTrue();
        sut.ValidatePathSafety(_tempDir, "..\\..\\Windows").Should().BeFalse();

        var (isSafe, _) = sut.ValidateResolvedPathSafety(sub, _tempDir);
        isSafe.Should().BeTrue();

        var keysDir = Path.Combine(_tempDir, "keys");
        sut.EnsureKeysDirectory(keysDir);
        sut.WriteUserKeysFile(keysDir, "alice", new[] { "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey alice@test" });
        File.Exists(Path.Combine(keysDir, "alice")).Should().BeTrue();
    }

    [Fact]
    public void SshEventLogService_MockLogsAndCsvExport_CoverFiltersAndFormulaEscaping()
    {
        var sut = new SshEventLogService(NullLogger<SshEventLogService>.Instance);

        foreach (var preset in new[] { SshTimePreset.Last1Hour, SshTimePreset.Today, SshTimePreset.Last7Days, SshTimePreset.Custom })
        {
            var res = sut.GetMockLogs(new SshLogFilter
            {
                TimePreset = preset,
                Category = SshEventType.AuthFailed,
                Keyword = "192"
            });
            res.IsSuccess.Should().BeTrue();
        }

        var entries = new[]
        {
            new OpenSshLogEntry
            {
                Timestamp = DateTime.UtcNow,
                EventId = 4,
                Level = "Warning",
                EventType = SshEventType.AuthFailed,
                AuthStatus = SshAuthStatus.FailedPassword,
                Username = "=CMD()",
                ClientIp = "+1.2.3.4",
                Port = 2222,
                SummaryMessage = "@bad",
                RawMessage = "-raw"
            }
        };

        var csvBytes = sut.ExportCsv(entries);
        var csv = Encoding.UTF8.GetString(csvBytes);
        csv.Should().Contain("'=CMD()").And.Contain("'+1.2.3.4").And.Contain("'@bad");
    }
}
