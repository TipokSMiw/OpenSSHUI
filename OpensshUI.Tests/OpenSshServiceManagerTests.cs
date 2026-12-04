using System.ComponentModel;
using System.ServiceProcess;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Services.OpenSsh;

namespace OpensshUI.Tests;

public class OpenSshServiceManagerTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _configPath;
    private readonly ISshdConfigService _configService;
    private readonly IServiceControllerAdapter _scAdapter;
    private readonly OpenSshServiceManager _sut;

    public OpenSshServiceManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"OpenSshSvcTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _configPath = Path.Combine(_tempDir, "sshd_config");
        File.WriteAllText(_configPath, "Port 22\n");

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SftpSettings:SshdConfigPath"] = _configPath,
                ["SftpSettings:KeysPath"] = Path.Combine(_tempDir, "keys"),
                ["SftpSettings:SftpRoot"] = Path.Combine(_tempDir, "SFTPRoot")
            })
            .Build();

        _configService = Substitute.For<ISshdConfigService>();
        _configService.FindSshdExecutable().Returns("sshd.exe");
        _configService.ValidateSyntax(_configPath).Returns(new ConfigValidationResult { IsValid = true, Output = "OK" });

        _scAdapter = Substitute.For<IServiceControllerAdapter>();
        _sut = new OpenSshServiceManager(
            NullLogger<OpenSshServiceManager>.Instance,
            config,
            _configService,
            _ => _scAdapter);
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
    public void GetStatus_WhenRunning_ReturnsInstalledAndCanStop()
    {
        _scAdapter.Status.Returns(ServiceControllerStatus.Running);
        var status = _sut.GetStatus();

        status.IsInstalled.Should().BeTrue();
        status.Status.Should().Be("Running");
        status.CanStop.Should().BeTrue();
        status.CanStart.Should().BeFalse();
    }

    [Fact]
    public void GetAgentStatus_WhenStopped_ReturnsCanStart()
    {
        _scAdapter.Status.Returns(ServiceControllerStatus.Stopped);
        var status = _sut.GetAgentStatus();

        status.ServiceName.Should().Be("ssh-agent");
        status.IsInstalled.Should().BeTrue();
        status.CanStart.Should().BeTrue();
    }

    [Fact]
    public void GetStatus_WhenWin32Exception_ReturnsAccessDenied()
    {
        var mgr = new OpenSshServiceManager(
            NullLogger<OpenSshServiceManager>.Instance,
            null,
            _configService,
            _ => throw new Win32Exception(5, "Access denied"));

        var status = mgr.GetStatus();
        status.IsInstalled.Should().BeFalse();
        status.Status.Should().Be("Access Denied");
    }

    [Fact]
    public async Task StartServiceAsync_DisallowedService_ReturnsBlocked()
    {
        var (ok, msg) = await _sut.StartServiceAsync("spooler");
        ok.Should().BeFalse();
        msg.Should().Contain("not permitted");
    }

    [Fact]
    public async Task StartServiceAsync_WhenSyntaxFails_AbortsStart()
    {
        _configService.ValidateSyntax(_configPath).Returns(new ConfigValidationResult { IsValid = false, Output = "Bad directive" });

        var (ok, msg) = await _sut.StartServiceAsync("sshd");
        ok.Should().BeFalse();
        msg.Should().Contain("syntax check failed");
        _scAdapter.DidNotReceive().Start();
    }

    [Fact]
    public async Task StartServiceAsync_WhenStopped_StartsAndWaits()
    {
        _scAdapter.Status.Returns(ServiceControllerStatus.Stopped);

        var (ok, msg) = await _sut.StartServiceAsync("sshd");
        ok.Should().BeTrue();
        msg.Should().Contain("started successfully");
        _scAdapter.Received(1).Start();
        _scAdapter.Received(1).WaitForStatus(ServiceControllerStatus.Running, Arg.Any<TimeSpan>());
    }

    [Fact]
    public async Task StopServiceAsync_WhenRunning_StopsAndWaits()
    {
        _scAdapter.Status.Returns(ServiceControllerStatus.Running);

        var (ok, msg) = await _sut.StopServiceAsync("sshd");
        ok.Should().BeTrue();
        msg.Should().Contain("stopped successfully");
        _scAdapter.Received(1).Stop();
        _scAdapter.Received(1).WaitForStatus(ServiceControllerStatus.Stopped, Arg.Any<TimeSpan>());
    }

    [Fact]
    public async Task RestartServiceAsync_WhenRunning_StopsThenStarts()
    {
        _scAdapter.Status.Returns(ServiceControllerStatus.Running);

        var (ok, msg) = await _sut.RestartServiceAsync("sshd");
        ok.Should().BeTrue();
        msg.Should().Contain("restarted successfully");
        _scAdapter.Received(1).Stop();
        _scAdapter.Received(1).Start();
    }

    [Fact]
    public async Task SyncManagedConfigAsync_WhenAutoRestartTrue_RestartsSshd()
    {
        _configService.SyncManagedBlocksAsync(Arg.Any<IEnumerable<DirectChrootRule>>(), Arg.Any<string>(), Arg.Any<string>(), _configPath)
            .Returns((true, "OK"));
        _scAdapter.Status.Returns(ServiceControllerStatus.Stopped);

        var (ok, _) = await _sut.SyncManagedConfigAsync(Array.Empty<DirectChrootRule>(), autoRestart: true);
        ok.Should().BeTrue();
        _scAdapter.Received(1).Start();
    }

    [Fact]
    public void CheckHasZeroConfigBlock_DetectsMatchGroupSftpUsers()
    {
        _sut.CheckHasZeroConfigBlock().Should().BeFalse();
        File.AppendAllText(_configPath, "\nMatch Group SFTP-Users\n    ForceCommand internal-sftp\n");
        _sut.CheckHasZeroConfigBlock().Should().BeTrue();
    }
}
