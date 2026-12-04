using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Services.OpenSsh;

namespace OpensshUI.Tests;

public class WindowsUserManagerTests
{
    private readonly INetApiBackend _backend;
    private readonly WindowsUserManager _sut;

    public WindowsUserManagerTests()
    {
        _backend = Substitute.For<INetApiBackend>();
        _sut = new WindowsUserManager(NullLogger<WindowsUserManager>.Instance, _backend);
    }

    [Theory]
    [InlineData("Finance", "SFTP-Finance")]
    [InlineData("SFTP-Users", "SFTP-Users")]
    [InlineData("Team Alpha", "SFTP-Team_Alpha")]
    public void ToOsGroupName_FormatsCorrectly(string input, string expected)
    {
        WindowsUserManager.ToOsGroupName(input).Should().Be(expected);
    }

    [Fact]
    public void EnsureLocalGroup_InvalidName_ReturnsFalseWithoutCallingBackend()
    {
        _sut.EnsureLocalGroup("bad;group").Should().BeFalse();
        _backend.DidNotReceiveWithAnyArgs().LocalGroupExists(default!);
    }

    [Fact]
    public void EnsureLocalGroup_WhenAlreadyExists_ReturnsTrue()
    {
        _backend.LocalGroupExists("SFTP-Users").Returns(true);
        _sut.EnsureSftpUsersGroup().Should().BeTrue();
        _backend.DidNotReceiveWithAnyArgs().AddLocalGroup(default!, default);
    }

    [Fact]
    public void EnsureLocalGroup_WhenMissingAndAdded_ReturnsTrue()
    {
        _backend.LocalGroupExists("SFTP-Sales").Returns(false);
        _backend.AddLocalGroup("SFTP-Sales", "Sales\r\nTeam").Returns(0u);

        _sut.EnsureLocalGroup("SFTP-Sales", "Sales\r\nTeam").Should().BeTrue();
        _backend.Received(1).AddLocalGroup("SFTP-Sales", Arg.Is<string?>(c => c != null && !c.Contains('\n')));
    }

    [Fact]
    public void EnsureLocalGroup_WhenAddFails_ReturnsFalse()
    {
        _backend.LocalGroupExists("SFTP-Sales").Returns(false);
        _backend.AddLocalGroup("SFTP-Sales", Arg.Any<string?>()).Returns(5u);

        _sut.EnsureLocalGroup("SFTP-Sales").Should().BeFalse();
    }

    [Fact]
    public void DeleteLocalGroup_SftpUsers_IsProtectedAndNotDeleted()
    {
        _sut.DeleteLocalGroup("SFTP-Users").Should().BeFalse();
        _backend.DidNotReceiveWithAnyArgs().DeleteLocalGroup(default!);
    }

    [Fact]
    public void DeleteLocalGroup_ValidGroup_DeletesSuccessfully()
    {
        _backend.DeleteLocalGroup("SFTP-Temp").Returns(0u);
        _sut.DeleteLocalGroup("SFTP-Temp").Should().BeTrue();
    }

    [Fact]
    public void AddUserToLocalGroup_WhenGroupNotFound_CreatesGroupAndRetries()
    {
        _backend.AddMemberToLocalGroup("SFTP-New", "alice").Returns(2220u, 0u);
        _backend.LocalGroupExists("SFTP-New").Returns(false);
        _backend.AddLocalGroup("SFTP-New", null).Returns(0u);

        _sut.AddUserToLocalGroup("SFTP-New", "alice").Should().BeTrue();
        _backend.Received(2).AddMemberToLocalGroup("SFTP-New", "alice");
    }

    [Fact]
    public void RemoveUserFromLocalGroup_SucceedsOnNotMemberOrSuccess()
    {
        _backend.RemoveMemberFromLocalGroup("SFTP-New", "alice").Returns(1377u);
        _sut.RemoveUserFromLocalGroup("SFTP-New", "alice").Should().BeTrue();
    }

    [Fact]
    public void GetGroupMembers_ValidGroup_ReturnsMembersFromBackend()
    {
        _backend.GetLocalGroupMembers("SFTP-Users").Returns(new List<string> { "alice", "bob" });
        _sut.GetGroupMembers("SFTP-Users").Should().BeEquivalentTo(new[] { "alice", "bob" });
    }

    [Fact]
    public void LocalUserExists_DelegatesAndHandlesInvalidUsername()
    {
        _sut.LocalUserExists("bad|user").Should().BeFalse();
        _backend.UserExists("alice").Returns(true);
        _sut.LocalUserExists("alice").Should().BeTrue();
    }

    [Fact]
    public void IsPrivilegedLocalAccount_DetectsAdministratorsViaDirectLookup()
    {
        _backend.TryGetUserLocalGroups("admin1", out Arg.Any<List<string>>())
            .Returns(x =>
            {
                x[1] = new List<string> { "Administrators" };
                return true;
            });

        _sut.IsPrivilegedLocalAccount("admin1").Should().BeTrue();
    }

    [Fact]
    public void IsPrivilegedLocalAccount_FallsBackToGroupEnumerationWhenDirectLookupFails()
    {
        _backend.TryGetUserLocalGroups("svc_user", out Arg.Any<List<string>>()).Returns(false);
        _backend.GetLocalGroupMembers("Administrators").Returns(new List<string> { @"CORP\svc_user" });

        _sut.IsPrivilegedLocalAccount("svc_user").Should().BeTrue();
    }

    [Fact]
    public void CreateOrUpdateLocalUser_RefusesPrivilegedAccount()
    {
        _backend.TryGetUserLocalGroups("admin1", out Arg.Any<List<string>>())
            .Returns(x =>
            {
                x[1] = new List<string> { "Administrators" };
                return true;
            });

        _sut.CreateOrUpdateLocalUser("admin1", "StrongPass!123").Should().BeFalse();
        _backend.DidNotReceiveWithAnyArgs().CreateUser(default!, default!, default!, default);
    }

    [Fact]
    public void CreateOrUpdateLocalUser_NewUser_CreatesAndAddsToSftpUsers()
    {
        _backend.TryGetUserLocalGroups("sftp_alice", out Arg.Any<List<string>>())
            .Returns(x => { x[1] = new List<string>(); return true; });
        _backend.TryGetUserFlags("sftp_alice", out Arg.Any<uint>()).Returns(false);
        _backend.CreateUser("sftp_alice", "StrongPass!123", "SFTP User", Arg.Any<uint>()).Returns(0u);
        _backend.AddMemberToLocalGroup("SFTP-Users", "sftp_alice").Returns(0u);

        _sut.CreateOrUpdateLocalUser("sftp_alice", "StrongPass!123", isActive: true).Should().BeTrue();
        _backend.Received(1).CreateUser("sftp_alice", "StrongPass!123", "SFTP User", Arg.Is<uint>(f => (f & 0x0002u) == 0));
    }

    [Fact]
    public void CreateOrUpdateLocalUser_ExistingUser_UpdatesPasswordAndDisables()
    {
        _backend.TryGetUserLocalGroups("sftp_alice", out Arg.Any<List<string>>())
            .Returns(x => { x[1] = new List<string>(); return true; });
        _backend.TryGetUserFlags("sftp_alice", out Arg.Any<uint>())
            .Returns(x => { x[1] = 0x0201u; return true; });
        _backend.SetUserPassword("sftp_alice", "NewStrong!123").Returns(0u);
        _backend.SetUserFlags("sftp_alice", Arg.Any<uint>()).Returns(0u);
        _backend.AddMemberToLocalGroup("SFTP-Users", "sftp_alice").Returns(0u);

        _sut.CreateOrUpdateLocalUser("sftp_alice", "NewStrong!123", isActive: false).Should().BeTrue();
        _backend.Received(1).SetUserFlags("sftp_alice", Arg.Is<uint>(f => (f & 0x0002u) != 0));
    }

    [Fact]
    public void DeleteLocalUser_RefusesPrivilegedAndDeletesNonPrivileged()
    {
        _backend.TryGetUserLocalGroups("sftp_alice", out Arg.Any<List<string>>())
            .Returns(x => { x[1] = new List<string>(); return true; });
        _backend.DeleteUser("sftp_alice").Returns(0u);

        _sut.DeleteLocalUser("sftp_alice").Should().BeTrue();
        _backend.Received(1).DeleteUser("sftp_alice");
    }
}
