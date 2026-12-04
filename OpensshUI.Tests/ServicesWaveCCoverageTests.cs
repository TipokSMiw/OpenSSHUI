using System.DirectoryServices.Protocols;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using OpensshUI.Data;
using OpensshUI.Models;
using OpensshUI.Services.Audit;
using OpensshUI.Services.Auth;
using OpensshUI.Services.Files;
using OpensshUI.Services.Groups;
using OpensshUI.Services.OpenSsh;
using OpensshUI.Services.Security;
using OpensshUI.Services.Users;

namespace OpensshUI.Tests;

public class ServicesWaveCCoverageTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<AppDbContext> _dbFactory;
    private readonly string _tempDir;

    public ServicesWaveCCoverageTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"OpensshUI_WaveC_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;
        _dbFactory = new TestDbContextFactory(options);
        using var db = _dbFactory.CreateDbContext();
        db.Database.EnsureCreated();
    }

    public void Dispose()
    {
        _connection.Dispose();
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    private sealed class TestDbContextFactory(DbContextOptions<AppDbContext> options) : IDbContextFactory<AppDbContext>
    {
        public AppDbContext CreateDbContext() => new(options);
    }

    [Fact]
    public async Task SftpGroupService_FullLifecycle_CreateUpdateMembersAndDelete()
    {
        var winUserMgr = Substitute.For<IWindowsUserManager>();
        winUserMgr.EnsureLocalGroup(Arg.Any<string>(), Arg.Any<string?>()).Returns(true);
        winUserMgr.DeleteLocalGroup(Arg.Any<string>()).Returns(true);
        winUserMgr.AddUserToLocalGroup(Arg.Any<string>(), Arg.Any<string>()).Returns(true);
        winUserMgr.RemoveUserFromLocalGroup(Arg.Any<string>(), Arg.Any<string>()).Returns(true);

        var acl = Substitute.For<INativeAclProvisioner>();
        var audit = Substitute.For<IAuditService>();
        var sshMgr = Substitute.For<IOpenSshServiceManager>();
        sshMgr.SftpRoot.Returns(_tempDir);
        sshMgr.SyncManagedConfigAsync(Arg.Any<IEnumerable<DirectChrootRule>>(), Arg.Any<bool>()).Returns((true, "OK"));

        // Seed a user in DB
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.SftpUsers.Add(new SftpUser { Username = "alice", DisplayName = "Alice", HomeDirectory = Path.Combine(_tempDir, "alice"), IsActive = true });
            await db.SaveChangesAsync();
        }

        var sut = new SftpGroupService(_dbFactory, winUserMgr, acl, sshMgr, audit, NullLogger<SftpGroupService>.Instance);

        var groupPath = Path.Combine(_tempDir, "_groups", "Sales");
        var (okCreate, _, created) = await sut.CreateGroupAsync(new CreateGroupRequest
        {
            Name = "Sales",
            Description = "Sales Dept",
            RootPath = groupPath,
            PermissionType = SftpPermissionType.ReadWrite,
            AccessMode = SftpAccessMode.VirtualFolder,
            InitialMembers = new List<string> { "alice" }
        }, "admin");

        okCreate.Should().BeTrue();
        created.Should().NotBeNull();

        var fetched = await sut.GetGroupAsync(created!.Id);
        fetched.Should().NotBeNull();
        fetched!.Members.Should().ContainSingle(m => m.Username == "alice");

        var (okUpdate, _) = await sut.UpdateGroupAsync(new UpdateGroupRequest
        {
            Id = created.Id,
            Description = "Updated Sales",
            RootPath = groupPath,
            PermissionType = SftpPermissionType.ReadOnly,
            AccessMode = SftpAccessMode.VirtualFolder,
            Members = new List<string>()
        }, "admin");
        okUpdate.Should().BeTrue();

        var (okDel, _) = await sut.DeleteGroupAsync(created.Id, "admin");
        okDel.Should().BeTrue();
    }

    [Fact]
    public async Task SftpUserService_CreateUpdateResetPasswordAndKeys()
    {
        var winUserMgr = Substitute.For<IWindowsUserManager>();
        winUserMgr.CreateOrUpdateLocalUser(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<bool>()).Returns(true);
        winUserMgr.DeleteLocalUser(Arg.Any<string>()).Returns(true);
        winUserMgr.AddUserToLocalGroup(Arg.Any<string>(), Arg.Any<string>()).Returns(true);
        winUserMgr.IsPrivilegedLocalAccount(Arg.Any<string>()).Returns(false);

        var acl = Substitute.For<INativeAclProvisioner>();
        var audit = Substitute.For<IAuditService>();
        var sshMgr = Substitute.For<IOpenSshServiceManager>();
        sshMgr.SftpRoot.Returns(_tempDir);
        sshMgr.KeysPath.Returns(Path.Combine(_tempDir, "keys"));
        var groupSvc = Substitute.For<ISftpGroupService>();
        var keyGen = Substitute.For<ISshKeyGenerator>();

        var sut = new SftpUserService(_dbFactory, acl, winUserMgr, sshMgr, groupSvc, audit, keyGen, NullLogger<SftpUserService>.Instance);

        var (okCreate, msgCreate) = await sut.CreateUserAsync(new CreateUserRequest
        {
            Username = "bob",
            DisplayName = "Bob",
            AccountType = SftpAccountType.LocalWindows,
            Password = "StrongPassword!123",
            AccessMode = SftpAccessMode.VirtualFolder,
            Notes = "Test user"
        }, "admin");
        okCreate.Should().BeTrue(msgCreate);

        var (okUpdate, _) = await sut.UpdateUserAsync(new UpdateUserRequest
        {
            Username = "bob",
            DisplayName = "Bob Updated",
            AccessMode = SftpAccessMode.VirtualFolder,
            Notes = "Updated notes"
        }, "admin");
        okUpdate.Should().BeTrue();

        var (okStatus, _) = await sut.UpdateUserStatusAsync("bob", false, "admin");
        okStatus.Should().BeTrue();

        var (okPwd, _) = await sut.ResetPasswordAsync("bob", "NewStrongPass!456", "admin");
        okPwd.Should().BeTrue();

        var (okKey, _, _) = await sut.AddPublicKeyAsync("bob", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKeyForUnitTest123456 bob@test", "laptop", "admin");
        _ = okKey;

        var (okDel, _) = await sut.DeleteUserAsync("bob", deleteFiles: false, op: "admin");
        okDel.Should().BeTrue();
    }

    [Fact]
    public async Task SecureFileBrowserService_UserAndGroupOperations_WorkOnTempRoot()
    {
        var sshMgr = Substitute.For<IOpenSshServiceManager>();
        sshMgr.SftpRoot.Returns(_tempDir);

        var userDir = Path.Combine(_tempDir, "alice", "files");
        Directory.CreateDirectory(userDir);
        var groupDir = Path.Combine(_tempDir, "_groups", "Finance");
        Directory.CreateDirectory(groupDir);

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.SftpUsers.Add(new SftpUser { Username = "alice", HomeDirectory = Path.Combine(_tempDir, "alice"), IsActive = true });
            db.SftpGroups.Add(new SftpGroup { Id = "g1", Name = "Finance", RootPath = groupDir });
            await db.SaveChangesAsync();
        }

        var sut = new SecureFileBrowserService(NullLogger<SecureFileBrowserService>.Instance, _tempDir, _dbFactory, sshMgr);

        // User operations
        await sut.CreateDirectoryAsync("alice", "", "reports");
        using (var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("hello sftp")))
        {
            await sut.UploadFileAsync("alice", "reports", "note.txt", ms);
        }

        var items = await sut.ListItemsAsync("alice", "reports");
        items.Should().ContainSingle(i => i.Name == "note.txt");

        await using (var readStream = await sut.OpenReadStreamAsync("alice", "reports/note.txt"))
        using (var reader = new StreamReader(readStream))
        {
            (await reader.ReadToEndAsync()).Should().Be("hello sftp");
        }

        (await sut.GetTotalUserStorageBytesAsync("alice")).Should().BeGreaterThan(0);
        await sut.DeleteItemAsync("alice", "reports/note.txt");

        // Group operations
        await sut.CreateGroupDirectoryAsync("Finance", "", "shared");
        using (var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("group data")))
        {
            await sut.UploadGroupFileAsync("Finance", "shared", "data.csv", ms);
        }
        var grpItems = await sut.ListGroupItemsAsync("Finance", "shared");
        grpItems.Should().ContainSingle(i => i.Name == "data.csv");
        (await sut.GetTotalGroupStorageBytesAsync("Finance")).Should().BeGreaterThan(0);
        await sut.DeleteGroupItemAsync("Finance", "shared/data.csv");
    }

    [Fact]
    public void WindowsUserManager_ErrorBranches_ReturnFalseCleanly()
    {
        var backend = Substitute.For<INetApiBackend>();
        var sut = new WindowsUserManager(NullLogger<WindowsUserManager>.Instance, backend);

        backend.TryGetUserLocalGroups("alice", out Arg.Any<List<string>>()).Returns(false);
        backend.GetLocalGroupMembers(Arg.Any<string>()).Returns(new List<string>());
        backend.TryGetUserFlags("alice", out Arg.Any<uint>()).Returns(false);
        backend.CreateUser(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<uint>()).Returns(5u);

        sut.CreateOrUpdateLocalUser("alice", "StrongPass!123").Should().BeFalse();

        backend.TryGetUserFlags("alice", out Arg.Any<uint>()).Returns(true);
        backend.SetUserPassword("alice", Arg.Any<string>()).Returns(5u);
        sut.CreateOrUpdateLocalUser("alice", "StrongPass!123").Should().BeFalse();

        backend.SetUserPassword("alice", Arg.Any<string>()).Returns(0u);
        backend.SetUserFlags("alice", Arg.Any<uint>()).Returns(5u);
        sut.CreateOrUpdateLocalUser("alice", "StrongPass!123").Should().BeFalse();

        backend.DeleteUser("alice").Returns(5u);
        sut.DeleteLocalUser("alice").Should().BeFalse();
    }
}
