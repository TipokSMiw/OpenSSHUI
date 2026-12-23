using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using OpensshUI.Services.OpenSsh.Interop;
using OpensshUI.Services.Security;

namespace OpensshUI.Services.OpenSsh;

internal interface INetApiBackend
{
    bool LocalGroupExists(string groupName);
    uint AddLocalGroup(string groupName, string? comment);
    uint DeleteLocalGroup(string groupName);
    uint AddMemberToLocalGroup(string groupName, string username);
    uint RemoveMemberFromLocalGroup(string groupName, string username);
    List<string> GetLocalGroupMembers(string groupName);
    bool UserExists(string username);
    bool TryGetUserFlags(string username, out uint flags);
    uint CreateUser(string username, string password, string comment, uint flags);
    uint SetUserPassword(string username, string password);
    uint SetUserFlags(string username, uint flags);
    uint DeleteUser(string username);
    bool TryGetUserLocalGroups(string username, out List<string> groups);
}

[SupportedOSPlatform("windows")]
public class WindowsUserManager : IWindowsUserManager
{
    private static readonly WellKnownSidType[] PrivilegedWellKnownSids =
    {
        WellKnownSidType.BuiltinAdministratorsSid,
        WellKnownSidType.BuiltinBackupOperatorsSid,
        WellKnownSidType.BuiltinRemoteDesktopUsersSid,
        WellKnownSidType.BuiltinPowerUsersSid,
        WellKnownSidType.BuiltinAccountOperatorsSid,
        WellKnownSidType.BuiltinSystemOperatorsSid
    };

    private static readonly string[] AdditionalPrivilegedSidStrings =
    {
        "S-1-5-32-578" // BUILTIN\Hyper-V Administrators
    };

    private static readonly Lazy<HashSet<string>> LocalizedPrivilegedGroupNames = new(ResolvePrivilegedGroupNames);

    private readonly ILogger<WindowsUserManager> _logger;
    private readonly INetApiBackend _backend;

    public WindowsUserManager(ILogger<WindowsUserManager> logger)
        : this(logger, new Win32NetApiBackend(logger))
    {
    }

    internal WindowsUserManager(ILogger<WindowsUserManager> logger, INetApiBackend backend)
    {
        _logger = logger;
        _backend = backend;
    }

    private static HashSet<string> ResolvePrivilegedGroupNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Administrators",
            "Backup Operators",
            "Remote Desktop Users",
            "Power Users",
            "Hyper-V Administrators",
            "Account Operators",
            "Server Operators"
        };

        foreach (var sidType in PrivilegedWellKnownSids)
        {
            try
            {
                var sid = new SecurityIdentifier(sidType, null);
                var ntAccount = sid.Translate(typeof(NTAccount));
                var raw = ntAccount.Value;
                var idx = raw.LastIndexOf('\\');
                var groupName = idx >= 0 && idx < raw.Length - 1 ? raw[(idx + 1)..] : raw;
                if (!string.IsNullOrWhiteSpace(groupName))
                {
                    names.Add(groupName.Trim());
                }
            }
            catch
            {
                // Some well-known SIDs may not exist on all Windows editions
            }
        }

        foreach (var sidStr in AdditionalPrivilegedSidStrings)
        {
            try
            {
                var sid = new SecurityIdentifier(sidStr);
                var ntAccount = sid.Translate(typeof(NTAccount));
                var raw = ntAccount.Value;
                var idx = raw.LastIndexOf('\\');
                var groupName = idx >= 0 && idx < raw.Length - 1 ? raw[(idx + 1)..] : raw;
                if (!string.IsNullOrWhiteSpace(groupName))
                {
                    names.Add(groupName.Trim());
                }
            }
            catch
            {
                // Ignore if SID is not present on this Windows SKU
            }
        }

        return names;
    }

    public static string ToOsGroupName(string name)
    {
        var clean = name.Trim().Replace(" ", "_");
        if (clean.StartsWith("SFTP-", StringComparison.OrdinalIgnoreCase))
        {
            return clean;
        }
        return $"SFTP-{clean}";
    }

    public bool EnsureSftpUsersGroup(string groupName = "SFTP-Users")
    {
        return EnsureLocalGroup(groupName, "Managed SFTP Users");
    }

    public bool EnsureLocalGroup(string groupName, string? comment = null)
    {
        var (okGrp, errGrp) = SecurityValidator.ValidateGroupName(groupName, allowDefaultSftpUsersGroup: true);
        if (!okGrp)
        {
            _logger.LogWarning("Invalid group name {Group}: {Error}", groupName, errGrp);
            return false;
        }

        var cleanGroup = groupName.Trim();
        try
        {
            if (_backend.LocalGroupExists(cleanGroup))
            {
                return true;
            }

            var safeComment = string.IsNullOrWhiteSpace(comment)
                ? null
                : SecurityValidator.SanitizeSingleLine(comment);

            uint addStatus = _backend.AddLocalGroup(cleanGroup, safeComment);
            if (addStatus == Win32NetApiInterop.NERR_Success || addStatus == Win32NetApiInterop.NERR_GroupExists || addStatus == Win32NetApiInterop.ERROR_ALIAS_EXISTS)
            {
                return true;
            }

            _logger.LogWarning("NetLocalGroupAdd failed for {Group} with Win32/NetApi code {Code}", cleanGroup, addStatus);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to ensure local group {Group}", cleanGroup);
            return false;
        }
    }

    public bool DeleteLocalGroup(string groupName)
    {
        var (okGrp, _) = SecurityValidator.ValidateGroupName(groupName);
        if (!okGrp) return false;

        var cleanGroup = groupName.Trim();
        try
        {
            if (string.Equals(cleanGroup, "SFTP-Users", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            uint status = _backend.DeleteLocalGroup(cleanGroup);
            return status == Win32NetApiInterop.NERR_Success || status == Win32NetApiInterop.NERR_GroupNotFound || status == Win32NetApiInterop.ERROR_NO_SUCH_ALIAS;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to delete local group {Group}", cleanGroup);
            return false;
        }
    }

    public bool AddUserToLocalGroup(string groupName, string username)
    {
        var (okGrp, _) = SecurityValidator.ValidateGroupName(groupName, allowDefaultSftpUsersGroup: true);
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okGrp || !okUser) return false;

        var cleanGroup = groupName.Trim();
        var cleanUser = username.Trim();

        try
        {
            uint status = _backend.AddMemberToLocalGroup(cleanGroup, cleanUser);
            if (status == Win32NetApiInterop.NERR_Success || status == Win32NetApiInterop.ERROR_MEMBER_IN_ALIAS)
            {
                return true;
            }

            if ((status == Win32NetApiInterop.NERR_GroupNotFound || status == Win32NetApiInterop.ERROR_NO_SUCH_ALIAS) && EnsureLocalGroup(cleanGroup))
            {
                status = _backend.AddMemberToLocalGroup(cleanGroup, cleanUser);
                return status == Win32NetApiInterop.NERR_Success || status == Win32NetApiInterop.ERROR_MEMBER_IN_ALIAS;
            }

            _logger.LogWarning("NetLocalGroupAddMembers failed adding {User} to {Group} with code {Code}", cleanUser, cleanGroup, status);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to add user {User} to local group {Group}", cleanUser, cleanGroup);
            return false;
        }
    }

    public bool RemoveUserFromLocalGroup(string groupName, string username)
    {
        var (okGrp, _) = SecurityValidator.ValidateGroupName(groupName, allowDefaultSftpUsersGroup: true);
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okGrp || !okUser) return false;

        var cleanGroup = groupName.Trim();
        var cleanUser = username.Trim();

        try
        {
            uint status = _backend.RemoveMemberFromLocalGroup(cleanGroup, cleanUser);
            return status == Win32NetApiInterop.NERR_Success || status == Win32NetApiInterop.ERROR_MEMBER_NOT_IN_ALIAS || status == Win32NetApiInterop.NERR_GroupNotFound || status == Win32NetApiInterop.ERROR_NO_SUCH_ALIAS;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove user {User} from local group {Group}", cleanUser, cleanGroup);
            return false;
        }
    }

    public List<string> GetGroupMembers(string groupName)
    {
        var members = new List<string>();
        var (okGrp, _) = SecurityValidator.ValidateGroupName(groupName, allowDefaultSftpUsersGroup: true);
        if (!okGrp) return members;

        return GetGroupMembersInternal(groupName.Trim());
    }

    private List<string> GetGroupMembersInternal(string groupName)
    {
        return _backend.GetLocalGroupMembers(groupName);
    }

    public bool LocalUserExists(string username)
    {
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okUser) return false;

        try
        {
            return _backend.UserExists(username.Trim());
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to check local user existence for {Username}", SecurityValidator.SanitizeSingleLine(username));
            return false;
        }
    }

    public bool IsPrivilegedLocalAccount(string username)
    {
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okUser) return false;

        var targetCanonical = SecurityValidator.ExtractCanonicalUsername(username);
        if (string.IsNullOrEmpty(targetCanonical)) return false;

        var privilegedGroups = LocalizedPrivilegedGroupNames.Value;

        try
        {
            if (_backend.TryGetUserLocalGroups(targetCanonical, out var groups))
            {
                foreach (var g in groups)
                {
                    if (!string.IsNullOrWhiteSpace(g) && privilegedGroups.Contains(g.Trim()))
                    {
                        return true;
                    }
                }
                return false;
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "NetUserGetLocalGroups fallback for {Username}", targetCanonical);
        }

        // Fallback: enumerate localized privileged local groups directly (e.g. for non-local accounts)
        foreach (var group in privilegedGroups)
        {
            foreach (var member in GetGroupMembersInternal(group))
            {
                var memberCanonical = SecurityValidator.ExtractCanonicalUsername(member);
                if (string.Equals(memberCanonical, targetCanonical, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public bool CreateOrUpdateLocalUser(string username, string password, bool isActive = true)
    {
        var (okUser, errUser) = SecurityValidator.ValidateUsername(username);
        if (!okUser)
        {
            _logger.LogError("Invalid username {Username}: {Error}", SecurityValidator.SanitizeSingleLine(username), errUser);
            return false;
        }

        var cleanUser = username.Trim();
        if (IsPrivilegedLocalAccount(cleanUser))
        {
            _logger.LogWarning("Refused to create or modify privileged local OS account {Username}.", SecurityValidator.SanitizeSingleLine(cleanUser));
            return false;
        }

        try
        {
            bool userExists = _backend.TryGetUserFlags(cleanUser, out uint existingFlags);
            if (!userExists)
            {
                existingFlags = Win32NetApiInterop.UF_SCRIPT | Win32NetApiInterop.UF_NORMAL_ACCOUNT;
            }

            if (!userExists)
            {
                var (okPass, errPass) = SecurityValidator.ValidateWindowsPassword(password);
                if (!okPass)
                {
                    _logger.LogError("Invalid password for new Windows user {Username}: {Error}", cleanUser, errPass);
                    return false;
                }

                uint flags = Win32NetApiInterop.UF_SCRIPT | Win32NetApiInterop.UF_NORMAL_ACCOUNT | (isActive ? 0u : Win32NetApiInterop.UF_ACCOUNTDISABLE);
                uint createStatus = _backend.CreateUser(cleanUser, password, "SFTP User", flags);
                if (createStatus != Win32NetApiInterop.NERR_Success)
                {
                    _logger.LogError("NetUserAdd failed creating Windows user {Username} with code {Code}", cleanUser, createStatus);
                    return false;
                }
            }
            else
            {
                if (!string.IsNullOrEmpty(password))
                {
                    var (okPass, errPass) = SecurityValidator.ValidateWindowsPassword(password);
                    if (!okPass)
                    {
                        _logger.LogError("Invalid password update for Windows user {Username}: {Error}", cleanUser, errPass);
                        return false;
                    }

                    uint pwdStatus = _backend.SetUserPassword(cleanUser, password);
                    if (pwdStatus != Win32NetApiInterop.NERR_Success)
                    {
                        _logger.LogError("NetUserSetInfo(1003) failed updating password for {Username} with code {Code}", cleanUser, pwdStatus);
                        return false;
                    }
                }

                uint updatedFlags = isActive
                    ? (existingFlags & ~Win32NetApiInterop.UF_ACCOUNTDISABLE)
                    : (existingFlags | Win32NetApiInterop.UF_ACCOUNTDISABLE);

                uint flagStatus = _backend.SetUserFlags(cleanUser, updatedFlags);
                if (flagStatus != Win32NetApiInterop.NERR_Success)
                {
                    _logger.LogError("NetUserSetInfo(1008) failed updating active flag for {Username} with code {Code}", cleanUser, flagStatus);
                    return false;
                }
            }

            AddUserToLocalGroup("SFTP-Users", cleanUser);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to manage local user {Username}", cleanUser);
            return false;
        }
    }

    public bool DeleteLocalUser(string username)
    {
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okUser) return false;

        var cleanUser = username.Trim();
        if (IsPrivilegedLocalAccount(cleanUser))
        {
            _logger.LogWarning("Refused to delete privileged local OS account {Username}.", SecurityValidator.SanitizeSingleLine(cleanUser));
            return false;
        }

        try
        {
            uint status = _backend.DeleteUser(cleanUser);
            return status == Win32NetApiInterop.NERR_Success;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to delete local user {Username}", cleanUser);
            return false;
        }
    }

    private sealed class Win32NetApiBackend : INetApiBackend
    {
        private readonly ILogger<WindowsUserManager> _logger;

        public Win32NetApiBackend(ILogger<WindowsUserManager> logger)
        {
            _logger = logger;
        }

        public bool LocalGroupExists(string groupName)
        {
            uint getStatus = Win32NetApiInterop.NetLocalGroupGetInfo(null, groupName, 0, out IntPtr bufPtr);
            if (bufPtr != IntPtr.Zero) _ = Win32NetApiInterop.NetApiBufferFree(bufPtr);
            return getStatus == Win32NetApiInterop.NERR_Success;
        }

        public uint AddLocalGroup(string groupName, string? comment)
        {
            var info = new Win32NetApiInterop.LOCALGROUP_INFO_1 { lgrpi1_name = groupName, lgrpi1_comment = comment };
            return Win32NetApiInterop.NetLocalGroupAdd(null, 1, ref info, out _);
        }

        public uint DeleteLocalGroup(string groupName) => Win32NetApiInterop.NetLocalGroupDel(null, groupName);

        public uint AddMemberToLocalGroup(string groupName, string username)
        {
            var memberInfo = new Win32NetApiInterop.LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = username };
            return Win32NetApiInterop.NetLocalGroupAddMembers(null, groupName, 3, ref memberInfo, 1);
        }

        public uint RemoveMemberFromLocalGroup(string groupName, string username)
        {
            var memberInfo = new Win32NetApiInterop.LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = username };
            return Win32NetApiInterop.NetLocalGroupDelMembers(null, groupName, 3, ref memberInfo, 1);
        }

        public List<string> GetLocalGroupMembers(string groupName)
        {
            var members = new List<string>();
            try
            {
                IntPtr resumeHandle = IntPtr.Zero;
                uint status;
                do
                {
                    IntPtr bufPtr = IntPtr.Zero;
                    try
                    {
                        status = Win32NetApiInterop.NetLocalGroupGetMembers(
                            null, groupName, 3, out bufPtr, Win32NetApiInterop.MAX_PREFERRED_LENGTH,
                            out uint entriesRead, out _, ref resumeHandle);

                        if ((status == Win32NetApiInterop.NERR_Success || status == Win32NetApiInterop.ERROR_MORE_DATA) && bufPtr != IntPtr.Zero && entriesRead > 0)
                        {
                            int structSize = Marshal.SizeOf<Win32NetApiInterop.LOCALGROUP_MEMBERS_INFO_3>();
                            for (uint i = 0; i < entriesRead; i++)
                            {
                                IntPtr itemPtr = IntPtr.Add(bufPtr, (int)(i * structSize));
                                var item = Marshal.PtrToStructure<Win32NetApiInterop.LOCALGROUP_MEMBERS_INFO_3>(itemPtr);
                                if (!string.IsNullOrWhiteSpace(item.lgrmi3_domainandname))
                                {
                                    members.Add(item.lgrmi3_domainandname.Trim());
                                }
                            }
                        }
                    }
                    finally
                    {
                        if (bufPtr != IntPtr.Zero) _ = Win32NetApiInterop.NetApiBufferFree(bufPtr);
                    }
                }
                while (status == Win32NetApiInterop.ERROR_MORE_DATA);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not list members for group {Group}", groupName);
            }
            return members;
        }

        public bool UserExists(string username)
        {
            uint status = Win32NetApiInterop.NetUserGetInfo(null, username, 0, out IntPtr bufPtr);
            if (bufPtr != IntPtr.Zero) _ = Win32NetApiInterop.NetApiBufferFree(bufPtr);
            return status == Win32NetApiInterop.NERR_Success;
        }

        public bool TryGetUserFlags(string username, out uint flags)
        {
            flags = Win32NetApiInterop.UF_SCRIPT | Win32NetApiInterop.UF_NORMAL_ACCOUNT;
            IntPtr existingPtr = IntPtr.Zero;
            try
            {
                uint infoStatus = Win32NetApiInterop.NetUserGetInfo(null, username, 1, out existingPtr);
                if (infoStatus == Win32NetApiInterop.NERR_Success && existingPtr != IntPtr.Zero)
                {
                    var existingInfo = Marshal.PtrToStructure<Win32NetApiInterop.USER_INFO_1>(existingPtr);
                    flags = existingInfo.usri1_flags;
                    return true;
                }
                return false;
            }
            finally
            {
                if (existingPtr != IntPtr.Zero) _ = Win32NetApiInterop.NetApiBufferFree(existingPtr);
            }
        }

        public uint CreateUser(string username, string password, string comment, uint flags)
        {
            var userInfo = new Win32NetApiInterop.USER_INFO_1
            {
                usri1_name = username,
                usri1_password = password,
                usri1_password_age = 0,
                usri1_priv = Win32NetApiInterop.USER_PRIV_USER,
                usri1_home_dir = null,
                usri1_comment = comment,
                usri1_flags = flags,
                usri1_script_path = null
            };
            return Win32NetApiInterop.NetUserAdd(null, 1, ref userInfo, out _);
        }

        public uint SetUserPassword(string username, string password)
        {
            var pwdInfo = new Win32NetApiInterop.USER_INFO_1003 { usri1003_password = password };
            return Win32NetApiInterop.NetUserSetInfo(null, username, 1003, ref pwdInfo, out _);
        }

        public uint SetUserFlags(string username, uint flags)
        {
            var flagsInfo = new Win32NetApiInterop.USER_INFO_1008 { usri1008_flags = flags };
            return Win32NetApiInterop.NetUserSetInfo(null, username, 1008, ref flagsInfo, out _);
        }

        public uint DeleteUser(string username) => Win32NetApiInterop.NetUserDel(null, username);

        public bool TryGetUserLocalGroups(string username, out List<string> groups)
        {
            groups = new List<string>();
            IntPtr bufPtr = IntPtr.Zero;
            try
            {
                uint status = Win32NetApiInterop.NetUserGetLocalGroups(
                    null, username, 0, Win32NetApiInterop.LG_INCLUDE_INDIRECT,
                    out bufPtr, Win32NetApiInterop.MAX_PREFERRED_LENGTH, out uint entriesRead, out _);

                if (status != Win32NetApiInterop.NERR_Success) return false;

                if (bufPtr != IntPtr.Zero && entriesRead > 0)
                {
                    int structSize = Marshal.SizeOf<Win32NetApiInterop.LOCALGROUP_USERS_INFO_0>();
                    for (uint i = 0; i < entriesRead; i++)
                    {
                        IntPtr itemPtr = IntPtr.Add(bufPtr, (int)(i * structSize));
                        var info = Marshal.PtrToStructure<Win32NetApiInterop.LOCALGROUP_USERS_INFO_0>(itemPtr);
                        if (!string.IsNullOrWhiteSpace(info.lgrui0_name))
                        {
                            groups.Add(info.lgrui0_name.Trim());
                        }
                    }
                }
                return true;
            }
            finally
            {
                if (bufPtr != IntPtr.Zero) _ = Win32NetApiInterop.NetApiBufferFree(bufPtr);
            }
        }
    }
}
