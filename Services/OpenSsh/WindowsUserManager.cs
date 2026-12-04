using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using OpensshUI.Services.Security;

namespace OpensshUI.Services.OpenSsh;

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

    public WindowsUserManager(ILogger<WindowsUserManager> logger)
    {
        _logger = logger;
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
            uint getStatus = NetLocalGroupGetInfo(null, cleanGroup, 0, out IntPtr bufPtr);
            if (bufPtr != IntPtr.Zero)
            {
                _ = NetApiBufferFree(bufPtr);
            }

            if (getStatus == NERR_Success)
            {
                return true;
            }

            var safeComment = string.IsNullOrWhiteSpace(comment)
                ? null
                : SecurityValidator.SanitizeSingleLine(comment);

            var info = new LOCALGROUP_INFO_1
            {
                lgrpi1_name = cleanGroup,
                lgrpi1_comment = safeComment
            };

            uint addStatus = NetLocalGroupAdd(null, 1, ref info, out _);
            if (addStatus == NERR_Success || addStatus == NERR_GroupExists || addStatus == ERROR_ALIAS_EXISTS)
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

            uint status = NetLocalGroupDel(null, cleanGroup);
            return status == NERR_Success || status == NERR_GroupNotFound || status == ERROR_NO_SUCH_ALIAS;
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
            var memberInfo = new LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = cleanUser };
            uint status = NetLocalGroupAddMembers(null, cleanGroup, 3, ref memberInfo, 1);
            if (status == NERR_Success || status == ERROR_MEMBER_IN_ALIAS)
            {
                return true;
            }

            if ((status == NERR_GroupNotFound || status == ERROR_NO_SUCH_ALIAS) && EnsureLocalGroup(cleanGroup))
            {
                status = NetLocalGroupAddMembers(null, cleanGroup, 3, ref memberInfo, 1);
                return status == NERR_Success || status == ERROR_MEMBER_IN_ALIAS;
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
            var memberInfo = new LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = cleanUser };
            uint status = NetLocalGroupDelMembers(null, cleanGroup, 3, ref memberInfo, 1);
            return status == NERR_Success || status == ERROR_MEMBER_NOT_IN_ALIAS || status == NERR_GroupNotFound || status == ERROR_NO_SUCH_ALIAS;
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
                    status = NetLocalGroupGetMembers(
                        null,
                        groupName,
                        3,
                        out bufPtr,
                        MAX_PREFERRED_LENGTH,
                        out uint entriesRead,
                        out _,
                        ref resumeHandle);

                    if ((status == NERR_Success || status == ERROR_MORE_DATA) && bufPtr != IntPtr.Zero && entriesRead > 0)
                    {
                        int structSize = Marshal.SizeOf<LOCALGROUP_MEMBERS_INFO_3>();
                        for (uint i = 0; i < entriesRead; i++)
                        {
                            IntPtr itemPtr = IntPtr.Add(bufPtr, (int)(i * structSize));
                            var item = Marshal.PtrToStructure<LOCALGROUP_MEMBERS_INFO_3>(itemPtr);
                            if (!string.IsNullOrWhiteSpace(item.lgrmi3_domainandname))
                            {
                                members.Add(item.lgrmi3_domainandname.Trim());
                            }
                        }
                    }
                }
                finally
                {
                    if (bufPtr != IntPtr.Zero)
                    {
                        _ = NetApiBufferFree(bufPtr);
                    }
                }
            }
            while (status == ERROR_MORE_DATA);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not list members for group {Group}", groupName);
        }
        return members;
    }

    public bool LocalUserExists(string username)
    {
        var (okUser, _) = SecurityValidator.ValidateUsername(username);
        if (!okUser) return false;

        try
        {
            uint status = NetUserGetInfo(null, username.Trim(), 0, out IntPtr bufPtr);
            if (bufPtr != IntPtr.Zero)
            {
                _ = NetApiBufferFree(bufPtr);
            }
            return status == NERR_Success;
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
            IntPtr bufPtr = IntPtr.Zero;
            try
            {
                uint status = NetUserGetLocalGroups(
                    null,
                    targetCanonical,
                    0,
                    LG_INCLUDE_INDIRECT,
                    out bufPtr,
                    MAX_PREFERRED_LENGTH,
                    out uint entriesRead,
                    out _);

                if (status == NERR_Success)
                {
                    if (bufPtr != IntPtr.Zero && entriesRead > 0)
                    {
                        int structSize = Marshal.SizeOf<LOCALGROUP_USERS_INFO_0>();
                        for (uint i = 0; i < entriesRead; i++)
                        {
                            IntPtr itemPtr = IntPtr.Add(bufPtr, (int)(i * structSize));
                            var info = Marshal.PtrToStructure<LOCALGROUP_USERS_INFO_0>(itemPtr);
                            if (!string.IsNullOrWhiteSpace(info.lgrui0_name) &&
                                privilegedGroups.Contains(info.lgrui0_name.Trim()))
                            {
                                return true;
                            }
                        }
                    }
                    return false;
                }
            }
            finally
            {
                if (bufPtr != IntPtr.Zero)
                {
                    _ = NetApiBufferFree(bufPtr);
                }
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
            IntPtr existingPtr = IntPtr.Zero;
            uint existingFlags = UF_SCRIPT | UF_NORMAL_ACCOUNT;
            bool userExists = false;

            try
            {
                uint infoStatus = NetUserGetInfo(null, cleanUser, 1, out existingPtr);
                if (infoStatus == NERR_Success && existingPtr != IntPtr.Zero)
                {
                    userExists = true;
                    var existingInfo = Marshal.PtrToStructure<USER_INFO_1>(existingPtr);
                    existingFlags = existingInfo.usri1_flags;
                }
            }
            finally
            {
                if (existingPtr != IntPtr.Zero)
                {
                    _ = NetApiBufferFree(existingPtr);
                }
            }

            if (!userExists)
            {
                var (okPass, errPass) = SecurityValidator.ValidateWindowsPassword(password);
                if (!okPass)
                {
                    _logger.LogError("Invalid password for new Windows user {Username}: {Error}", cleanUser, errPass);
                    return false;
                }

                uint flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | (isActive ? 0u : UF_ACCOUNTDISABLE);
                var userInfo = new USER_INFO_1
                {
                    usri1_name = cleanUser,
                    usri1_password = password,
                    usri1_password_age = 0,
                    usri1_priv = USER_PRIV_USER,
                    usri1_home_dir = null,
                    usri1_comment = "SFTP User",
                    usri1_flags = flags,
                    usri1_script_path = null
                };

                uint createStatus = NetUserAdd(null, 1, ref userInfo, out _);
                if (createStatus != NERR_Success)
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

                    var pwdInfo = new USER_INFO_1003 { usri1003_password = password };
                    uint pwdStatus = NetUserSetInfo(null, cleanUser, 1003, ref pwdInfo, out _);
                    if (pwdStatus != NERR_Success)
                    {
                        _logger.LogError("NetUserSetInfo(1003) failed updating password for {Username} with code {Code}", cleanUser, pwdStatus);
                        return false;
                    }
                }

                uint updatedFlags = isActive
                    ? (existingFlags & ~UF_ACCOUNTDISABLE)
                    : (existingFlags | UF_ACCOUNTDISABLE);

                var flagsInfo = new USER_INFO_1008 { usri1008_flags = updatedFlags };
                uint flagStatus = NetUserSetInfo(null, cleanUser, 1008, ref flagsInfo, out _);
                if (flagStatus != NERR_Success)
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
            uint status = NetUserDel(null, cleanUser);
            return status == NERR_Success;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to delete local user {Username}", cleanUser);
            return false;
        }
    }

    #region Win32 NetApi32 P/Invoke

    private const uint NERR_Success = 0;
    private const uint ERROR_MORE_DATA = 234;
    private const uint ERROR_NO_SUCH_ALIAS = 1376;
    private const uint ERROR_MEMBER_NOT_IN_ALIAS = 1377;
    private const uint ERROR_MEMBER_IN_ALIAS = 1378;
    private const uint ERROR_ALIAS_EXISTS = 1379;
    private const uint NERR_GroupExists = 2223;
    private const uint NERR_GroupNotFound = 2220;
    private const uint MAX_PREFERRED_LENGTH = 0xFFFFFFFF;
    private const uint LG_INCLUDE_INDIRECT = 0x0001;

    private const uint USER_PRIV_USER = 1;
    private const uint UF_SCRIPT = 0x0001;
    private const uint UF_ACCOUNTDISABLE = 0x0002;
    private const uint UF_NORMAL_ACCOUNT = 0x0200;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string usri1_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        [MarshalAs(UnmanagedType.LPWStr)] public string? usri1_home_dir;
        [MarshalAs(UnmanagedType.LPWStr)] public string? usri1_comment;
        public uint usri1_flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string? usri1_script_path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1003
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string usri1003_password;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_INFO_1008
    {
        public uint usri1008_flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_INFO_1
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrpi1_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? lgrpi1_comment;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_3
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrmi3_domainandname;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_USERS_INFO_0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrui0_name;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetInfo(
        string? servername,
        string username,
        uint level,
        out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserAdd(
        string? servername,
        uint level,
        ref USER_INFO_1 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserSetInfo(
        string? servername,
        string username,
        uint level,
        ref USER_INFO_1003 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserSetInfo(
        string? servername,
        string username,
        uint level,
        ref USER_INFO_1008 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserDel(
        string? servername,
        string username);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetLocalGroups(
        string? servername,
        string username,
        uint level,
        uint flags,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupGetInfo(
        string? servername,
        string groupname,
        uint level,
        out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupAdd(
        string? servername,
        uint level,
        ref LOCALGROUP_INFO_1 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupDel(
        string? servername,
        string groupname);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupAddMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupDelMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupGetMembers(
        string? servername,
        string localgroupname,
        uint level,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries,
        ref IntPtr resumehandle);

    [DllImport("netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr Buffer);

    #endregion
}
