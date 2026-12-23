using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace OpensshUI.Services.OpenSsh.Interop;

[SupportedOSPlatform("windows")]
internal static class Win32NetApiInterop
{
    public const uint NERR_Success = 0;
    public const uint ERROR_MORE_DATA = 234;
    public const uint ERROR_NO_SUCH_ALIAS = 1376;
    public const uint ERROR_MEMBER_NOT_IN_ALIAS = 1377;
    public const uint ERROR_MEMBER_IN_ALIAS = 1378;
    public const uint ERROR_ALIAS_EXISTS = 1379;
    public const uint NERR_GroupExists = 2223;
    public const uint NERR_GroupNotFound = 2220;
    public const uint MAX_PREFERRED_LENGTH = 0xFFFFFFFF;
    public const uint LG_INCLUDE_INDIRECT = 0x0001;

    public const uint USER_PRIV_USER = 1;
    public const uint UF_SCRIPT = 0x0001;
    public const uint UF_ACCOUNTDISABLE = 0x0002;
    public const uint UF_NORMAL_ACCOUNT = 0x0200;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct USER_INFO_1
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
    public struct USER_INFO_1003
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string usri1003_password;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct USER_INFO_1008
    {
        public uint usri1008_flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct LOCALGROUP_INFO_1
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrpi1_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? lgrpi1_comment;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct LOCALGROUP_MEMBERS_INFO_3
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrmi3_domainandname;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct LOCALGROUP_USERS_INFO_0
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lgrui0_name;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserGetInfo(
        string? servername,
        string username,
        uint level,
        out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserAdd(
        string? servername,
        uint level,
        ref USER_INFO_1 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserSetInfo(
        string? servername,
        string username,
        uint level,
        ref USER_INFO_1003 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserSetInfo(
        string? servername,
        string username,
        uint level,
        ref USER_INFO_1008 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserDel(
        string? servername,
        string username);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetUserGetLocalGroups(
        string? servername,
        string username,
        uint level,
        uint flags,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupGetInfo(
        string? servername,
        string groupname,
        uint level,
        out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupAdd(
        string? servername,
        uint level,
        ref LOCALGROUP_INFO_1 buf,
        out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupDel(
        string? servername,
        string groupname);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupAddMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupDelMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern uint NetLocalGroupGetMembers(
        string? servername,
        string localgroupname,
        uint level,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries,
        ref IntPtr resumehandle);

    [DllImport("netapi32.dll")]
    public static extern uint NetApiBufferFree(IntPtr Buffer);
}
