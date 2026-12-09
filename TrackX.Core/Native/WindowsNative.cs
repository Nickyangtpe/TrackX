using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace TrackX.Core.Native;

public sealed class NativeProcessMetadata
{
    public string? ImagePath { get; set; }
    public string? Architecture { get; set; }
    public string? User { get; set; }
    public string? Sid { get; set; }
    public int? SessionId { get; set; }
    public string? IntegrityLevel { get; set; }
    public bool? IsElevated { get; set; }
    public string? WorkingDirectory { get; set; }
    public Dictionary<string, string>? EnvironmentMetadata { get; set; }
}

public readonly record struct TcpConnectionEntry(
    IPEndPoint Local,
    IPEndPoint Remote,
    string State,
    string AddressFamily);

public readonly record struct ProcessSnapshotEntry(
    int Pid,
    int ParentPid,
    string ExeName);

public static class WindowsNative
{
    private static readonly ConcurrentDictionary<string, string> DeviceToDriveCache = new(StringComparer.OrdinalIgnoreCase);
    private static volatile bool _deviceMapInitialized;
    private static readonly object DeviceMapLock = new();

    public static bool IsAdministrator()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return false;

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string? ComputeFileSha256(string path, long maxBytes = 256L * 1024 * 1024)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return null;

            var fi = new FileInfo(path);
            if (fi.Length > maxBytes)
                return null;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sha = SHA256.Create();
            byte[] hash = sha.ComputeHash(fs);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    public static string NormalizeNtPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return string.Empty;

        string path = rawPath.Trim();

        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
            path = path[4..];

        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(winDir))
                return Path.Combine(winDir, path[12..]);
        }

        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) && RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            EnsureDeviceMap();
            foreach (var kvp in DeviceToDriveCache)
            {
                if (path.StartsWith(kvp.Key, StringComparison.OrdinalIgnoreCase))
                {
                    if (path.Length == kvp.Key.Length)
                        return kvp.Value;
                    if (path[kvp.Key.Length] == '\\')
                        return kvp.Value + path[kvp.Key.Length..];
                }
            }
        }

        return path;
    }

    public static void RefreshDeviceMap()
    {
        _deviceMapInitialized = false;
        EnsureDeviceMap();
    }

    private static void EnsureDeviceMap()
    {
        if (_deviceMapInitialized || !RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return;

        lock (DeviceMapLock)
        {
            if (_deviceMapInitialized) return;
            try
            {
                var sb = new StringBuilder(512);
                for (char drive = 'A'; drive <= 'Z'; drive++)
                {
                    string dosDevice = $"{drive}:";
                    sb.Clear();
                    uint len = QueryDosDevice(dosDevice, sb, (uint)sb.Capacity);
                    if (len > 0)
                    {
                        string target = sb.ToString();
                        int nullIdx = target.IndexOf('\0');
                        if (nullIdx >= 0) target = target[..nullIdx];
                        if (!string.IsNullOrEmpty(target))
                            DeviceToDriveCache[target] = dosDevice;
                    }
                }
            }
            catch { }
            _deviceMapInitialized = true;
        }
    }

    public static NativeProcessMetadata GetProcessMetadata(int pid)
    {
        var meta = new NativeProcessMetadata();
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || pid <= 4)
            return meta;

        if (ProcessIdToSessionId((uint)pid, out uint sessionId))
            meta.SessionId = (int)sessionId;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero)
            return meta;

        try
        {
            // Image Path
            var sb = new StringBuilder(1024);
            int cap = sb.Capacity;
            if (QueryFullProcessImageName(hProc, 0, sb, ref cap))
                meta.ImagePath = sb.ToString();

            // Architecture
            meta.Architecture = QueryArchitecture(hProc);

            // Token info
            if (OpenProcessToken(hProc, TOKEN_QUERY, out IntPtr hToken))
            {
                try
                {
                    PopulateTokenInfo(hToken, meta);
                }
                finally
                {
                    CloseHandle(hToken);
                }
            }
        }
        catch
        {
            // Best-effort enrichment
        }
        finally
        {
            CloseHandle(hProc);
        }

        // Best-effort PEB read for WorkingDirectory & safe Environment metadata (64-bit)
        if (Environment.Is64BitProcess && meta.Architecture is "x64" or null)
        {
            TryPopulatePebMetadata(pid, meta);
        }

        return meta;
    }

    private static readonly HashSet<string> SafeEnvKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "COMSPEC", "TEMP", "TMP", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "OS", "PROCESSOR_ARCHITECTURE", "PATHEXT"
    };

    [SupportedOSPlatform("windows")]
    private static void TryPopulatePebMetadata(int pid, NativeProcessMetadata meta)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, (uint)pid);
        if (hProc == IntPtr.Zero) return;

        try
        {
            var pbi = new PROCESS_BASIC_INFORMATION();
            if (NtQueryInformationProcess(hProc, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0)
                return;

            if (pbi.PebBaseAddress == IntPtr.Zero) return;

            // PEB + 0x20 -> ProcessParameters (64-bit)
            if (!TryReadPtr(hProc, IntPtr.Add(pbi.PebBaseAddress, 0x20), out IntPtr procParams) || procParams == IntPtr.Zero)
                return;

            // RTL_USER_PROCESS_PARAMETERS + 0x38 -> CurrentDirectory.DosPath (UNICODE_STRING: 2+2+4+8 = 16 bytes)
            byte[] uniBuf = new byte[16];
            if (ReadProcessMemory(hProc, IntPtr.Add(procParams, 0x38), uniBuf, uniBuf.Length, out int readBytes) && readBytes == 16)
            {
                ushort len = BitConverter.ToUInt16(uniBuf, 0);
                IntPtr strPtr = (IntPtr)BitConverter.ToInt64(uniBuf, 8);
                if (len > 0 && len <= 4096 && strPtr != IntPtr.Zero)
                {
                    byte[] strBytes = new byte[len];
                    if (ReadProcessMemory(hProc, strPtr, strBytes, len, out int strRead) && strRead == len)
                        meta.WorkingDirectory = Encoding.Unicode.GetString(strBytes).TrimEnd('\0');
                }
            }

            // RTL_USER_PROCESS_PARAMETERS + 0x80 -> Environment pointer
            if (TryReadPtr(hProc, IntPtr.Add(procParams, 0x80), out IntPtr envPtr) && envPtr != IntPtr.Zero)
            {
                byte[] envBuf = new byte[32768];
                if (ReadProcessMemory(hProc, envPtr, envBuf, envBuf.Length, out int envRead) && envRead >= 4)
                {
                    string block = Encoding.Unicode.GetString(envBuf, 0, envRead);
                    int doubleNull = block.IndexOf("\0\0", StringComparison.Ordinal);
                    if (doubleNull > 0) block = block[..doubleNull];

                    var envDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    int totalVars = 0;
                    foreach (var entry in block.Split('\0', StringSplitOptions.RemoveEmptyEntries))
                    {
                        totalVars++;
                        int eq = entry.IndexOf('=');
                        if (eq > 0)
                        {
                            string k = entry[..eq];
                            if (SafeEnvKeys.Contains(k))
                                envDict[k] = entry[(eq + 1)..];
                        }
                    }
                    envDict["_TotalEnvVars"] = totalVars.ToString();
                    meta.EnvironmentMetadata = envDict;
                }
            }
        }
        catch { }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static bool TryReadPtr(IntPtr hProc, IntPtr addr, out IntPtr value)
    {
        byte[] buf = new byte[8];
        if (ReadProcessMemory(hProc, addr, buf, 8, out int read) && read == 8)
        {
            value = (IntPtr)BitConverter.ToInt64(buf, 0);
            return true;
        }
        value = IntPtr.Zero;
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static string? QueryArchitecture(IntPtr hProc)
    {
        try
        {
            if (IsWow64Process2(hProc, out ushort processMachine, out ushort nativeMachine))
            {
                if (processMachine == 0) // IMAGE_FILE_MACHINE_UNKNOWN => native
                {
                    return nativeMachine switch
                    {
                        0x8664 => "x64",
                        0xAA64 => "ARM64",
                        0x014C => "x86",
                        _ => $"0x{nativeMachine:X4}"
                    };
                }
                return processMachine switch
                {
                    0x014C => "x86 (WOW64)",
                    0x8664 => "x64",
                    0xAA64 => "ARM64",
                    _ => $"0x{processMachine:X4}"
                };
            }
        }
        catch
        {
            // Fallback for older Windows
        }

        if (IsWow64Process(hProc, out bool isWow64))
            return isWow64 ? "x86 (WOW64)" : (Environment.Is64BitOperatingSystem ? "x64" : "x86");

        return null;
    }

    [SupportedOSPlatform("windows")]
    private static void PopulateTokenInfo(IntPtr hToken, NativeProcessMetadata meta)
    {
        // Elevation
        int elevSize = Marshal.SizeOf<TOKEN_ELEVATION>();
        IntPtr elevPtr = Marshal.AllocHGlobal(elevSize);
        try
        {
            if (GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenElevation, elevPtr, elevSize, out _))
            {
                var elev = Marshal.PtrToStructure<TOKEN_ELEVATION>(elevPtr);
                meta.IsElevated = elev.TokenIsElevated != 0;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(elevPtr);
        }

        // User & SID
        GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenUser, IntPtr.Zero, 0, out int userLen);
        if (userLen > 0)
        {
            IntPtr userPtr = Marshal.AllocHGlobal(userLen);
            try
            {
                if (GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenUser, userPtr, userLen, out _))
                {
                    var tokenUser = Marshal.PtrToStructure<TOKEN_USER>(userPtr);
                    var sid = new SecurityIdentifier(tokenUser.User.Sid);
                    meta.Sid = sid.Value;
                    try
                    {
                        meta.User = sid.Translate(typeof(NTAccount)).ToString();
                    }
                    catch
                    {
                        meta.User = sid.Value;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(userPtr);
            }
        }

        // Integrity Level
        GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel, IntPtr.Zero, 0, out int intLen);
        if (intLen > 0)
        {
            IntPtr intPtr = Marshal.AllocHGlobal(intLen);
            try
            {
                if (GetTokenInformation(hToken, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel, intPtr, intLen, out _))
                {
                    var tml = Marshal.PtrToStructure<TOKEN_MANDATORY_LABEL>(intPtr);
                    var sid = new SecurityIdentifier(tml.Label.Sid);
                    string sddl = sid.Value;
                    // Last sub-authority is the RID
                    int lastDash = sddl.LastIndexOf('-');
                    if (lastDash > 0 && int.TryParse(sddl[(lastDash + 1)..], out int rid))
                    {
                        meta.IntegrityLevel = rid switch
                        {
                            < 0x1000 => "Untrusted",
                            < 0x2000 => "Low",
                            < 0x3000 => "Medium",
                            < 0x3100 => "MediumPlus",
                            < 0x4000 => "High",
                            >= 0x4000 => "System"
                        };
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(intPtr);
            }
        }
    }

    public static List<ProcessSnapshotEntry> GetProcessSnapshot()
    {
        var list = new List<ProcessSnapshotEntry>();
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return list;

        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return list;

        try
        {
            var entry = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            if (Process32First(snap, ref entry))
            {
                do
                {
                    list.Add(new ProcessSnapshotEntry((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, entry.szExeFile));
                }
                while (Process32Next(snap, ref entry));
            }
        }
        catch { }
        finally
        {
            CloseHandle(snap);
        }

        return list;
    }

    public static List<TcpConnectionEntry> GetTcpConnections(int pid)
    {
        var results = new List<TcpConnectionEntry>();
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return results;

        CollectTcpTableV4(pid, results);
        CollectTcpTableV6(pid, results);
        return results;
    }

    private static void CollectTcpTableV4(int pid, List<TcpConnectionEntry> results)
    {
        try
        {
            int buffSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (buffSize <= 0) return;

            IntPtr ptr = Marshal.AllocHGlobal(buffSize);
            try
            {
                if (GetExtendedTcpTable(ptr, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                {
                    int numEntries = Marshal.ReadInt32(ptr);
                    IntPtr rowPtr = IntPtr.Add(ptr, 4);
                    int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                        if (row.dwOwningPid == (uint)pid)
                        {
                            var localIp = new IPAddress(row.dwLocalAddr);
                            int localPort = (ushort)IPAddress.NetworkToHostOrder((short)row.dwLocalPort);
                            var remoteIp = new IPAddress(row.dwRemoteAddr);
                            int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)row.dwRemotePort);

                            results.Add(new TcpConnectionEntry(
                                new IPEndPoint(localIp, localPort),
                                new IPEndPoint(remoteIp, remotePort),
                                ((MIB_TCP_STATE)row.dwState).ToString(),
                                "IPv4"));
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch { }
    }

    private static void CollectTcpTableV6(int pid, List<TcpConnectionEntry> results)
    {
        try
        {
            int buffSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref buffSize, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            if (buffSize <= 0) return;

            IntPtr ptr = Marshal.AllocHGlobal(buffSize);
            try
            {
                if (GetExtendedTcpTable(ptr, ref buffSize, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                {
                    int numEntries = Marshal.ReadInt32(ptr);
                    IntPtr rowPtr = IntPtr.Add(ptr, 4);
                    int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                        if (row.dwOwningPid == (uint)pid)
                        {
                            var localIp = new IPAddress(row.ucLocalAddr, row.dwLocalScopeId);
                            int localPort = (ushort)IPAddress.NetworkToHostOrder((short)row.dwLocalPort);
                            var remoteIp = new IPAddress(row.ucRemoteAddr, row.dwRemoteScopeId);
                            int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)row.dwRemotePort);

                            results.Add(new TcpConnectionEntry(
                                new IPEndPoint(localIp, localPort),
                                new IPEndPoint(remoteIp, remotePort),
                                ((MIB_TCP_STATE)row.dwState).ToString(),
                                "IPv6"));
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch { }
    }

    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const uint TOKEN_QUERY = 0x0008;
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;

    private enum TOKEN_INFORMATION_CLASS
    {
        TokenUser = 1,
        TokenElevation = 20,
        TokenIntegrityLevel = 25
    }

    private enum MIB_TCP_STATE
    {
        CLOSED = 1, LISTENING = 2, SYN_SENT = 3, SYN_RCVD = 4,
        ESTABLISHED = 5, FIN_WAIT1 = 6, FIN_WAIT2 = 7, CLOSE_WAIT = 8,
        CLOSING = 9, LAST_ACK = 10, TIME_WAIT = 11, DELETE_TCB = 12
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_ELEVATION
    {
        public int TokenIsElevated;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public SID_AND_ATTRIBUTES Label;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out int lpNumberOfBytesRead);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr ProcessHandle, int ProcessInformationClass,
        ref PROCESS_BASIC_INFORMATION ProcessInformation, int ProcessInformationLength, out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process2(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
        IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize,
        bool bOrder, int ulAf, int TableClass, uint Reserved);
}
