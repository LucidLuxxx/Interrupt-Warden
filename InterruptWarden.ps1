<#
  Interrupt Warden
  MSI Utility-style interrupt editor with per-device CPU affinity, topology-aware CPU
  selection, a live per-CPU monitor, USB controller topology, baselines, profiles, undo and
  one-click restore.

  Run via Run_InterruptWarden.bat (or: powershell -STA -ExecutionPolicy Bypass -File InterruptWarden.ps1)
  Needs Windows PowerShell 5.1 + administrator rights (auto-elevates).
  Optional switches:  -ShowConsole  keep the console window visible (handy for debugging)
                      -NoCache      compile the helper code in memory instead of using the cached DLL

  Data (baseline.json, baseline.reg, history.jsonl, settings.json, profiles\, baselines\, warden.log)
  lives next to the script, or in %LOCALAPPDATA%\InterruptWarden when that folder is not writable.
  The compiled helper DLL is cached in %ProgramData%\InterruptWarden\cache (admin-only folder).

  NOTE: keep this file ASCII-only. Windows PowerShell 5.1 reads BOM-less files as ANSI,
  so any non-ASCII character here would show up garbled in the UI.
#>
# $AppDir and $AppSource are passed in by InterruptWarden.exe, which has no script file on disk.
param([switch]$ShowConsole, [switch]$NoCache, [string]$AppDir, [string]$AppSource)

# ---------- self-elevate ----------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = "-NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($ShowConsole) { $argList += ' -ShowConsole' }
    if ($NoCache)     { $argList += ' -NoCache' }
    # The console starts minimized and is hidden once the window is up (see ContentRendered), instead of
    # launching a hidden process, which is the pattern antivirus heuristics dislike.
    try { Start-Process powershell.exe -Verb RunAs -WindowStyle Minimized -ArgumentList $argList } catch { }
    exit
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# ---------- data folder + log ----------
$ScriptDir = if ($AppDir) { $AppDir } elseif ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

function Test-DirWritable($dir) {
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $t = Join-Path $dir ('.w' + [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($t, 'x')
        Remove-Item -LiteralPath $t -Force
        return $true
    } catch { return $false }
}

$DataDir = $ScriptDir
if (-not (Test-DirWritable $DataDir)) {
    $DataDir = Join-Path $env:LOCALAPPDATA 'InterruptWarden'
    [void](Test-DirWritable $DataDir)
}
$LogFile = Join-Path $DataDir 'warden.log'

function Write-Log($msg) {
    try {
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt 524288)) {
            Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force
        }
        Add-Content -LiteralPath $LogFile -Value ("{0}  {1}" -f (Get-Date).ToString('s'), $msg)
    } catch { }
}

# ---------- helper code: compiled once, cached as a DLL ----------
# Compiling C# on every launch (csc.exe) is the slowest part of startup. The DLL is rebuilt only when this
# source changes (its name carries a hash of the source). The cache folder is locked down to administrators,
# because this process runs elevated and must never load a DLL a normal user could have swapped.
$CsSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Diagnostics;

public class DevItem : INotifyPropertyChanged {
    public event PropertyChangedEventHandler PropertyChanged;
    private string _mark = "";
    public string ChangedMark {
        get { return _mark; }
        set {
            _mark = value;
            if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs("ChangedMark"));
        }
    }
    private string _pend = "";
    public string PendingMark {
        get { return _pend; }
        set {
            _pend = value;
            if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs("PendingMark"));
        }
    }
    public string Category { get; set; }
    public int CategoryOrder { get; set; }
    public int Seq { get; set; }
    public string Hw { get; set; }          // hardware part of the instance ID (for profile matching)
    public string Note { get; set; }        // extra hint shown under a USB controller
    public bool MsiOff { get; set; }        // registry explicitly says MSISupported = 0
    public string Name { get; set; }
    public string DeviceId { get; set; }
    public string Irq { get; set; }
    public int IrqCount { get; set; }
    public bool Msi { get; set; }
    public bool MsiKeyPresent { get; set; }
    public bool MsiActive { get; set; }
    public int Limit { get; set; }
    public int Priority { get; set; }
    public int Policy { get; set; }
    public ulong Mask { get; set; }
    public string Badge { get; set; }
    public string Sub { get; set; }
    // USB host controllers: how the controller reaches the CPU (direct / chipset / via hub).
    public string Topo { get; set; }
    // Hierarchy: USB controllers show connected devices indented underneath.
    public bool IsUsbController { get; set; }
    public bool IsUsbChild { get; set; }   // informational only - not editable
    public string ParentControllerId { get; set; }
    public int IndentLevel { get; set; }   // 0 = top-level, 1 = under a controller
    public string DisplayName { get { return (IndentLevel > 0 ? new string(' ', 4 * IndentLevel) + "- " : "") + Name; } }
}

public class DwmTitle {
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);
    public static void Dark(IntPtr h) {
        int v = 1;
        DwmSetWindowAttribute(h, 20, ref v, 4);
        DwmSetWindowAttribute(h, 19, ref v, 4);
    }
}

public static class CfgIrq {
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out uint dn, string id, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Get_First_Log_Conf(out UIntPtr lc, uint dn, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Get_Next_Res_Des(out UIntPtr rd, UIntPtr from, uint resType, out uint resId, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Get_Res_Des_Data_Size(out uint size, UIntPtr rd, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Get_Res_Des_Data(UIntPtr rd, byte[] buf, uint len, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Free_Res_Des_Handle(UIntPtr rd);
    [DllImport("cfgmgr32.dll")] static extern int CM_Free_Log_Conf_Handle(UIntPtr lc);

    // Reads the IRQ resources currently allocated to a device (what Device Manager shows
    // under Resources). MSI/MSI-X vectors appear as large values that read as negative ints.
    public static int[] Get(string deviceId) {
        var result = new List<int>();
        uint dn;
        if (CM_Locate_DevNodeW(out dn, deviceId, 0) != 0) return result.ToArray();
        UIntPtr lc;
        if (CM_Get_First_Log_Conf(out lc, dn, 2) != 0) return result.ToArray();   // 2 = ALLOC_LOG_CONF
        UIntPtr cur = lc;
        while (true) {
            UIntPtr next; uint rid;
            if (CM_Get_Next_Res_Des(out next, cur, 4, out rid, 0) != 0) break;       // 4 = ResType_IRQ
            if (cur != lc) CM_Free_Res_Des_Handle(cur);
            cur = next;
            uint size;
            if (CM_Get_Res_Des_Data_Size(out size, cur, 0) != 0 || size < 16) continue;
            byte[] buf = new byte[size];
            if (CM_Get_Res_Des_Data(cur, buf, size, 0) != 0) continue;
            result.Add(BitConverter.ToInt32(buf, 12));                                // IRQD_Alloc_Num
        }
        if (cur != lc) CM_Free_Res_Des_Handle(cur);
        CM_Free_Log_Conf_Handle(lc);
        return result.ToArray();
    }
}

// Fast in-process PnP tree access (replaces slow Get-CimInstance / Get-PnpDeviceProperty calls).
public static class Pnp {
    [StructLayout(LayoutKind.Sequential)]
    struct DEVPROPKEY { public Guid fmtid; public uint pid; }

    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out uint dn, string id, uint fl);
    [DllImport("cfgmgr32.dll")] static extern int CM_Get_Parent(out uint parent, uint dn, uint fl);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Get_Device_IDW(uint dn, StringBuilder buf, uint len, uint fl);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Get_Device_ID_List_SizeW(out uint len, string filter, uint fl);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Get_Device_ID_ListW(string filter, char[] buf, uint len, uint fl);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Get_DevNode_PropertyW(uint dn, ref DEVPROPKEY key, out uint type, byte[] buf, ref uint size, uint fl);

    // All present device instance IDs under an enumerator (PCI, USB, HID ...).
    public static string[] List(string enumerator) {
        uint len;
        if (CM_Get_Device_ID_List_SizeW(out len, enumerator, 0x101) != 0 || len < 2) return new string[0];   // 0x101 = by enumerator + present only
        char[] buf = new char[len];
        if (CM_Get_Device_ID_ListW(enumerator, buf, len, 0x101) != 0) return new string[0];
        return new string(buf).Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
    }

    public static string Parent(string id) {
        uint dn, p;
        if (CM_Locate_DevNodeW(out dn, id, 0) != 0) return null;
        if (CM_Get_Parent(out p, dn, 0) != 0) return null;
        StringBuilder sb = new StringBuilder(512);
        if (CM_Get_Device_IDW(p, sb, 512, 0) != 0) return null;
        return sb.ToString();
    }

    static byte[] Prop(string id, string guid, uint pid, out uint type) {
        type = 0;
        uint dn;
        if (CM_Locate_DevNodeW(out dn, id, 0) != 0) return null;
        DEVPROPKEY k = new DEVPROPKEY();
        k.fmtid = new Guid(guid);
        k.pid = pid;
        uint size = 0;
        int cr = CM_Get_DevNode_PropertyW(dn, ref k, out type, null, ref size, 0);
        if ((cr != 0 && cr != 0x1A) || size == 0) return null;                    // 0x1A = CR_BUFFER_SMALL (expected)
        byte[] buf = new byte[size];
        cr = CM_Get_DevNode_PropertyW(dn, ref k, out type, buf, ref size, 0);
        if (cr != 0) return null;
        return buf;
    }

    static string Str(string id, string guid, uint pid) {
        uint t;
        byte[] b = Prop(id, guid, pid, out t);
        if (b == null || t != 0x12) return null;                                   // 0x12 = DEVPROP_TYPE_STRING
        string s = Encoding.Unicode.GetString(b).TrimEnd('\0');
        return s.Length > 0 ? s : null;
    }

    public static string Name(string id)    { return Str(id, "b725f130-47ef-101a-a5f1-02608c9eebac", 10); }  // DEVPKEY_NAME
    public static string Location(string id) { return Str(id, "a45c254e-df1c-4efd-8020-67d146a850e0", 15); }   // DEVPKEY_Device_LocationInfo
    public static string BusDesc(string id) { return Str(id, "540b947e-8b40-45bc-a8a2-6a0b894cbda2", 4); }   // DEVPKEY_Device_BusReportedDeviceDesc

    // PCI address: (device << 16) | function. -1 when unavailable.
    public static long Address(string id) {
        uint t;
        byte[] b = Prop(id, "a45c254e-df1c-4efd-8020-67d146a850e0", 30, out t);   // DEVPKEY_Device_Address
        if (b == null || b.Length < 4) return -1;
        return BitConverter.ToUInt32(b, 0);
    }

}

// ---- registry state, read in one pass (replaces ~7 PowerShell registry calls per device) ----
public class RegState {
    public bool MsiKey;
    public bool ApKey;
    public object Msi;        // null when the value is not set, otherwise a boxed int
    public object Limit;
    public object Priority;
    public object Policy;
    public byte[] Mask;       // null when AssignmentSetOverride is not set
}

public static class RegUtil {
    const string Root = @"SYSTEM\CurrentControlSet\Enum\";

    static object Dw(Microsoft.Win32.RegistryKey k, string name) {
        if (k == null) return null;
        object v = k.GetValue(name, null);
        if (v is int) return v;
        return null;
    }

    public static RegState Read(string deviceId) {
        RegState s = new RegState();
        string im = Root + deviceId + @"\Device Parameters\Interrupt Management";
        try {
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(im + @"\MessageSignaledInterruptProperties", false)) {
                s.MsiKey = (k != null);
                s.Msi = Dw(k, "MSISupported");
                s.Limit = Dw(k, "MessageNumberLimit");
            }
            using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(im + @"\Affinity Policy", false)) {
                s.ApKey = (k != null);
                s.Priority = Dw(k, "DevicePriority");
                s.Policy = Dw(k, "DevicePolicy");
                if (k != null) {
                    byte[] m = k.GetValue("AssignmentSetOverride", null) as byte[];
                    if (m != null && m.Length > 0) s.Mask = m;
                }
            }
        } catch { }
        return s;
    }
}

// ---- CPU topology: SMT siblings, hybrid P/E cores, L3 (CCD/CCX) domains ----
public class CpuInfo {
    public int Index;
    public int Core;        // physical core number
    public bool Smt;        // core has more than one thread
    public bool Primary;    // first thread of its core
    public int Eff;         // efficiency class (higher = faster core on hybrid CPUs)
    public int L3;          // L3 cache domain, -1 if unknown
}

public static class CpuTopo {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetLogicalProcessorInformationEx(int relationship, IntPtr buffer, ref int length);

    public static CpuInfo[] Get() {
        List<CpuInfo> result = new List<CpuInfo>();
        try {
            int len = 0;
            GetLogicalProcessorInformationEx(0xFFFF, IntPtr.Zero, ref len);      // 0xFFFF = RelationAll
            if (len <= 0) return result.ToArray();
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                if (!GetLogicalProcessorInformationEx(0xFFFF, buf, ref len)) return result.ToArray();
                byte[] b = new byte[len];
                Marshal.Copy(buf, b, 0, len);
                Dictionary<int, CpuInfo> map = new Dictionary<int, CpuInfo>();
                List<ulong> l3 = new List<ulong>();
                int off = 0, coreId = 0;
                while (off + 8 <= len) {
                    int rel = BitConverter.ToInt32(b, off);
                    int size = BitConverter.ToInt32(b, off + 4);
                    if (size <= 0 || off + size > len) break;
                    if (rel == 0 && size >= 48) {                                 // RelationProcessorCore
                        bool smt = (b[off + 8] & 1) != 0;
                        int eff = b[off + 9];
                        int gc = BitConverter.ToUInt16(b, off + 30);
                        for (int g = 0; g < gc; g++) {
                            int go = off + 32 + g * 16;
                            if (go + 10 > len) break;
                            ulong mask = BitConverter.ToUInt64(b, go);
                            int grp = BitConverter.ToUInt16(b, go + 8);
                            if (grp != 0) continue;                               // only processor group 0 can be targeted
                            bool first = true;
                            for (int bit = 0; bit < 64; bit++) {
                                if (((mask >> bit) & 1UL) == 0) continue;
                                CpuInfo ci = new CpuInfo();
                                ci.Index = bit; ci.Core = coreId; ci.Smt = smt; ci.Eff = eff; ci.Primary = first; ci.L3 = -1;
                                first = false;
                                map[bit] = ci;
                            }
                        }
                        coreId++;
                    } else if (rel == 2 && size >= 56 && b[off + 8] == 3) {       // RelationCache, level 3
                        int grp = BitConverter.ToUInt16(b, off + 48);
                        if (grp == 0) l3.Add(BitConverter.ToUInt64(b, off + 40));
                    }
                    off += size;
                }
                for (int i = 0; i < l3.Count; i++) {
                    for (int bit = 0; bit < 64; bit++) {
                        CpuInfo ci;
                        if (((l3[i] >> bit) & 1UL) != 0 && map.TryGetValue(bit, out ci)) ci.L3 = i;
                    }
                }
                result.AddRange(map.Values);
            } finally { Marshal.FreeHGlobal(buf); }
        } catch { }
        result.Sort(delegate(CpuInfo x, CpuInfo y) { return x.Index.CompareTo(y.Index); });
        return result.ToArray();
    }
}

// ---- live per-CPU counters: one category read per tick instead of 64 PerformanceCounter objects ----
public class PerfMon {
    PerformanceCounterCategory cat;
    string[] counters;
    string[] inst;
    CounterSample[,] prev;
    bool has;

    public PerfMon(int cores, string[] counterNames) {
        cat = new PerformanceCounterCategory("Processor Information");
        counters = counterNames;
        inst = new string[cores];
        for (int i = 0; i < cores; i++) inst[i] = "0," + i;
        prev = new CounterSample[counters.Length, cores];
    }

    // One array of per-CPU values per counter. The first call only primes the samples and returns zeros.
    public double[][] Next() {
        InstanceDataCollectionCollection all = cat.ReadCategory();
        double[][] res = new double[counters.Length][];
        for (int c = 0; c < counters.Length; c++) {
            res[c] = new double[inst.Length];
            InstanceDataCollection col = all[counters[c]];
            for (int i = 0; i < inst.Length; i++) {
                double v = 0;
                if (col != null && col.Contains(inst[i])) {
                    CounterSample cur = col[inst[i]].Sample;
                    if (has) { try { v = CounterSample.Calculate(prev[c, i], cur); } catch { v = 0; } }
                    prev[c, i] = cur;
                }
                res[c][i] = v;
            }
        }
        has = true;
        return res;
    }
}

public static class ConHide {
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
    public static void Hide() { IntPtr h = GetConsoleWindow(); if (h != IntPtr.Zero) ShowWindow(h, 0); }
}
'@

# True when an ACL (file or folder) only lets Administrators and SYSTEM in, and one of them owns it.
function Test-SafeAcl($path) {
    try {
        $admin = 'S-1-5-32-544'; $system = 'S-1-5-18'
        $acl = Get-Acl -LiteralPath $path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne $admin -and $owner -ne $system) { return $false }
        foreach ($r in $acl.Access) {
            $s = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($s -ne $admin -and $s -ne $system) { return $false }
        }
        return $true
    } catch { return $false }
}

function Get-SafeCacheDir {
    $dir = Join-Path $env:ProgramData 'InterruptWarden\cache'
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if (-not (Test-SafeAcl $dir)) {
            $acl = New-Object Security.AccessControl.DirectorySecurity
            $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
                $who = New-Object Security.Principal.SecurityIdentifier $sid
                $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            }
            Set-Acl -LiteralPath $dir -AclObject $acl
        }
        if (Test-SafeAcl $dir) { return $dir }
    } catch { Write-Log "Cache folder setup failed: $($_.Exception.Message)" }
    return $null
}

# Compiles the helper source to a DLL file WITHOUT loading it (Add-Type -OutputAssembly may also load the types,
# which would define them twice once the DLL is loaded from disk).
function Build-HelperDll($source, $dllPath) {
    $prov = New-Object Microsoft.CSharp.CSharpCodeProvider
    $cp = New-Object System.CodeDom.Compiler.CompilerParameters
    $cp.GenerateExecutable = $false
    $cp.GenerateInMemory = $false
    $cp.OutputAssembly = $dllPath
    $cp.CompilerOptions = '/optimize'
    [void]$cp.ReferencedAssemblies.Add('System.dll')
    $r = $prov.CompileAssemblyFromSource($cp, $source)
    if ($r.Errors.HasErrors) {
        $msg = (@($r.Errors | Where-Object { -not $_.IsWarning } | Select-Object -First 5 | ForEach-Object { "line $($_.Line): $($_.ErrorText)" }) -join '; ')
        throw "helper compile failed: $msg"
    }
}

# Makes the built DLL owned by Administrators (a file owned by the user's own account could be rewritten by a
# non-elevated process of the same user, and this process runs elevated).
function Protect-File($path) {
    try {
        $acl = Get-Acl -LiteralPath $path
        $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
        Set-Acl -LiteralPath $path -AclObject $acl
    } catch { Write-Log "Could not set owner on helper DLL: $($_.Exception.Message)" }
}

$srcHash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($CsSource))).Replace('-', '').Substring(0, 16).ToLower()
$helpersLoaded = $false
if (-not $NoCache) {
    $dll = $null
    try {
        $cacheDir = Get-SafeCacheDir
        if ($cacheDir) {
            $dll = Join-Path $cacheDir "Warden-$srcHash.dll"
            if ((Test-Path -LiteralPath $dll) -and -not (Test-SafeAcl $dll)) {
                Remove-Item -LiteralPath $dll -Force      # not owned/locked by admins: never load it
            }
            if (-not (Test-Path -LiteralPath $dll)) {
                Build-HelperDll $CsSource $dll
                Protect-File $dll
                Get-ChildItem -LiteralPath $cacheDir -Filter 'Warden-*.dll' | Where-Object { $_.Name -ne "Warden-$srcHash.dll" } |
                    ForEach-Object { try { Remove-Item -LiteralPath $_.FullName -Force } catch { } }
            }
            if (Test-SafeAcl $dll) {
                Add-Type -Path $dll -ErrorAction Stop
                $helpersLoaded = $true
            }
        }
    } catch {
        Write-Log "Helper DLL cache failed, compiling in memory: $($_.Exception.Message)"
        try { if ($dll -and (Test-Path -LiteralPath $dll)) { Remove-Item -LiteralPath $dll -Force } } catch { }
    }
}
if (-not $helpersLoaded) { Add-Type -TypeDefinition $CsSource }

$CoreCount    = [Math]::Min([Environment]::ProcessorCount, 64)
$BaselineJson = Join-Path $DataDir 'baseline.json'
$BaselineReg  = Join-Path $DataDir 'baseline.reg'
$HistoryFile  = Join-Path $DataDir 'history.jsonl'
$SettingsFile = Join-Path $DataDir 'settings.json'
$ProfileDir   = Join-Path $DataDir 'profiles'
$ArchiveDir   = Join-Path $DataDir 'baselines'

$script:baseline = @{}
$script:baselineInfo = ''
$script:skipBackup = $false
$script:restoreChecked = $false
$script:cur = $null
$script:devices = $null
$script:view = $null
$script:perf = $null
$script:started = $false
$script:refreshing = $false
$script:scanning = $false
$script:rescanKeepEdits = $true
$script:protectedIds = $null
$script:topo = @()
$script:settings = [pscustomobject]@{ activeProfile = ''; bootTime = ''; pending = @() }
$script:pending = @{}
$script:driftItems = @()

# ---------- registry helpers ----------
function Get-IMPath($deviceId) { "HKLM:\SYSTEM\CurrentControlSet\Enum\$deviceId\Device Parameters\Interrupt Management" }

# Reads use the .NET registry API (much faster than Get-ItemProperty / Test-Path per value).
function Get-RegSubPath($path) { if ($path.StartsWith('HKLM:\')) { $path.Substring(6) } else { $path } }

function Test-RegKey($path) {
    $k = $null
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Get-RegSubPath $path), $false)
        return [bool]($null -ne $k)
    } catch { return $false } finally { if ($k) { $k.Close() } }
}

function Get-RegVal($path, $name) {
    $k = $null
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Get-RegSubPath $path), $false)
        if ($null -ne $k) {
            $v = $k.GetValue($name, $null)
            return , $v      # the comma keeps byte[] values from being unrolled
        }
    } catch { } finally { if ($k) { $k.Close() } }
    return $null
}

function Set-RegVal($path, $name, $value, $type) {
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -LiteralPath $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
}
function Remove-RegVal($path, $name) {
    if (Test-Path -LiteralPath $path) { Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue }
}
function Remove-EmptyKey($k) {
    if (Test-Path -LiteralPath $k) {
        $i = Get-Item -LiteralPath $k
        if ($i.ValueCount -eq 0 -and $i.SubKeyCount -eq 0) { Remove-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue }
    }
}

function Read-Mask($bytes) {
    if (-not $bytes) { return [uint64]0 }
    $buf = New-Object byte[] 8
    [Array]::Copy($bytes, $buf, [Math]::Min(8, $bytes.Length))
    [BitConverter]::ToUInt64($buf, 0)
}



# ---------- device state snapshot / restore ----------
# A "state" records exactly which of the values Interrupt Warden manages are set ($null = not set).
# The registry is read in one pass by the compiled helper (RegUtil), which is much faster than PowerShell calls.
function Get-RegState($deviceId) {
    $r = [RegUtil]::Read($deviceId)
    $maskText = $null
    if ($r.Mask -and $r.Mask.Length -gt 0) { $maskText = [Convert]::ToBase64String([byte[]]$r.Mask) }
    [pscustomobject]@{
        id       = $deviceId
        msiKey   = [bool]$r.MsiKey
        apKey    = [bool]$r.ApKey
        msi      = $r.Msi
        limit    = $r.Limit
        priority = $r.Priority
        policy   = $r.Policy
        mask     = $maskText
    }
}


function Test-StateEqual($a, $b) {
    foreach ($p in 'msi', 'limit', 'priority', 'policy', 'mask') {
        if ("$($a.$p)" -ne "$($b.$p)") { return $false }
    }
    return $true
}

function Set-RegState($s) {
    $im = Get-IMPath $s.id
    $msiKey = "$im\MessageSignaledInterruptProperties"
    $apKey  = "$im\Affinity Policy"
    $dw = @(
        @($msiKey, 'MSISupported',       $s.msi),
        @($msiKey, 'MessageNumberLimit', $s.limit),
        @($apKey,  'DevicePriority',     $s.priority),
        @($apKey,  'DevicePolicy',       $s.policy)
    )
    foreach ($e in $dw) {
        if ($null -ne $e[2]) { Set-RegVal $e[0] $e[1] ([int]$e[2]) 'DWord' } else { Remove-RegVal $e[0] $e[1] }
    }
    if ($null -ne $s.mask) { Set-RegVal $apKey 'AssignmentSetOverride' ([byte[]][Convert]::FromBase64String($s.mask)) 'Binary' }
    else { Remove-RegVal $apKey 'AssignmentSetOverride' }
    if (-not $s.msiKey) { Remove-EmptyKey $msiKey }
    if (-not $s.apKey)  { Remove-EmptyKey $apKey }
}


# ---------- history / undo ----------
# Every write records the device's state from before the change. Changes made by one action share a batch id,
# so "Undo last change" reverts a whole bulk apply or "restore all" in one step.
function New-Batch { $script:batchId = [guid]::NewGuid().ToString('N') }

function Write-History($deviceId, $name, $action) {
    try {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
        if (-not $script:batchId) { New-Batch }
        $rec = [ordered]@{ time = (Get-Date).ToString('s'); batch = $script:batchId; action = $action; name = $name; before = (Get-RegState $deviceId) }
        Add-Content -LiteralPath $HistoryFile -Value (ConvertTo-Json -InputObject $rec -Compress -Depth 4)
    } catch { Write-Log "History write failed: $($_.Exception.Message)" }
}

function Read-HistoryRecords {
    $recs = @()
    if (Test-Path -LiteralPath $HistoryFile) {
        foreach ($line in [IO.File]::ReadAllLines($HistoryFile)) {
            if (-not $line.Trim()) { continue }
            try { $recs += ($line | ConvertFrom-Json) } catch { }
        }
    }
    return $recs      # callers wrap the call in @(...)
}

# The records of the most recent batch (or the very last record for old history lines without a batch id).
function Get-LastBatch {
    $recs = @(Read-HistoryRecords)
    if ($recs.Count -eq 0) { return $null }
    $last = $recs[$recs.Count - 1]
    $b = [string]$last.batch
    if ($b) { $group = @($recs | Where-Object { [string]$_.batch -eq $b }) } else { $group = @($last) }
    [pscustomobject]@{ records = $recs; group = $group; batch = $b }
}

function Get-UndoLabel {
    $lb = Get-LastBatch
    if (-not $lb) { return $null }
    $first = $lb.group[0]
    $text = "Undo: $($first.action) on '$($first.name)'"
    if ($lb.group.Count -gt 1) { $text += " (+$($lb.group.Count - 1) more)" }
    $text + " from " + ([string]$first.time).Replace('T', ' ')
}

# Reverts the last batch and removes it from the history. Returns the device ids that were touched.
function Undo-LastChange {
    $lb = Get-LastBatch
    if (-not $lb) { return @() }
    $touched = @()
    for ($i = $lb.group.Count - 1; $i -ge 0; $i--) {
        $r = $lb.group[$i]
        Set-RegState $r.before
        $touched += [string]$r.before.id
    }
    if ($lb.batch) {
        $keep = @($lb.records | Where-Object { [string]$_.batch -ne $lb.batch })
    } elseif ($lb.records.Count -gt 1) {
        $keep = @($lb.records[0..($lb.records.Count - 2)])
    } else {
        $keep = @()
    }
    $lines = [string[]]@($keep | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 4 })
    [IO.File]::WriteAllLines($HistoryFile, $lines)
    $touched
}

# ---------- settings + "reboot needed" tracking ----------
function Get-BootTime {
    try { return (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToString('s') } catch { return '' }
}

function Save-Settings {
    try {
        $script:settings.pending = @($script:pending.Keys)
        [IO.File]::WriteAllText($SettingsFile, (ConvertTo-Json -InputObject $script:settings -Depth 3), (New-Object Text.UTF8Encoding $false))
    } catch { Write-Log "Settings save failed: $($_.Exception.Message)" }
}

function Load-Settings {
    $s = [pscustomobject]@{ activeProfile = ''; bootTime = ''; pending = @() }
    try {
        if (Test-Path -LiteralPath $SettingsFile) {
            $j = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
            if ($j.activeProfile) { $s.activeProfile = [string]$j.activeProfile }
            if ($j.bootTime)      { $s.bootTime = [string]$j.bootTime }
            if ($j.pending)       { $s.pending = @($j.pending) }
        }
    } catch { Write-Log "Settings load failed: $($_.Exception.Message)" }
    $script:settings = $s
    $script:pending = @{}
    # Saved changes only count as pending until the next boot.
    $bt = Get-BootTime
    if ($bt -and $s.bootTime -eq $bt) {
        foreach ($p in @($s.pending)) { if ($p) { $script:pending[[string]$p] = $true } }
    } else {
        $s.bootTime = $bt
        Save-Settings
    }
}

function Set-Pending($deviceId, $on) {
    if ($on) { $script:pending[$deviceId] = $true } else { $script:pending.Remove($deviceId) }
    Save-Settings
}


# ---------- .reg export ----------
function Format-RegDword($name, $v) {
    if ($null -eq $v) { return "`"$name`"=-" }
    return ("`"$name`"=dword:{0:x8}" -f [int]$v)
}
function Format-RegBin($name, $b64) {
    if ($null -eq $b64) { return "`"$name`"=-" }
    $bytes = [Convert]::FromBase64String($b64)
    return "`"$name`"=hex:" + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
}

function ConvertTo-RegText($states) {
    $nl = "`r`n"
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("Windows Registry Editor Version 5.00$nl$nl")
    [void]$sb.Append("; Interrupt Warden baseline. Merge this file as administrator to restore the interrupt$nl")
    [void]$sb.Append("; settings captured below. Entries ending in =- were not set and will be removed.$nl")
    [void]$sb.Append("; Reboot afterwards.$nl$nl")
    foreach ($s in $states) {
        $im = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\$($s.id)\Device Parameters\Interrupt Management"
        $k1 = "$im\MessageSignaledInterruptProperties"
        $k2 = "$im\Affinity Policy"
        [void]$sb.Append("; $($s.name)$nl")
        if (-not $s.msiKey) {
            [void]$sb.Append("[-$k1]$nl")
        } else {
            [void]$sb.Append("[$k1]$nl")
            [void]$sb.Append((Format-RegDword 'MSISupported' $s.msi) + $nl)
            [void]$sb.Append((Format-RegDword 'MessageNumberLimit' $s.limit) + $nl)
        }
        if (-not $s.apKey) {
            [void]$sb.Append("[-$k2]$nl")
        } else {
            [void]$sb.Append("[$k2]$nl")
            [void]$sb.Append((Format-RegDword 'DevicePriority' $s.priority) + $nl)
            [void]$sb.Append((Format-RegDword 'DevicePolicy' $s.policy) + $nl)
            [void]$sb.Append((Format-RegBin 'AssignmentSetOverride' $s.mask) + $nl)
        }
        [void]$sb.Append($nl)
    }
    $sb.ToString()
}


# ---------- baseline ----------
function Load-Baseline {
    $script:baseline = @{}
    $script:baselineInfo = ''
    if (Test-Path -LiteralPath $BaselineJson) {
        try {
            $j = [IO.File]::ReadAllText($BaselineJson) | ConvertFrom-Json
            foreach ($d in @($j.devices)) { $script:baseline[[string]$d.id] = $d }
            $script:baselineInfo = [string]$j.created
        } catch {
            Write-Log "Baseline load failed: $($_.Exception.Message)"
            $script:baseline = @{}
        }
    }
}

# Writes a fresh baseline. An existing one is kept in the baselines folder (timestamped), never overwritten.
function New-Baseline {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    if (Test-Path -LiteralPath $BaselineJson) {
        try {
            New-Item -ItemType Directory -Path $ArchiveDir -Force | Out-Null
            $stamp = if ($script:baselineInfo) { $script:baselineInfo -replace '[^0-9T]', '' } else { (Get-Date).ToString('yyyyMMddTHHmmss') }
            Copy-Item -LiteralPath $BaselineJson -Destination (Join-Path $ArchiveDir "baseline-$stamp.json") -Force
            if (Test-Path -LiteralPath $BaselineReg) { Copy-Item -LiteralPath $BaselineReg -Destination (Join-Path $ArchiveDir "baseline-$stamp.reg") -Force }
        } catch { Write-Log "Baseline archive failed: $($_.Exception.Message)" }
    }
    $states = @()
    foreach ($it in $script:devices) {
        if ($it.IsUsbChild) { continue }   # children are display-only
        $s = Get-RegState $it.DeviceId
        $s | Add-Member -NotePropertyName name -NotePropertyValue $it.Name
        $states += $s
    }
    $root = [ordered]@{ created = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; devices = $states }
    $json = ConvertTo-Json -InputObject $root -Depth 5
    [IO.File]::WriteAllText($BaselineJson, $json, (New-Object Text.UTF8Encoding $false))
    [IO.File]::WriteAllText($BaselineReg, (ConvertTo-RegText $states), [Text.Encoding]::Unicode)
    Load-Baseline
    Update-Marks
}

function Update-Mark($it) {
    if ($it.IsUsbChild) {
        if ($it.ChangedMark) { $it.ChangedMark = '' }
        if ($it.PendingMark) { $it.PendingMark = '' }
        return
    }
    $mark = ''
    if ($script:baseline.ContainsKey($it.DeviceId)) {
        if (-not (Test-StateEqual (Get-RegState $it.DeviceId) $script:baseline[$it.DeviceId])) {
            $mark = ([string][char]0x25CF) + ' modified'
        }
    }
    if ($it.ChangedMark -ne $mark) { $it.ChangedMark = $mark }
    $pm = ''
    if ($script:pending.ContainsKey($it.DeviceId)) {
        $pm = 'reboot needed'
    } elseif ($it.IrqCount -gt 0 -and (($it.Msi -and -not $it.MsiActive) -or ($it.MsiOff -and $it.MsiActive))) {
        # the registry says one mode, the device is running in the other (not rebooted yet, or the driver ignores the setting)
        $pm = 'mode differs from setting'
    }
    if ($it.PendingMark -ne $pm) { $it.PendingMark = $pm }
}

function Update-Marks {
    foreach ($it in $script:devices) { Update-Mark $it }
    Update-BaselineStatus
    if ($script:view -and $ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }   # "modified" / "reboot needed" filters depend on the marks
}

function Update-DeviceButtons {
    $ok = ($null -ne $script:cur) -and $script:baseline.ContainsKey($script:cur.DeviceId)
    $real = ($null -ne $script:cur) -and (-not $script:cur.IsUsbChild)
    $nSel = @($ui.lst.SelectedItems | Where-Object { -not $_.IsUsbChild }).Count
    $ui.btnRestoreOrig.IsEnabled = [bool]$ok
    $prot = $real -and $script:protectedIds -and $script:protectedIds.ContainsKey($script:cur.DeviceId)
    $ui.btnRestartDev.IsEnabled = [bool]($real -and -not $prot)
    $ui.btnRestartDev.ToolTip = if ($prot) { 'Restart is blocked for this device: ' + $script:protectedIds[$script:cur.DeviceId] + '. Restarting it could freeze or crash Windows - reboot instead.' } else { 'Restart this device so saved settings take effect without a reboot. Anything depending on it drops briefly.' }
    $ui.btnRegedit.IsEnabled = [bool]$real
    $ui.btnApplySel.IsEnabled = ($nSel -gt 1)
}

function Update-UndoButton {
    $label = $null
    try { $label = Get-UndoLabel } catch { Write-Log "Undo label failed: $($_.Exception.Message)" }
    $ui.btnUndo.IsEnabled = [bool]$label
    $ui.btnUndo.ToolTip = if ($label) { $label } else { 'Nothing to undo yet.' }
}

function Update-BaselineStatus {
    $has = ($script:baseline.Count -gt 0)
    if ($has) {
        $n = @($script:devices | Where-Object { -not $_.IsUsbChild -and $_.ChangedMark }).Count
        $ui.lblBase.Text = "Baseline saved " + $script:baselineInfo.Replace('T', ' ') + " - $n modified"
    } else {
        $ui.lblBase.Text = 'No baseline yet. You will be asked to back up before your first change.'
    }
    $ready = ($null -ne $script:devices)
    $ui.btnBackup.Content = if ($has) { 'Update baseline' } else { 'Back up now' }
    $ui.btnBackup.IsEnabled = $ready
    $ui.btnRestoreAll.IsEnabled = $has
    $ui.btnExportReg.IsEnabled = $has
    Update-DeviceButtons
    Update-UndoButton
}

function Confirm-RestorePoint {
    if ($script:restoreChecked) { return }
    $script:restoreChecked = $true
    $msg = "Also create a Windows System Restore point before your first change?`n`nIt lets you roll the registry back from Windows recovery if something goes badly wrong. System Protection must be turned on, and Windows normally allows one restore point per 24 hours."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - restore point', 'YesNo', 'Question') -ne 'Yes') { return }
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $ui.status.Text = 'Creating a restore point...'
        $warn = $null
        Checkpoint-Computer -Description 'Interrupt Warden - before changes' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop -WarningVariable warn -WarningAction SilentlyContinue
        if ($warn) {
            [Windows.MessageBox]::Show($win, "Windows did not create a new restore point:`n`n$($warn -join "`n")`n`nYour baseline backup still protects the settings this tool changes.", 'Interrupt Warden', 'OK', 'Information') | Out-Null
        } else {
            $ui.status.Text = 'Restore point created.'
        }
    } catch {
        Write-Log "Restore point failed: $($_.Exception.Message)"
        [Windows.MessageBox]::Show($win, "Could not create a restore point:`n`n$($_.Exception.Message)`n`nContinuing without one.", 'Interrupt Warden', 'OK', 'Warning') | Out-Null
    } finally {
        $win.Cursor = $null
    }
}

function Confirm-Baseline {
    if ($script:baseline.Count -eq 0 -and -not $script:skipBackup) {
        $msg = "Before your first change, Interrupt Warden can save a backup of the current interrupt settings (MSI mode, message limit, priority and CPU affinity) for every device.`n`nWith a backup you can restore any device, or all of them, at any time, and export a .reg file to recover if Windows will not boot.`n`nBack up now?"
        $r = [Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - back up first', 'YesNoCancel', 'Question')
        if ($r -eq 'Cancel') { return $false }
        if ($r -eq 'Yes') {
            try {
                [void](New-Baseline)
                $ui.status.Text = "Backup saved to $DataDir"
            } catch {
                Write-Log "Backup failed: $($_.Exception.Message)"
                [Windows.MessageBox]::Show($win, "Could not save the backup: $($_.Exception.Message)`n`nNo changes were made.", 'Interrupt Warden', 'OK', 'Error') | Out-Null
                return $false
            }
        } else {
            $script:skipBackup = $true
        }
        # offered once, together with the first backup
        Confirm-RestorePoint
    }
    return $true
}

# ---------- profiles + drift detection ----------
function Get-HwKey($deviceId) {
    $i = $deviceId.LastIndexOf('\')
    if ($i -gt 0) { return $deviceId.Substring(0, $i) }
    return $deviceId
}

function Test-AnyValueSet($s) {
    return (($null -ne $s.msi) -or ($null -ne $s.limit) -or ($null -ne $s.priority) -or ($null -ne $s.policy) -or ($null -ne $s.mask))
}

function Get-ProfilePath($name) {
    $safe = ($name -replace '[\\/:*?"<>|]', '_').Trim()
    Join-Path $ProfileDir "$safe.json"
}

function Get-ProfileNames {
    if (-not (Test-Path -LiteralPath $ProfileDir)) { return @() }
    @(Get-ChildItem -LiteralPath $ProfileDir -Filter '*.json' | Sort-Object Name | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) })
}

# Saves the current interrupt settings as a named profile. $onlyChanged keeps just the devices that differ from the baseline.
function Save-Profile($name, $onlyChanged) {
    New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
    $entries = @()
    foreach ($it in $script:devices) {
        if ($it.IsUsbChild) { continue }
        $s = Get-RegState $it.DeviceId
        if ($onlyChanged -and $script:baseline.ContainsKey($it.DeviceId)) {
            if (Test-StateEqual $s $script:baseline[$it.DeviceId]) { continue }
        } elseif (-not (Test-AnyValueSet $s)) {
            continue
        }
        $s | Add-Member -NotePropertyName name -NotePropertyValue $it.Name
        $s | Add-Member -NotePropertyName hw -NotePropertyValue (Get-HwKey $it.DeviceId)
        $entries += $s
    }
    $root = [ordered]@{ name = $name; created = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; devices = $entries }
    [IO.File]::WriteAllText((Get-ProfilePath $name), (ConvertTo-Json -InputObject $root -Depth 5), (New-Object Text.UTF8Encoding $false))
    $script:settings.activeProfile = $name
    Save-Settings
    return $entries.Count
}

function Read-ProfileEntries($name) {
    $j = [IO.File]::ReadAllText((Get-ProfilePath $name)) | ConvertFrom-Json
    return @($j.devices)      # callers wrap the call in @(...)
}

# Matches a profile entry to a device on this machine: same instance ID, else the only device with the same
# VEN/DEV/SUBSYS/REV (instance IDs change when hardware moves to another slot).
function Find-ProfileTarget($entry) {
    $real = @($script:devices | Where-Object { -not $_.IsUsbChild })
    $m = @($real | Where-Object { $_.DeviceId -eq [string]$entry.id })
    if ($m.Count -eq 1) { return $m[0] }
    $hw = [string]$entry.hw
    if ($hw) {
        $c = @($real | Where-Object { (Get-HwKey $_.DeviceId) -eq $hw })
        if ($c.Count -eq 1) { return $c[0] }
    }
    return $null
}

# Applies a profile. Returns the devices written and the entries that found no matching device.
function Invoke-ProfileApply($name) {
    $applied = @(); $missing = @()
    New-Batch
    foreach ($e in @(Read-ProfileEntries $name)) {
        $t = Find-ProfileTarget $e
        if (-not $t) { $missing += [string]$e.name; continue }
        $st = $e | Select-Object *
        $st.id = $t.DeviceId
        if (Test-StateEqual (Get-RegState $t.DeviceId) $st) { continue }
        Write-History $t.DeviceId $t.Name "profile:$name"
        Set-RegState $st
        Set-Pending $t.DeviceId $true
        $applied += $t
    }
    # Switching profiles: devices the profile does not mention go back to Windows defaults if they have custom values.
    $matched = @{}
    foreach ($e in @(Read-ProfileEntries $name)) { $t = Find-ProfileTarget $e; if ($t) { $matched[$t.DeviceId] = $true } }
    foreach ($it in @($script:devices | Where-Object { -not $_.IsUsbChild -and -not $matched.ContainsKey($_.DeviceId) })) {
        $cur = Get-RegState $it.DeviceId
        if (-not (Test-AnyValueSet $cur)) { continue }
        Write-History $it.DeviceId $it.Name "profile:$name (reset)"
        Set-RegState ([pscustomobject]@{ id = $it.DeviceId; msiKey = $false; apKey = $false; msi = $null; limit = $null; priority = $null; policy = $null; mask = $null })
        Set-Pending $it.DeviceId $true
        $applied += $it
    }
    $script:settings.activeProfile = $name
    Save-Settings
    [pscustomobject]@{ applied = $applied; missing = $missing }
}

# Devices whose live registry state no longer matches the active profile (a driver install or Windows update rewrote them).
function Get-ProfileDrift($name) {
    $out = @()
    foreach ($e in @(Read-ProfileEntries $name)) {
        $t = Find-ProfileTarget $e
        if (-not $t) { continue }
        $st = $e | Select-Object *
        $st.id = $t.DeviceId
        if (-not (Test-StateEqual (Get-RegState $t.DeviceId) $st)) { $out += $t.Name }
    }
    return $out      # callers wrap the call in @(...)
}

# ---------- USB controller connection type ----------
# Decided from the controller's real position on the PCI bus (its chain of bridges up to the root),
# NOT from its device ID: on AMD X570 the chipset's xHCI controllers report the same ID (1022:149c)
# as the CPU's own, so an ID table cannot tell them apart.
#   Direct to CPU          : integrated in the CPU, or behind a CPU root/GPP bridge
#   Chipset to CPU         : part of the chipset (Intel PCH device 0x14+) or behind the chipset's PCIe switch (AMD/ASMedia)
#   Hub to chipset to CPU  : behind an extra PCIe switch/bridge below the chipset
#   Hub to CPU             : behind an extra PCIe switch/bridge hanging off a CPU port
function Get-PciVendor($instanceId) {
    if ($instanceId -match 'VEN_([0-9A-Fa-f]{4})') { return $Matches[1].ToUpper() }
    ''
}


function Get-PciChain($instanceId) {
    # Human-readable list of every PCI hop from the controller up to the root bus.
    $parts = @()
    $cur = $instanceId
    for ($i = 0; $i -lt 16 -and $cur -and $cur -like 'PCI\*'; $i++) {
        $nm = [Pnp]::Name($cur)
        if (-not $nm) { $nm = $cur }
        $v = ''
        if ($cur -match 'VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})') { $v = "$($Matches[1]):$($Matches[2])" }
        $addr = [Pnp]::Address($cur)
        $loc = ''
        if ($addr -ge 0) {
            $d = [int](($addr -shr 16) -band 0xFFFF)
            $f = [int]($addr -band 7)
            $loc = ' @ dev ' + $d.ToString('X2') + '.' + $f
        }
        $parts += "$nm  [$v$loc]"
        $cur = [Pnp]::Parent($cur)
    }
    $parts -join "`n    <-  "
}


function Get-UsbPath($instanceId) {
    try {
        $bridges = New-Object System.Collections.ArrayList     # PCI ancestors, nearest first
        $cur = [Pnp]::Parent($instanceId)
        for ($i = 0; $i -lt 16 -and $cur -and $cur -like 'PCI\*'; $i++) {
            [void]$bridges.Add($cur)
            $cur = [Pnp]::Parent($cur)
        }
        $bridges.Reverse()                                      # now: root-attached bridge first
        $n = $bridges.Count
        $top = if ($n -gt 0) { $bridges[0] } else { $instanceId }
        $topVen = Get-PciVendor $top
        $addr = [Pnp]::Address($top)
        $topDev = if ($addr -ge 0) { [int](($addr -shr 16) -band 0xFFFF) } else { -1 }

        $chip = $false
        $viaAsm = $false
        $hubs = 0
        if ($topVen -eq '8086' -and $topDev -ge 0x14) {
            # Intel PCH functions live at device 0x14 and above on bus 0.
            $chip = $true
            $hubs = [Math]::Max(0, $n - 1)
        } else {
            # AMD/ASMedia chipset = a PCIe switch (upstream + downstream port) behind a CPU bridge.
            for ($k = 1; $k -lt $n; $k++) {
                $v = Get-PciVendor $bridges[$k]
                if ($v -eq '1022' -or $v -eq '1B21') {
                    $chip = $true
                    $viaAsm = ($v -eq '1B21')
                    $hubs = [Math]::Max(0, $n - ($k + 2))
                    break
                }
            }
            if (-not $chip) { $hubs = [Math]::Max(0, $n - 1) }
        }
        if ($chip -and $hubs -eq 2 -and $topVen -eq '1022') {
            # X670/X870-style second chipset: every extra hop is an AMD bridge.
            $allAmd = $true
            foreach ($bg in $bridges) { if ((Get-PciVendor $bg) -ne '1022') { $allAmd = $false } }
            if ($allAmd) { return 'Chipset (daisy-chained) to CPU' }
        }
        if ($chip -and $hubs -gt 0) { return 'Hub to chipset to CPU' }
        if ($chip -and $viaAsm) { return 'Chipset to CPU (or ASMedia add-in card)' }
        if ($chip) { return 'Chipset to CPU' }
        if ($hubs -gt 0) { return 'Hub to CPU' }
        return 'Direct to CPU'
    } catch { return $null }
}



# ---------- device enumeration ----------
# Everything in this section also runs inside the background scan runspace (see Start-DeviceScan), so these
# functions only touch their arguments, [Pnp]/[CfgIrq]/[RegUtil] and the two caches below.
function Read-ItemState($item) {
    $s = Get-RegState $item.DeviceId
    $item.MsiKeyPresent = $s.msiKey
    $item.Msi      = ([int]$s.msi) -eq 1
    $item.MsiOff   = ($null -ne $s.msi) -and (([int]$s.msi) -eq 0)
    $item.Limit    = [int]$s.limit
    $item.Priority = [int]$s.priority
    $item.Policy   = [int]$s.policy
    if ($s.mask) { $item.Mask = Read-Mask ([Convert]::FromBase64String($s.mask)) } else { $item.Mask = [uint64]0 }
}

# PnP parent lookups and names are cached for the duration of one scan: the USB walk climbs the same
# ancestors over and over, and each uncached lookup is a cfgmgr32 round trip.
function Get-ParentCached($id) {
    if (-not $id) { return $null }
    if (-not $script:parentCache) { $script:parentCache = @{} }
    if ($script:parentCache.ContainsKey($id)) { return $script:parentCache[$id] }
    $p = [Pnp]::Parent($id)
    $script:parentCache[$id] = $p
    return $p
}

function Get-NameFromInstance($instanceId) {
    if (-not $instanceId) { return $null }
    if (-not $script:nameCache) { $script:nameCache = @{} }
    if ($script:nameCache.ContainsKey($instanceId)) { return $script:nameCache[$instanceId] }
    $n = [Pnp]::BusDesc($instanceId)
    if (-not $n) { $n = [Pnp]::Name($instanceId) }
    $script:nameCache[$instanceId] = $n
    return $n
}

function Test-GenericUsbName($name) {
    if (-not $name) { return $true }
    return [bool]($name -match '^(USB Input Device|HID-compliant mouse|HID Keyboard Device|HID-compliant (consumer|vendor|device|system controller)|USB Composite Device|Generic USB Hub|USB Root Hub)')
}

function Get-BestDeviceName($instanceId, $fallbackName) {
    # Prefer the USB product string (Bus reported device description - same source USB TreeView uses).
    # If this node only has a generic HID name, walk up a couple of parents (composite / USB device)
    # to find the vendor product string (e.g. "Rapoo Gaming Mouse", "Corsair K65 Mini Keyboard").
    $names = @()
    $cur = $instanceId
    for ($i = 0; $i -lt 4 -and $cur; $i++) {
        $n = Get-NameFromInstance $cur
        if ($n) { $names += $n }
        $cur = Get-ParentCached $cur
        if ($cur -like 'PCI\*' -or $cur -like 'USB\ROOT_HUB*') { break }
    }
    if ($fallbackName) { $names += $fallbackName }

    foreach ($n in $names) {
        if (-not (Test-GenericUsbName $n)) { return $n }
    }
    if ($names.Count -gt 0) { return $names[0] }
    if ($fallbackName) { return $fallbackName }
    $instanceId
}

# Which PCI USB controller does this node sit under? Memoized: every node on the way up shares the answer,
# so each ancestor is only resolved once per scan (hashtables are case-insensitive for string keys).
function Find-UsbControllerParent($instanceId, $controllerIds) {
    if (-not $script:ctrlCache) { $script:ctrlCache = @{} }
    $path = New-Object System.Collections.ArrayList
    $cur = $instanceId
    $found = $null
    for ($i = 0; $i -lt 12 -and $cur; $i++) {
        if ($controllerIds.ContainsKey($cur)) { $found = $cur; break }
        if ($script:ctrlCache.ContainsKey($cur)) { $found = $script:ctrlCache[$cur]; break }
        [void]$path.Add($cur)
        $cur = Get-ParentCached $cur
    }
    foreach ($p in $path) { $script:ctrlCache[$p] = $found }
    return $found
}

# "(port 3)" from the node's LocationInfo ("Port_#0003.Hub_#0001"), looking at the node and a few parents.
function Get-PortLabel($instanceId) {
    $cur = $instanceId
    for ($i = 0; $i -lt 4 -and $cur; $i++) {
        $loc = [Pnp]::Location($cur)
        if ($loc -and $loc -match 'Port_#0*(\d+)') { return " (port $($Matches[1]))" }
        $cur = Get-ParentCached $cur
        if ($cur -like 'PCI\*') { break }
    }
    return ''
}

# USB tree below every controller: hubs and the devices behind them, with port numbers.
# Walks the real PnP parent chain, so a device only appears under the controller (and hub) it is plugged into.
# Returns @{ Rows = ctrlId -> ordered rows (Name, Level); Notes = ctrlId -> hint text }.
function Get-UsbTree($controllerIds) {
    $rows = @{}; $notes = @{}
    if ($controllerIds.Count -eq 0) { return [pscustomobject]@{ Rows = $rows; Notes = $notes } }
    try {
        $hubIds = @{}
        $nodes = New-Object System.Collections.ArrayList
        foreach ($enum in 'USB', 'HID', 'USBSTOR', 'USBPRINT', 'BTH') {
            foreach ($depId in [Pnp]::List($enum)) {
                if ($depId -like 'USB\ROOT_HUB*') { continue }
                $ctrl = Find-UsbControllerParent $depId $controllerIds
                if (-not $ctrl) { continue }
                $name = Get-BestDeviceName $depId ([Pnp]::Name($depId))
                if ($name -match '(?i)^USB Root Hub') { continue }
                $isHub = (($enum -eq 'USB') -and ($name -match '(?i)\bhub\b|^ASM107\d'))
                if ($isHub) { $hubIds[$depId] = $true }
                $kind = 'other'
                if ($enum -eq 'HID') { $kind = 'input' }
                if ($enum -eq 'USBSTOR' -or $name -match '(?i)audio|\bdac\b|sound|headset|headphone|speaker|microphone|webcam|camera|capture|video|elgato|cam link|interface|ssd|drive|disk|storage') { $kind = 'heavy' }
                [void]$nodes.Add([pscustomobject]@{ Id = $depId; Ctrl = $ctrl; Name = $name; IsHub = $isHub; Kind = $kind; Parent = $null })
            }
        }

        # Which hub (or the controller itself) is each node plugged into?
        foreach ($nd in $nodes) {
            $p = Get-ParentCached $nd.Id
            $up = $null
            for ($i = 0; $i -lt 12 -and $p; $i++) {
                if ($p -eq $nd.Ctrl) { $up = $p; break }
                if ($hubIds.ContainsKey($p)) { $up = $p; break }
                $p = Get-ParentCached $p
            }
            $nd.Parent = if ($up) { $up } else { $nd.Ctrl }
        }

        # De-duplicate: hubs by instance, other devices by name under the same parent
        # (a composite device shows up as several nodes with the same product string).
        $seen = @{}
        $kids = @{}
        foreach ($nd in $nodes) {
            $key = if ($nd.IsHub) { 'H|' + $nd.Id } else { $nd.Parent + '|' + $nd.Name }
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            if (-not $kids.ContainsKey($nd.Parent)) { $kids[$nd.Parent] = New-Object System.Collections.ArrayList }
            [void]$kids[$nd.Parent].Add($nd)
        }

        foreach ($c in $controllerIds.Keys) {
            $list = New-Object System.Collections.ArrayList
            # depth-first, children sorted by name
            $emit = $null
            $emit = {
                param($parentId, $level)
                if (-not $kids.ContainsKey($parentId)) { return }
                foreach ($k in ($kids[$parentId] | Sort-Object Name)) {
                    $label = $k.Name + (Get-PortLabel $k.Id)
                    if ($k.IsHub) { $label = 'Hub: ' + $label }
                    [void]$list.Add([pscustomobject]@{ Name = $label; Level = $level; Kind = $k.Kind })
                    if ($k.IsHub -and $level -lt 6) { & $emit $k.Id ($level + 1) }
                }
            }
            & $emit $c 1
            if ($list.Count) { $rows[$c] = $list }

            $inputs = @($list | Where-Object { $_.Kind -eq 'input' })
            $heavy  = @($list | Where-Object { $_.Kind -eq 'heavy' } | ForEach-Object { $_.Name })
            if ($inputs.Count -and $heavy.Count) {
                $notes[$c] = "Input devices (mouse/keyboard) share this controller with: " + ($heavy -join ', ') + ". Audio, capture and storage traffic can add latency on a shared controller."
            }
        }
    } catch { }
    [pscustomobject]@{ Rows = $rows; Notes = $notes }
}



# ---------- categories + protected devices ----------
function Get-DeviceCategory($name, $isUsbController) {
    if ($isUsbController) { return @('USB controllers', 3) }
    if ($name -match 'GeForce|Radeon|NVIDIA|Display|Graphics|VGA|Intel\(R\) (UHD|Iris|Arc)') { return @('Graphics', 0) }
    if ($name -match 'Ethernet|Network|Wi-?Fi|Wireless|\bNIC\b|Gigabit|LAN\b') { return @('Network', 1) }
    if ($name -match 'NVM Express|NVMe|SATA|AHCI|RAID|Storage|SD Host|Card Reader') { return @('Storage', 2) }
    if ($name -match 'Audio') { return @('Audio', 4) }
    if ($name -match 'Bridge|Root Port|PCI Express|SMBus|LPC|ISA|Management Engine|Host Bridge|Platform|Thermal|Signal Processing|Gaussian|Serial IO|GPIO|I2C|UART') { return @('System and bridges', 5) }
    return @('Other', 6)
}

# Devices whose restart could freeze or crash Windows: the controller the system drive sits behind, and the
# GPU(s) driving a display. If detection fails, every storage controller / GPU is treated as protected.
function Get-ProtectedIds($pciList) {
    $prot = @{}
    $sysOk = $false
    try {
        $letter = $env:SystemDrive.Substring(0, 1)
        $diskNo = (Get-Partition -DriveLetter $letter -ErrorAction Stop).DiskNumber
        $drive = Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop | Where-Object { $_.Index -eq $diskNo } | Select-Object -First 1
        if ($drive -and $drive.PNPDeviceID) {
            $cur = $drive.PNPDeviceID
            for ($i = 0; $i -lt 12 -and $cur; $i++) {
                if ($cur -like 'PCI\*') { $prot[$cur] = 'the system drive (' + $env:SystemDrive + ') is behind it'; $sysOk = $true; break }
                $cur = [Pnp]::Parent($cur)
            }
        }
    } catch { }
    $gpuOk = $false
    try {
        foreach ($v in (Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)) {
            if ($v.PNPDeviceID -like 'PCI\*' -and $v.CurrentHorizontalResolution) { $prot[$v.PNPDeviceID] = 'it is driving your display'; $gpuOk = $true }
        }
    } catch { }
    foreach ($p in $pciList) {
        $cat = (Get-DeviceCategory $p.Name $false)[0]
        if (-not $sysOk -and $cat -eq 'Storage') { $prot[$p.DeviceID] = 'it may host the system drive (could not be checked)' }
        if (-not $gpuOk -and $cat -eq 'Graphics') { $prot[$p.DeviceID] = 'it may be driving your display (could not be checked)' }
    }
    return $prot
}

# ---------- device scan ----------
# Returns the device list (PCI devices, with USB controllers followed by their hubs and devices).
function Get-Devices {
    $script:parentCache = @{}; $script:nameCache = @{}; $script:ctrlCache = @{}
    $list = New-Object System.Collections.ArrayList

    # One fast enumeration of every present PCI device (instance ID + name).
    $pci = New-Object System.Collections.ArrayList
    foreach ($devId in [Pnp]::List('PCI')) {
        $nm = [Pnp]::Name($devId)
        if (-not $nm) { $nm = $devId }
        [void]$pci.Add([pscustomobject]@{ DeviceID = $devId; Name = $nm })
    }

    # PCI devices that look like USB host controllers
    $controllerIds = @{}
    foreach ($p in $pci) {
        if ($p.Name -match 'USB|xHCI|eXtensible Host Controller|Host Controller') { $controllerIds[$p.DeviceID] = $true }
    }
    $tree = Get-UsbTree $controllerIds
    $prot = Get-ProtectedIds $pci
    $seq = 0

    foreach ($d in ($pci | Sort-Object Name)) {
        $item = New-Object DevItem
        $item.Name = $d.Name
        $item.DeviceId = $d.DeviceID
        $item.Hw = Get-HwKey $d.DeviceID
        $item.IndentLevel = 0
        $item.IsUsbChild = $false

        $irqs = @([CfgIrq]::Get($d.DeviceID))
        $item.IrqCount = $irqs.Count
        $item.Irq = if ($irqs.Count) { ($irqs -join ', ') } else { 'none' }
        $item.MsiActive = [bool]($irqs | Where-Object { $_ -lt 0 })

        Read-ItemState $item
        $item.Badge = if ($item.MsiActive) { 'MSI' } elseif ($irqs.Count) { 'LINE' } else { '-' }

        $item.IsUsbController = $controllerIds.ContainsKey($item.DeviceId)
        $cat = Get-DeviceCategory $item.Name $item.IsUsbController
        $item.Category = $cat[0]; $item.CategoryOrder = $cat[1]
        $item.Seq = $seq++

        if ($item.IsUsbController) {
            $item.Topo = Get-UsbPath $item.DeviceId
            # "likely": the path is inferred from the controller's position on the PCI bus, not read from hardware
            $item.Sub = if ($item.Topo) { 'likely ' + $item.Topo } else { '' }
            if ($tree.Notes.ContainsKey($item.DeviceId)) { $item.Note = $tree.Notes[$item.DeviceId] }
        } else {
            $item.Sub = ''
        }
        [void]$list.Add($item)

        # Informational child rows under USB controllers so the left pane mirrors what USB TreeView shows
        # (hubs, mouse, keyboard, ... with their port numbers).
        if ($tree.Rows.ContainsKey($item.DeviceId)) {
            $n = 0
            foreach ($row in $tree.Rows[$item.DeviceId]) {
                $child = New-Object DevItem
                $child.Name = $row.Name
                $child.DeviceId = $item.DeviceId + '|child|' + $n++        # unique key, not a real DeviceID
                $child.IsUsbChild = $true
                $child.IsUsbController = $false
                $child.ParentControllerId = $item.DeviceId
                $child.IndentLevel = [int]$row.Level
                $child.IrqCount = 0
                $child.Irq = ''
                $child.Badge = 'USB'
                $child.Sub = ''
                $child.Msi = $false
                $child.MsiKeyPresent = $false
                $child.MsiActive = $false
                $child.Limit = 0
                $child.Priority = 0
                $child.Policy = 0
                $child.Mask = [uint64]0
                $child.Category = $item.Category; $child.CategoryOrder = $item.CategoryOrder
                $child.Seq = $seq++
                [void]$list.Add($child)
            }
        }
    }
    [pscustomobject]@{ Items = $list; Protected = $prot }
}

# ---------- background scan ----------
# The scan (hundreds of cfgmgr32 / registry calls, plus a CIM query) runs in its own runspace, so the window
# never freezes. The runspace gets copies of the functions it needs; results are collected by a UI timer.
$script:scanFuncs = @('Get-RegState', 'Read-Mask', 'Read-ItemState', 'Get-ParentCached', 'Get-NameFromInstance', 'Test-GenericUsbName',
    'Get-BestDeviceName', 'Find-UsbControllerParent', 'Get-PortLabel', 'Get-UsbTree', 'Get-PciVendor', 'Get-UsbPath', 'Get-HwKey',
    'Get-DeviceCategory', 'Get-ProtectedIds', 'Get-Devices')

function Start-DeviceScan($keepEdits) {
    if ($script:scanning) { $script:rescanQueued = $true; return }
    $script:scanning = $true
    $script:rescanQueued = $false
    $script:rescanKeepEdits = $keepEdits
    $ui.status.Text = 'Scanning devices...'
    try {
        if (-not $script:scanCode) {
            # Copy the scan functions' source text straight from this script (parsed once).
            $tokens = $null; $perr = $null
            $ast = if ($AppSource) { [Management.Automation.Language.Parser]::ParseInput($AppSource, [ref]$tokens, [ref]$perr) }
                   else { [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$perr) }
            $names = $script:scanFuncs
            $defs = $ast.FindAll({ param($n) ($n -is [Management.Automation.Language.FunctionDefinitionAst]) -and ($names -contains $n.Name) }, $true)
            if (@($defs).Count -ne $names.Count) { throw "could not find all scan functions in the script ($(@($defs).Count) of $($names.Count))" }
            $script:scanCode = (@($defs | ForEach-Object { $_.Extent.Text }) -join "`n") + "`nGet-Devices"
        }
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = 'MTA'
        $rs.Open()
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        [void]$ps.AddScript($script:scanCode)
        $script:scanPs = $ps
        $script:scanRs = $rs
        $script:scanAsync = $ps.BeginInvoke()
        $script:scanTimer.Start()
    } catch {
        $script:scanning = $false
        Write-Log "Could not start background scan: $($_.Exception.Message)"
        $ui.status.Text = "Device scan failed: $($_.Exception.Message)"
    }
}

$script:scanTimer = New-Object Windows.Threading.DispatcherTimer
$script:scanTimer.Interval = [TimeSpan]::FromMilliseconds(150)
$script:scanTimer.Add_Tick({
    if (-not $script:scanAsync -or -not $script:scanAsync.IsCompleted) { return }
    $script:scanTimer.Stop()
    $res = $null; $err = $null
    try {
        $out = @($script:scanPs.EndInvoke($script:scanAsync))
        foreach ($e in @($script:scanPs.Streams.Error)) { Write-Log "Scan error: $e" }
        $res = $out | Where-Object { $_ -and $_.PSObject.Properties['Items'] } | Select-Object -Last 1
        if (-not $res) { $err = 'the scan returned no data' }
    } catch { $err = $_.Exception.Message }
    try { $script:scanPs.Dispose(); $script:scanRs.Dispose() } catch { }
    $script:scanAsync = $null
    $script:scanning = $false
    if ($err) {
        Write-Log "Device scan failed: $err"
        $ui.status.Text = "Device scan failed: $err"
        return
    }
    Complete-DeviceScan $res $script:rescanKeepEdits
    if ($script:rescanQueued) { Start-DeviceScan $true }
})

# ---------- UI ----------
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Interrupt Warden" Width="1060" Height="760" MinWidth="900" MinHeight="620"
        Background="#14161C" FontFamily="Segoe UI" FontSize="13" WindowStartupLocation="CenterScreen" WindowState="Maximized">
  <Window.Resources>
    <SolidColorBrush x:Key="Accent" Color="#6366F1"/>
    <SolidColorBrush x:Key="Ink" Color="#E6E8EF"/>
    <SolidColorBrush x:Key="Muted" Color="#9AA1B2"/>
    <Style TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource Ink}"/></Style>
    <Style TargetType="CheckBox"><Setter Property="Foreground" Value="{StaticResource Ink}"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="ListBoxItem">
      <Setter Property="Foreground" Value="#E6E8EF"/>
      <Setter Property="Padding" Value="8,4"/>
      <Setter Property="Margin" Value="0,1"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ListBoxItem">
          <Border x:Name="bd" Background="Transparent" CornerRadius="8" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#2A2E3A"/></Trigger>
            <Trigger Property="IsSelected" Value="True"><Setter TargetName="bd" Property="Background" Value="#2B2F55"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="ComboBoxItem">
      <Setter Property="Foreground" Value="#E6E8EF"/>
      <Setter Property="Padding" Value="10,6"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ComboBoxItem">
          <Border x:Name="bd" Background="Transparent" CornerRadius="4" Padding="{TemplateBinding Padding}">
            <ContentPresenter/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="bd" Property="Background" Value="#2A2E3A"/></Trigger>
            <Trigger Property="IsSelected" Value="True"><Setter TargetName="bd" Property="Background" Value="#2B2F55"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="#1D2028"/><Setter Property="CornerRadius" Value="12"/>
      <Setter Property="Padding" Value="18"/><Setter Property="Margin" Value="0,0,0,14"/>
      <Setter Property="BorderBrush" Value="#2E333F"/><Setter Property="BorderThickness" Value="1"/>
    </Style>
    <Style x:Key="Label" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{StaticResource Muted}"/><Setter Property="FontSize" Value="11"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
    </Style>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="White"/><Setter Property="Background" Value="{StaticResource Accent}"/>
      <Setter Property="Padding" Value="18,9"/><Setter Property="Cursor" Value="Hand"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="8" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.88"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="Ghost" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#2A2E3A"/><Setter Property="Foreground" Value="{StaticResource Ink}"/>
      <Setter Property="Padding" Value="12,6"/><Setter Property="FontWeight" Value="Normal"/>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Padding" Value="8,6"/><Setter Property="BorderBrush" Value="#2E333F"/><Setter Property="Foreground" Value="{StaticResource Ink}"/>
      <Setter Property="Background" Value="#14161C"/><Setter Property="CaretBrush" Value="#E6E8EF"/>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Padding" Value="10,7"/>
      <Setter Property="Foreground" Value="#E6E8EF"/>
      <Setter Property="Background" Value="#14161C"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="ComboBox">
          <Grid>
            <ToggleButton x:Name="tb" ClickMode="Press" Focusable="False"
                          IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
              <ToggleButton.Template><ControlTemplate TargetType="ToggleButton">
                <Border Background="#14161C" BorderBrush="#2E333F" BorderThickness="1" CornerRadius="6"/>
              </ControlTemplate></ToggleButton.Template>
            </ToggleButton>
            <ContentPresenter IsHitTestVisible="False" Margin="{TemplateBinding Padding}" Content="{TemplateBinding SelectionBoxItem}"
                              VerticalAlignment="Center" HorizontalAlignment="Left"/>
            <Path Data="M0,0 L4,4 L8,0" Stroke="#9AA1B2" StrokeThickness="1.5" HorizontalAlignment="Right"
                  VerticalAlignment="Center" Margin="0,0,12,0" IsHitTestVisible="False"/>
            <Popup IsOpen="{TemplateBinding IsDropDownOpen}" Placement="Bottom" AllowsTransparency="True" Focusable="False" PopupAnimation="Fade">
              <Border MinWidth="{Binding ActualWidth, ElementName=tb}" MaxHeight="300" Margin="0,2,0,0" Padding="4"
                      Background="#1D2028" BorderBrush="#2E333F" BorderThickness="1" CornerRadius="6">
                <ScrollViewer><StackPanel IsItemsHost="True"/></ScrollViewer>
              </Border>
            </Popup>
          </Grid>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
  </Window.Resources>

  <Grid Margin="18">
    <Grid.ColumnDefinitions><ColumnDefinition Width="340" MinWidth="240" MaxWidth="1000"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*" MinWidth="420"/></Grid.ColumnDefinitions>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>

    <!-- drift banner -->
    <Border x:Name="bannerDrift" Grid.Row="0" Grid.ColumnSpan="3" Visibility="Collapsed" Background="#3B2F12" BorderBrush="#F59E0B" BorderThickness="1" CornerRadius="8" Padding="12,8" Margin="0,0,0,12">
      <DockPanel>
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center" Margin="12,0,0,0">
          <Button x:Name="btnDriftApply" Content="Re-apply profile" Style="{StaticResource Ghost}" Margin="0,0,8,0"/>
          <Button x:Name="btnDriftDismiss" Content="Dismiss" Style="{StaticResource Ghost}"/>
        </StackPanel>
        <TextBlock x:Name="lblDrift" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#FCD34D"/>
      </DockPanel>
    </Border>

    <!-- device list -->
    <Border Style="{StaticResource Card}" Grid.Row="1" Grid.Column="0" Padding="14" Margin="0">
      <Grid>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <Grid Margin="4,0,0,10">
          <TextBlock Text="Devices" FontSize="20" FontWeight="Bold" VerticalAlignment="Center"/>
          <Button x:Name="btnRefresh" Content="Refresh" Style="{StaticResource Ghost}" HorizontalAlignment="Right" ToolTip="Re-scan devices and USB ports (F5). Also happens automatically when a device is plugged in or removed."/>
        </Grid>
        <TextBox x:Name="txtSearch" Grid.Row="1" Margin="0,0,0,8" ToolTip="Filter by name or IRQ"/>
        <ComboBox x:Name="cmbFilter" Grid.Row="2" Margin="0,0,0,8" Padding="10,5" ToolTip="Show only some devices"/>
        <ListBox x:Name="lst" Grid.Row="3" BorderThickness="0" Background="Transparent" HorizontalContentAlignment="Stretch"
                 SelectionMode="Extended" ScrollViewer.HorizontalScrollBarVisibility="Disabled">
          <ListBox.GroupStyle><GroupStyle><GroupStyle.HeaderTemplate><DataTemplate>
            <TextBlock Text="{Binding Name}" Foreground="#9AA1B2" FontSize="11" FontWeight="Bold" Margin="4,10,0,2"/>
          </DataTemplate></GroupStyle.HeaderTemplate></GroupStyle></ListBox.GroupStyle>
          <ListBox.ItemTemplate><DataTemplate>
            <Grid Margin="2,5">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <StackPanel>
                <TextBlock Text="{Binding DisplayName}" ToolTip="{Binding DisplayName}" TextTrimming="CharacterEllipsis" FontWeight="SemiBold"/>
                <StackPanel Orientation="Horizontal">
                  <StackPanel.Style><Style TargetType="StackPanel">
                    <Style.Triggers><MultiDataTrigger>
                      <MultiDataTrigger.Conditions>
                        <Condition Binding="{Binding Sub}" Value=""/>
                        <Condition Binding="{Binding ChangedMark}" Value=""/>
                        <Condition Binding="{Binding PendingMark}" Value=""/>
                      </MultiDataTrigger.Conditions>
                      <Setter Property="Visibility" Value="Collapsed"/>
                    </MultiDataTrigger></Style.Triggers>
                  </Style></StackPanel.Style>
                  <TextBlock Text="{Binding Sub}" Foreground="#9AA1B2" FontSize="11" TextTrimming="CharacterEllipsis"/>
                  <TextBlock Text="{Binding ChangedMark}" Foreground="#F59E0B" FontSize="11" Margin="8,0,0,0"/>
                  <TextBlock Text="{Binding PendingMark}" Foreground="#38BDF8" FontSize="11" Margin="8,0,0,0"/>
                </StackPanel>
              </StackPanel>
              <Border Grid.Column="1" Background="#2B2F55" CornerRadius="10" Padding="8,2" VerticalAlignment="Center" Margin="8,0,0,0">
                <TextBlock Text="{Binding Badge}" Foreground="#A5B4FC" FontSize="11" FontWeight="Bold"/>
              </Border>
            </Grid>
          </DataTemplate></ListBox.ItemTemplate>
        </ListBox>
        <StackPanel Grid.Row="4" Margin="0,10,0,0">
          <TextBlock x:Name="lblBase" Foreground="#9AA1B2" FontSize="11" TextWrapping="Wrap" Margin="2,0,0,8"/>
          <WrapPanel>
            <Button x:Name="btnBackup" Content="Back up now" Style="{StaticResource Ghost}" Margin="0,0,6,6"/>
            <Button x:Name="btnRestoreAll" Content="Restore all" Style="{StaticResource Ghost}" Margin="0,0,6,6"/>
            <Button x:Name="btnUndo" Content="Undo last change" Style="{StaticResource Ghost}" Margin="0,0,6,6"/>
            <Button x:Name="btnExportReg" Content="Export .reg" Style="{StaticResource Ghost}" Margin="0,0,6,6"/>
            <Button x:Name="btnReport" Content="Copy report" Style="{StaticResource Ghost}" Margin="0,0,0,6" ToolTip="Copy a text report of every device, its mode, IRQs, affinity and USB path - handy for forum and Discord posts."/>
          </WrapPanel>
          <TextBlock Text="PROFILES" Style="{StaticResource Label}" Margin="2,6,0,4"/>
          <ComboBox x:Name="cmbProfile" Padding="10,5" Margin="0,0,0,6" ToolTip="Named sets of interrupt settings. Devices are matched by hardware ID, so a profile survives a device moving slots."/>
          <WrapPanel>
            <Button x:Name="btnProfSave" Content="Save as..." Style="{StaticResource Ghost}" Margin="0,0,6,6" Padding="10,5"/>
            <Button x:Name="btnProfApply" Content="Apply" Style="{StaticResource Ghost}" Margin="0,0,6,6" Padding="10,5"/>
            <Button x:Name="btnProfImport" Content="Import" Style="{StaticResource Ghost}" Margin="0,0,6,6" Padding="10,5"/>
            <Button x:Name="btnProfExport" Content="Export" Style="{StaticResource Ghost}" Margin="0,0,6,6" Padding="10,5"/>
            <Button x:Name="btnProfDelete" Content="Delete" Style="{StaticResource Ghost}" Margin="0,0,0,6" Padding="10,5"/>
          </WrapPanel>
        </StackPanel>
      </Grid>
    </Border>

    <!-- drag to resize the device list -->
    <GridSplitter Grid.Row="1" Grid.Column="1" Width="16" HorizontalAlignment="Center" VerticalAlignment="Stretch"
                  ResizeDirection="Columns" ResizeBehavior="PreviousAndNext" ShowsPreview="False" Cursor="SizeWE"
                  Background="Transparent" Focusable="False" ToolTip="Drag to resize the device list">
      <GridSplitter.Template><ControlTemplate TargetType="GridSplitter">
        <Border Background="Transparent">
          <Border x:Name="grip" Width="3" CornerRadius="2" HorizontalAlignment="Center" Margin="0,8" Background="#2E333F"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="grip" Property="Background" Value="#6366F1"/></Trigger>
          <Trigger Property="IsDragging" Value="True"><Setter TargetName="grip" Property="Background" Value="#6366F1"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></GridSplitter.Template>
    </GridSplitter>

    <!-- details -->
    <ScrollViewer Grid.Row="1" Grid.Column="2" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="detail" IsEnabled="False">
        <Border Style="{StaticResource Card}">
          <StackPanel>
            <TextBlock x:Name="lblName" FontSize="20" FontWeight="Bold" TextWrapping="Wrap"/>
            <TextBlock x:Name="lblId" Style="{StaticResource Label}" Margin="0,4,0,0" TextWrapping="Wrap"/>
            <TextBlock x:Name="lblTopo" Foreground="#A5B4FC" FontSize="12" Margin="0,8,0,0" TextWrapping="Wrap" Visibility="Collapsed"/>
            <TextBlock x:Name="lblNote" Foreground="#FCD34D" FontSize="12" Margin="0,6,0,0" TextWrapping="Wrap" Visibility="Collapsed"/>
          </StackPanel>
        </Border>

        <Border Style="{StaticResource Card}">
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <StackPanel><TextBlock Text="IRQ" Style="{StaticResource Label}"/><TextBlock x:Name="lblIrq" FontSize="16" FontWeight="SemiBold" TextWrapping="Wrap"/></StackPanel>
            <StackPanel Grid.Column="1"><TextBlock Text="MODE IN USE" Style="{StaticResource Label}"/><TextBlock x:Name="lblMode" FontSize="16" FontWeight="SemiBold"/></StackPanel>
            <StackPanel Grid.Column="2"><TextBlock Text="ALLOCATED VECTORS" Style="{StaticResource Label}"/><TextBlock x:Name="lblAlloc" FontSize="16" FontWeight="SemiBold"/></StackPanel>
          </Grid>
        </Border>

        <Border Style="{StaticResource Card}">
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="14"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <StackPanel>
              <TextBlock Text="MESSAGE SIGNALED INTERRUPTS" Style="{StaticResource Label}"/>
              <CheckBox x:Name="chkMsi" Content="Enable MSI mode" Margin="0,4,0,0"/>
              <TextBlock x:Name="lblKey" Foreground="#9AA1B2" FontSize="11" Margin="22,2,0,0"/>
            </StackPanel>
            <StackPanel Grid.Column="2">
              <TextBlock Text="MESSAGE LIMIT (0 = driver default)" Style="{StaticResource Label}"/>
              <TextBox x:Name="txtLimit"/>
            </StackPanel>
            <StackPanel Grid.Row="2">
              <TextBlock Text="INTERRUPT PRIORITY" Style="{StaticResource Label}"/>
              <ComboBox x:Name="cmbPrio"/>
            </StackPanel>
            <StackPanel Grid.Row="2" Grid.Column="2">
              <TextBlock Text="AFFINITY POLICY" Style="{StaticResource Label}"/>
              <ComboBox x:Name="cmbPolicy"/>
            </StackPanel>
          </Grid>
        </Border>

        <Border Style="{StaticResource Card}">
          <StackPanel>
            <Grid Margin="0,0,0,10">
              <TextBlock Text="CPU AFFINITY" Style="{StaticResource Label}" VerticalAlignment="Center" Margin="0"/>
            </Grid>
            <TextBlock x:Name="lblCpuTopo" Foreground="#A5B4FC" FontSize="12" Margin="0,0,0,8" TextWrapping="Wrap"/>
            <WrapPanel x:Name="wrapSets" Margin="0,0,0,12"/>
            <WrapPanel x:Name="wrapCores"/>
            <TextBlock x:Name="lblCoreHint" Foreground="#9AA1B2" FontSize="11" Margin="0,10,0,0" TextWrapping="Wrap"/>
          </StackPanel>
        </Border>

        <Border Style="{StaticResource Card}">
          <StackPanel>
            <Grid Margin="0,0,0,10">
              <TextBlock Text="LIVE PER-CPU LOAD" Style="{StaticResource Label}" VerticalAlignment="Center" Margin="0"/>
              <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                <ComboBox x:Name="cmbMetric" Padding="8,3" Margin="0,0,12,0" MinWidth="170"/>
                <CheckBox x:Name="chkLive" Content="Live" IsChecked="True" VerticalAlignment="Center"/>
              </StackPanel>
            </Grid>
            <WrapPanel x:Name="wrapLive"/>
            <TextBlock x:Name="lblLive" Foreground="#9AA1B2" FontSize="11" Margin="0,6,0,0" TextWrapping="Wrap"/>
          </StackPanel>
        </Border>

        <Grid>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Left">
            <Button x:Name="btnRestoreOrig" Content="Restore original" Style="{StaticResource Ghost}" Margin="0,0,8,0" Padding="14,9"/>
            <Button x:Name="btnReset" Content="Reset to default" Style="{StaticResource Ghost}" Margin="0,0,8,0" Padding="14,9"/>
            <Button x:Name="btnRestartDev" Content="Restart device" Style="{StaticResource Ghost}" Padding="14,9" ToolTip="Restart this device so saved settings take effect without a reboot. Anything depending on it drops briefly."/>
          </StackPanel>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="btnRevert" Content="Revert" Style="{StaticResource Ghost}" Margin="0,0,10,0" Padding="18,9"/>
            <Button x:Name="btnApply" Content="Apply" Style="{StaticResource Btn}"/>
          </StackPanel>
        </Grid>
        <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
          <Button x:Name="btnRegedit" Content="Open in regedit" Style="{StaticResource Ghost}" Margin="0,0,8,0" Padding="14,9" ToolTip="Open Registry Editor at this device's Interrupt Management key. If Registry Editor is already open, close it first."/>
          <Button x:Name="btnApplySel" Content="Apply to selected" Style="{StaticResource Ghost}" Padding="14,9" ToolTip="Select several devices (Ctrl/Shift-click), set the values above, then write them to every selected device."/>
        </StackPanel>
      </StackPanel>
    </ScrollViewer>

    <TextBlock x:Name="status" Grid.Row="2" Grid.ColumnSpan="3" Margin="2,12,0,0" Foreground="#9AA1B2" TextWrapping="Wrap"
               Text="Starting..."/>
  </Grid>
</Window>
'@

$win = $null
try {
    $win = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xaml))
} catch {
    Write-Log "XAML load failed: $($_.Exception.ToString())"
    [Windows.MessageBox]::Show("Interrupt Warden could not build its window:`n`n$($_.Exception.Message)`n`nDetails were written to:`n$LogFile", 'Interrupt Warden', 'OK', 'Error') | Out-Null
    exit 1
}

$ui = @{}
foreach ($n in 'btnRefresh','txtSearch','cmbFilter','lst','detail','lblName','lblId','lblTopo','lblNote','lblIrq','lblMode','lblAlloc','chkMsi','lblKey','txtLimit',
               'cmbPrio','cmbPolicy','lblCpuTopo','wrapSets','wrapCores','wrapLive','cmbMetric','chkLive','lblLive','lblCoreHint','btnRevert','btnApply','status',
               'lblBase','btnBackup','btnRestoreAll','btnUndo','btnExportReg','btnReport','cmbProfile','btnProfSave','btnProfApply','btnProfImport',
               'btnProfExport','btnProfDelete','btnRestoreOrig','btnReset','btnRestartDev','btnRegedit','btnApplySel','bannerDrift','lblDrift',
               'btnDriftApply','btnDriftDismiss') {
    $ui[$n] = $win.FindName($n)
    if (-not $ui[$n]) { Write-Log "UI element missing: $n" }
}

# Anything that slips past the individual handlers lands here instead of silently killing the window.
$win.Dispatcher.Add_UnhandledException({
    param($sender, $e)
    Write-Log "UNHANDLED: $($e.Exception.ToString())"
    $e.Handled = $true
    try { $ui.status.Text = "Unexpected error: $($e.Exception.Message) (details in $LogFile)" } catch { }
    try { [Windows.MessageBox]::Show($win, "Something went wrong:`n`n$($e.Exception.Message)`n`nDetails were written to:`n$LogFile", 'Interrupt Warden', 'OK', 'Error') | Out-Null } catch { }
})

# Buttons that need data stay off until the first scan has finished.
foreach ($n in 'btnBackup','btnRestoreAll','btnExportReg','btnRestoreOrig','btnRestartDev','btnUndo','btnRegedit','btnApplySel','btnReport') { $ui[$n].IsEnabled = $false }

$prioNames   = @('Undefined (default)', 'Low', 'Normal', 'High')
$policyNames = @('Machine default', 'All close processors', 'One close processor', 'All processors in machine', 'Specified processors', 'Spread messages across all processors')
$prioNames   | ForEach-Object { [void]$ui.cmbPrio.Items.Add($_) }
$policyNames | ForEach-Object { [void]$ui.cmbPolicy.Items.Add($_) }
@('All devices', 'MSI only', 'Line-based only', 'Modified only', 'Pending / not in effect') | ForEach-Object { [void]$ui.cmbFilter.Items.Add($_) }
$ui.cmbFilter.SelectedIndex = 0

# ---------- CPU topology (physical cores, SMT siblings, P/E cores, L3 domains) ----------
$script:topo = @()
try { $script:topo = @([CpuTopo]::Get() | Where-Object { $_.Index -lt $CoreCount }) } catch { Write-Log "Topology read failed: $($_.Exception.Message)" }
$topoMap = @{}
foreach ($t in $script:topo) { $topoMap[[int]$t.Index] = $t }

$coreBoxes = @()
for ($i = 0; $i -lt $CoreCount; $i++) {
    $cb = New-Object Windows.Controls.CheckBox
    $cb.Content = "CPU $i"; $cb.Tag = $i
    $cb.Margin = '0,0,16,10'; $cb.MinWidth = 64
    if ($topoMap.ContainsKey($i)) {
        $t = $topoMap[$i]
        $tip = "Physical core $($t.Core)"
        if ($t.Smt) { $tip += $(if ($t.Primary) { ' - first thread' } else { ' - SMT sibling' }) }
        if ($t.L3 -ge 0) { $tip += " - L3 cache domain $($t.L3)" }
        $cb.ToolTip = $tip
    }
    [void]$ui.wrapCores.Children.Add($cb)
    $coreBoxes += $cb
}
if ([Environment]::ProcessorCount -gt 64) {
    $ui.lblCoreHint.Text = "Only the first 64 logical processors (processor group 0) can be targeted."
}

# Quick-select sets, built from the topology (each set is a plain list of CPU numbers).
$script:setDefs = @()
function Add-CpuSet($label, $tip, $cpus) {
    $b = New-Object Windows.Controls.Button
    $b.Content = $label
    $b.Style = $win.FindResource('Ghost')
    $b.Margin = '0,0,6,6'
    $b.ToolTip = $tip
    $b.Tag = $script:setDefs.Count
    $script:setDefs += , @($cpus)
    $b.Add_Click({ param($s, $e) Set-CpuList $script:setDefs[[int]$s.Tag] })
    [void]$ui.wrapSets.Children.Add($b)
}
function Set-CpuList($cpus) {
    Use-SpecifiedPolicy
    $want = @{}
    foreach ($c in $cpus) { $want[[int]$c] = $true }
    foreach ($cb in $coreBoxes) { $cb.IsChecked = $want.ContainsKey([int]$cb.Tag) }
}

$allCpus = @(0..($CoreCount - 1))
Add-CpuSet 'All' 'Every logical processor' $allCpus
Add-CpuSet 'None' 'Clear all checkboxes' @()
if ($script:topo.Count -eq $CoreCount) {
    $prim = @($script:topo | Where-Object { $_.Primary } | ForEach-Object { $_.Index })
    $sib  = @($script:topo | Where-Object { -not $_.Primary } | ForEach-Object { $_.Index })
    $cores = @($script:topo | ForEach-Object { $_.Core } | Select-Object -Unique).Count
    $summary = "$cores physical core(s), $CoreCount logical processor(s)"
    if ($sib.Count) {
        $summary += ' (SMT/Hyper-Threading on)'
        Add-CpuSet 'Physical cores' 'One thread per physical core (no SMT siblings). Often the best choice for latency-sensitive devices.' $prim
        Add-CpuSet 'SMT siblings' 'Only the second thread of each core' $sib
    }
    $effs = @($script:topo | ForEach-Object { $_.Eff } | Select-Object -Unique | Sort-Object)
    if ($effs.Count -gt 1) {
        $hi = ($effs | Measure-Object -Maximum).Maximum
        $p = @($script:topo | Where-Object { $_.Eff -eq $hi } | ForEach-Object { $_.Index })
        $e = @($script:topo | Where-Object { $_.Eff -ne $hi } | ForEach-Object { $_.Index })
        $pPrim = @($script:topo | Where-Object { $_.Eff -eq $hi -and $_.Primary } | ForEach-Object { $_.Index })
        Add-CpuSet 'P-cores' 'Performance cores (all threads) of a hybrid CPU' $p
        if ($pPrim.Count -lt $p.Count) { Add-CpuSet 'P-cores (1 thread)' 'One thread on each performance core' $pPrim }
        Add-CpuSet 'E-cores' 'Efficiency cores of a hybrid CPU' $e
        $summary += ", hybrid: $($p.Count) P-core thread(s) + $($e.Count) E-core(s)"
    }
    $l3 = @($script:topo | Where-Object { $_.L3 -ge 0 } | ForEach-Object { $_.L3 } | Select-Object -Unique | Sort-Object)
    if ($l3.Count -gt 1) {
        foreach ($d in $l3) {
            $m = @($script:topo | Where-Object { $_.L3 -eq $d } | ForEach-Object { $_.Index })
            Add-CpuSet "L3 #$d" "CPUs sharing L3 cache $d (a CCD / CCX on Ryzen)" $m
        }
        $summary += ", $($l3.Count) L3 cache domains"
    }
    $ui.lblCpuTopo.Text = $summary
} else {
    # topology unavailable: fall back to the classic sets
    Add-CpuSet 'Even' 'Even-numbered CPUs' @($allCpus | Where-Object { $_ % 2 -eq 0 })
    Add-CpuSet 'Odd' 'Odd-numbered CPUs' @($allCpus | Where-Object { $_ % 2 -eq 1 })
    $ui.lblCpuTopo.Visibility = [Windows.Visibility]::Collapsed
}

# ---------- live per-CPU monitor ----------
$bc = New-Object Windows.Media.BrushConverter
$brushOn  = $bc.ConvertFromString('#6366F1')
$brushOff = $bc.ConvertFromString('#4B5263')
$brushBg  = $bc.ConvertFromString('#2A2E3A')
$liveBars = @(); $liveVals = @()

for ($i = 0; $i -lt $CoreCount; $i++) {
    $sp = New-Object Windows.Controls.StackPanel
    $sp.Width = 130; $sp.Margin = '0,0,14,10'
    $dock = New-Object Windows.Controls.DockPanel
    $val = New-Object Windows.Controls.TextBlock
    $val.Text = '0'; $val.FontSize = 11; $val.Foreground = $bc.ConvertFromString('#9AA1B2')
    [Windows.Controls.DockPanel]::SetDock($val, 'Right')
    $lab = New-Object Windows.Controls.TextBlock
    $lab.Text = "CPU $i"; $lab.FontSize = 11
    [void]$dock.Children.Add($val); [void]$dock.Children.Add($lab)
    $bar = New-Object Windows.Controls.ProgressBar
    $bar.Height = 8; $bar.Margin = '0,3,0,0'; $bar.BorderThickness = 0
    $bar.Background = $brushBg; $bar.Foreground = $brushOn; $bar.Minimum = 0; $bar.Maximum = 200
    [void]$sp.Children.Add($dock); [void]$sp.Children.Add($bar)
    [void]$ui.wrapLive.Children.Add($sp)
    $liveBars += $bar; $liveVals += $val
}
$ui.lblLive.Text = 'Starting live monitor...'

# The metrics come from one "Processor Information" category read per second.
$metricNames = @('Interrupts / sec', '% Interrupt time', '% DPC time', 'DPCs queued / sec')
$metricIsPct = @($false, $true, $true, $false)
$metricNames | ForEach-Object { [void]$ui.cmbMetric.Items.Add($_) }
$ui.cmbMetric.SelectedIndex = 0

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.Add_Tick({
    if (-not $script:perf -or -not $ui.chkLive.IsChecked) { return }
    try {
        $all = $script:perf.Next()
        $m = [Math]::Max(0, $ui.cmbMetric.SelectedIndex)
        $vals = $all[$m]
        $pct = $metricIsPct[$m]
        # Fixed 0-100 scale for the percent metrics. For the rate metrics the scale only grows (it keeps the highest
        # value seen), so a bar length means the same thing from one second to the next.
        if ($pct) {
            $max = 100.0
            $note = ''
        } else {
            if ($script:liveMetric -ne $m) { $script:liveMetric = $m; $script:liveScale = 200.0 }
            $peak = [double]($vals | Measure-Object -Maximum).Maximum
            if ($peak -gt $script:liveScale) { $script:liveScale = $peak }
            $max = $script:liveScale
            $note = " Full bar = $([int]$max) per second (highest seen; switch metric or untick Live to reset)."
        }
        if ($ui.lblLive.Text -ne ($script:liveHint + $note)) { $ui.lblLive.Text = $script:liveHint + $note }
        $filter = ($ui.cmbPolicy.SelectedIndex -eq 4)
        for ($i = 0; $i -lt $CoreCount; $i++) {
            $liveBars[$i].Maximum = $max
            $liveBars[$i].Value = [Math]::Min($vals[$i], $max)
            $liveVals[$i].Text = if ($pct) { ('{0:N0}%' -f $vals[$i]) } else { [string][int]$vals[$i] }
            $liveBars[$i].Foreground = if (-not $filter -or $coreBoxes[$i].IsChecked) { $brushOn } else { $brushOff }
        }
    } catch { Write-Log "Live monitor tick failed: $($_.Exception.Message)" }
})

# Runs after the window is on screen. One category read per tick replaces 64 separate PerformanceCounter objects.
function Start-LiveMonitor {
    try {
        $script:perf = [PerfMon]::new($CoreCount, [string[]]@('Interrupts/sec', '% Interrupt Time', '% DPC Time', 'DPCs Queued/sec'))
        [void]$script:perf.Next()   # the first read only primes the counters
        $script:liveHint = 'Bright bars = CPUs allowed for the selected device (all CPUs if its policy is not "Specified processors"). Counts are system-wide per CPU, so move your mouse and watch which CPUs jump.'
        $ui.lblLive.Text = $script:liveHint
    } catch {
        $script:perf = $null
        Write-Log "Performance counters unavailable: $($_.Exception.Message)"
        $ui.lblLive.Text = "Performance counters unavailable: $($_.Exception.Message)"
    }
    $timer.Start()
}

$ui.chkLive.Add_Unchecked({ $script:liveScale = 200.0 })
$ui.cmbMetric.Add_SelectionChanged({ $script:liveScale = 200.0 })

$win.Add_SourceInitialized({ [DwmTitle]::Dark((New-Object Windows.Interop.WindowInteropHelper $win).Handle) })

# ---------- small dark text-entry dialog ----------
function Read-TextDialog($title, $prompt, $default) {
    $bcv = New-Object Windows.Media.BrushConverter
    $w = New-Object Windows.Window
    $w.Title = $title; $w.Width = 400; $w.SizeToContent = 'Height'; $w.ResizeMode = 'NoResize'; $w.ShowInTaskbar = $false
    $w.Owner = $win; $w.WindowStartupLocation = 'CenterOwner'
    $w.Background = $bcv.ConvertFromString('#1D2028'); $w.FontFamily = 'Segoe UI'; $w.FontSize = 13
    $stack = New-Object Windows.Controls.StackPanel
    $stack.Margin = '18'
    $tb = New-Object Windows.Controls.TextBlock
    $tb.Text = $prompt; $tb.TextWrapping = 'Wrap'; $tb.Margin = '0,0,0,10'; $tb.Foreground = $bcv.ConvertFromString('#E6E8EF')
    $box = New-Object Windows.Controls.TextBox
    $box.Text = $default; $box.Padding = '8,6'
    $box.Background = $bcv.ConvertFromString('#14161C'); $box.Foreground = $bcv.ConvertFromString('#E6E8EF')
    $box.CaretBrush = $bcv.ConvertFromString('#E6E8EF'); $box.BorderBrush = $bcv.ConvertFromString('#2E333F')
    $row = New-Object Windows.Controls.StackPanel
    $row.Orientation = 'Horizontal'; $row.HorizontalAlignment = 'Right'; $row.Margin = '0,14,0,0'
    $ok = New-Object Windows.Controls.Button
    $ok.Content = 'OK'; $ok.IsDefault = $true; $ok.Padding = '18,6'; $ok.Margin = '0,0,8,0'
    $cancel = New-Object Windows.Controls.Button
    $cancel.Content = 'Cancel'; $cancel.IsCancel = $true; $cancel.Padding = '14,6'
    [void]$row.Children.Add($ok); [void]$row.Children.Add($cancel)
    [void]$stack.Children.Add($tb); [void]$stack.Children.Add($box); [void]$stack.Children.Add($row)
    $w.Content = $stack
    $script:dlgWin = $w; $script:dlgBox = $box
    $ok.Add_Click({ $script:dlgWin.DialogResult = $true })
    $w.Add_ContentRendered({ $script:dlgBox.Focus() | Out-Null; $script:dlgBox.SelectAll() })
    $res = $w.ShowDialog()
    if ($res) { return $script:dlgBox.Text.Trim() }
    return $null
}

# ---------- device list behaviour ----------
function Update-CoreEnable {
    $on = ($ui.cmbPolicy.SelectedIndex -eq 4)
    if ($ui.lblCoreHint.Text -notmatch 'processor group') {
        $ui.lblCoreHint.Text = if ($on) { 'Interrupts will be steered only to the checked processors.' } else { 'Checking a CPU switches the policy to "Specified processors". Other policies ignore these boxes.' }
    }
}
function Use-SpecifiedPolicy { if ($ui.cmbPolicy.SelectedIndex -ne 4) { $ui.cmbPolicy.SelectedIndex = 4 } }
foreach ($cb in $coreBoxes) { $cb.Add_Click({ Use-SpecifiedPolicy }) }

function Load-Item($it) {
    # USB children are display-only; selecting one loads the parent controller instead.
    if ($it -and $it.IsUsbChild) {
        $parent = $script:devices | Where-Object { -not $_.IsUsbChild -and $_.DeviceId -eq $it.ParentControllerId } | Select-Object -First 1
        if ($parent) {
            $ui.lst.SelectedItem = $parent
            return
        }
        $it = $null
    }
    $script:cur = $it
    $ui.detail.IsEnabled = ($null -ne $it)
    Update-DeviceButtons
    if (-not $it) { return }
    $ui.lblName.Text = $it.Name
    $ui.lblId.Text = $it.DeviceId
    if ($it.IsUsbController -and $it.Topo) {
        $ui.lblTopo.Text = "USB path (likely - inferred from the controller's position on the PCI bus): $($it.Topo)`nChain:  $(Get-PciChain $it.DeviceId)"
        $ui.lblTopo.Visibility = [Windows.Visibility]::Visible
    } else {
        $ui.lblTopo.Text = ''
        $ui.lblTopo.Visibility = [Windows.Visibility]::Collapsed
    }
    if ($it.Note) {
        $ui.lblNote.Text = $it.Note
        $ui.lblNote.Visibility = [Windows.Visibility]::Visible
    } else {
        $ui.lblNote.Text = ''
        $ui.lblNote.Visibility = [Windows.Visibility]::Collapsed
    }
    $ui.lblIrq.Text = $it.Irq
    $ui.lblMode.Text = if ($it.MsiActive) { 'MSI / MSI-X' } elseif ($it.IrqCount) { 'Line-based' } else { 'No interrupt resource' }
    $ui.lblAlloc.Text = [string]$it.IrqCount
    $ui.chkMsi.IsChecked = $it.Msi
    $ui.lblKey.Text = if ($it.MsiKeyPresent) { 'MSI registry key present' } else { 'No MSI registry key yet (created on apply)' }
    $ui.txtLimit.Text = [string]$it.Limit
    $ui.cmbPrio.SelectedIndex = [Math]::Min([Math]::Max($it.Priority, 0), 3)
    $ui.cmbPolicy.SelectedIndex = [Math]::Min([Math]::Max($it.Policy, 0), 5)
    foreach ($cb in $coreBoxes) { $cb.IsChecked = (($it.Mask -shr [int]$cb.Tag) -band 1) -eq 1 }
    Update-CoreEnable
}

# Re-read one device from the registry, refresh its marker, and redraw the panel.
function Refresh-Item($it) {
    if ($it.IsUsbChild) { return }
    Read-ItemState $it
    Update-Mark $it
    Update-BaselineStatus
    if ($ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }
    if ($script:cur -and $script:cur.DeviceId -eq $it.DeviceId) { Load-Item $it }
}

$ui.lst.Add_SelectionChanged({
    if ($script:refreshing) { return }
    $first = $ui.lst.SelectedItem
    # Ctrl/Shift-clicking more devices (for "Apply to selected") must not reload the panel and wipe unsaved edits.
    if ($first -and $script:cur -and $first.DeviceId -eq $script:cur.DeviceId) { Update-DeviceButtons; return }
    Load-Item $first
})
$ui.cmbPolicy.Add_SelectionChanged({ Update-CoreEnable })

function Update-Filter {
    if (-not $script:view -or -not $script:devices) { return }
    $q = $ui.txtSearch.Text.Trim().ToLower()
    $mode = [Math]::Max(0, $ui.cmbFilter.SelectedIndex)

    # Work out which controllers match, and which have a matching child, once up front.
    $parentMatched = @{}     # controller id -> the controller itself matched the query
    $childMatched  = @{}     # controller id -> one of its children matched the query
    $visibleParents = @{}
    if ($q) {
        foreach ($d in $script:devices) {
            if ($d.IsUsbChild -and $d.Name.ToLower().Contains($q)) { $childMatched[$d.ParentControllerId] = $true }
        }
    }
    foreach ($d in $script:devices) {
        if ($d.IsUsbChild) { continue }
        if ($d.IrqCount -eq 0) { continue }
        $okMode = switch ($mode) {
            1 { $d.Badge -eq 'MSI' }
            2 { $d.Badge -eq 'LINE' }
            3 { [bool]$d.ChangedMark }
            4 { [bool]$d.PendingMark }
            default { $true }
        }
        if (-not $okMode) { continue }
        $pm = (-not $q) -or
            $d.Name.ToLower().Contains($q) -or
            $d.Irq.Contains($q) -or
            $d.DeviceId.ToLower().Contains($q) -or
            $d.Category.ToLower().Contains($q)
        if ($pm) { $parentMatched[$d.DeviceId] = $true }
        if ($pm -or $childMatched.ContainsKey($d.DeviceId)) { $visibleParents[$d.DeviceId] = $true }
    }

    # Everything the predicate needs is captured by value (a closure cannot see $script: variables).
    $vp = $visibleParents; $pmatch = $parentMatched; $qq = $q
    $script:view.Filter = [Predicate[object]]{
        param($o)
        if ($o.IsUsbChild) {
            if (-not $vp.ContainsKey($o.ParentControllerId)) { return $false }
            if (-not $qq) { return $true }
            # Show matching children, and also all siblings when the parent itself matched.
            return ($pmatch.ContainsKey($o.ParentControllerId) -or $o.Name.ToLower().Contains($qq))
        }
        return $vp.ContainsKey($o.DeviceId)
    }.GetNewClosure()
}
$ui.txtSearch.Add_TextChanged({ Update-Filter })
$ui.cmbFilter.Add_SelectionChanged({ Update-Filter })

# ---------- scan results arrive here (see Start-DeviceScan) ----------
function Complete-DeviceScan($res, $keepEdits) {
    $selId = if ($script:cur) { $script:cur.DeviceId } else { $null }
    $sel = $null
    $script:refreshing = $true
    try {
        $script:devices = $res.Items
        $script:protectedIds = $res.Protected
        $script:view = [Windows.Data.CollectionViewSource]::GetDefaultView($script:devices)
        $script:view.GroupDescriptions.Clear()
        [void]$script:view.GroupDescriptions.Add((New-Object Windows.Data.PropertyGroupDescription('Category')))
        $script:view.SortDescriptions.Clear()
        $script:view.SortDescriptions.Add((New-Object ComponentModel.SortDescription('CategoryOrder', 'Ascending')))
        $script:view.SortDescriptions.Add((New-Object ComponentModel.SortDescription('Seq', 'Ascending')))
        $ui.lst.ItemsSource = $script:view
        Update-Filter
        Update-Marks
        if ($selId) { $sel = $script:devices | Where-Object { -not $_.IsUsbChild -and $_.DeviceId -eq $selId } | Select-Object -First 1 }
        if ($sel) { $ui.lst.SelectedItem = $sel; $ui.lst.ScrollIntoView($sel) }
        $ui.status.Text = if ($script:firstScanDone) { "Device list refreshed at $((Get-Date).ToString('h:mm:ss tt'))." } else { 'Changes are written to the registry and take effect after a reboot (or device restart).' }
        $ui.btnReport.IsEnabled = $true
    } catch {
        Write-Log "Applying scan results failed: $($_.Exception.ToString())"
        $ui.status.Text = "Refresh failed: $($_.Exception.Message)"
    } finally {
        $script:refreshing = $false
    }
    if ($sel -and $keepEdits) { $script:cur = $sel; Update-DeviceButtons }
    else { Load-Item $sel }
    $script:firstScanDone = $true
    Test-ProfileDrift
}

# ---------- refresh (manual button / F5, and automatic on USB plug/unplug) ----------
# Re-scans everything so a device moved to another USB port shows under its new controller.
# $keepEdits = automatic refresh: leave unsaved changes in the right-hand panel alone.
function Refresh-Devices($keepEdits) {
    if (-not $script:devices) { return }   # first scan hasn't finished yet
    Start-DeviceScan $keepEdits
}
$ui.btnRefresh.Add_Click({ Refresh-Devices $false })

# ---------- restart a device (applies saved settings without a reboot) ----------
$ui.btnRestartDev.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    if ($script:protectedIds -and $script:protectedIds.ContainsKey($it.DeviceId)) {
        [Windows.MessageBox]::Show($win, "Restarting '$($it.Name)' is blocked because $($script:protectedIds[$it.DeviceId]).`n`nRestarting it could freeze or crash Windows. Reboot instead.", 'Interrupt Warden - restart blocked', 'OK', 'Stop') | Out-Null
        return
    }
    $kids = @($script:devices | Where-Object { $_.IsUsbChild -and $_.ParentControllerId -eq $it.DeviceId -and $_.Name -notlike 'Hub:*' } | ForEach-Object { $_.Name })
    $msg = "Restart '$($it.Name)'?`n`n"
    if ($kids.Count) { $msg += "These devices will disconnect for a few seconds:`n  - " + ($kids -join "`n  - ") + "`n`n" }
    elseif ($it.IsUsbController) { $msg += "No devices are connected to it.`n`n" }
    if ($it.IsUsbController) { $msg += "Keyboard or mouse on this controller will stop responding until it comes back.`n`n" }
    elseif ($it.Name -match 'NVM Express|NVMe|SATA|AHCI|RAID|Storage') { $msg += "This is a storage controller. It does not host your system drive, but anything using its drives will pause. Save your work first.`n`n" }
    elseif ($it.Name -match 'GeForce|Radeon|NVIDIA|Display|Graphics|VGA') { $msg += "Running games or GPU apps may crash.`n`n" }
    elseif ($it.Name -match 'Ethernet|Network|Wi-?Fi|Wireless|NIC|Gigabit') { $msg += "Network connections will drop for a few seconds.`n`n" }
    elseif ($it.Name -match 'Audio') { $msg += "Audio will cut out for a few seconds.`n`n" }
    $msg += "Only settings that were already saved with Apply are picked up."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - restart device', 'YesNo', 'Warning') -ne 'Yes') { return }
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $ui.status.Text = "Restarting '$($it.Name)'..."
        $out = (& "$env:SystemRoot\System32\pnputil.exe" /restart-device $it.DeviceId 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
        Start-Sleep -Seconds 3
        if ($code -eq 0) { Set-Pending $it.DeviceId $false }
        Start-DeviceScan $false
        $ui.status.Text = if ($code -eq 0) { "Restarted '$($it.Name)'. Check Mode in use / Allocated vectors for the result." } else { "Restart failed (pnputil exit $code): $out" }
    } catch {
        Write-Log "Restart failed: $($_.Exception.ToString())"
        $ui.status.Text = "Restart failed: $($_.Exception.Message)"
    } finally {
        $win.Cursor = $null
    }
})
$win.Add_KeyDown({ if ($_.Key -eq 'F5') { Refresh-Devices $false; $_.Handled = $true } })

# Windows broadcasts WM_DEVICECHANGE when the device tree changes (USB plug/unplug, re-enumeration).
# Wait for the burst of messages to settle, then refresh.
$script:refreshTimer = New-Object Windows.Threading.DispatcherTimer
$script:refreshTimer.Interval = [TimeSpan]::FromSeconds(2)
$script:refreshTimer.Add_Tick({ $script:refreshTimer.Stop(); Refresh-Devices $true })
$win.Add_SourceInitialized({
    try {
        $src = [Windows.Interop.HwndSource]::FromHwnd((New-Object Windows.Interop.WindowInteropHelper $win).Handle)
        $script:devHook = [Windows.Interop.HwndSourceHook]{
            param($hwnd, $msg, $wParam, $lParam, [ref]$handled)
            if ($msg -eq 0x0219) { $script:refreshTimer.Stop(); $script:refreshTimer.Start() }
            [IntPtr]::Zero
        }
        $src.AddHook($script:devHook)
    } catch { Write-Log "Device-change hook failed: $($_.Exception.Message)" }
})

$ui.btnRevert.Add_Click({ Load-Item $script:cur })

# ---------- apply (one device, or every selected device) ----------
# Validates the right-hand panel and returns its values, or $null (after telling the user why).
function Get-FormValues {
    $limit = 0
    if (-not [int]::TryParse($ui.txtLimit.Text.Trim(), [ref]$limit) -or $limit -lt 0 -or $limit -gt 2048) {
        [Windows.MessageBox]::Show($win, 'Message limit must be a whole number between 0 and 2048.', 'Invalid value', 'OK', 'Warning') | Out-Null
        return $null
    }
    $policy = $ui.cmbPolicy.SelectedIndex
    [uint64]$mask = 0
    foreach ($cb in $coreBoxes) { if ($cb.IsChecked) { $mask = $mask -bor ([uint64]1 -shl [int]$cb.Tag) } }
    if ($policy -eq 4 -and $mask -eq 0) {
        [Windows.MessageBox]::Show($win, 'Select at least one CPU for "Specified processors".', 'No cores selected', 'OK', 'Warning') | Out-Null
        return $null
    }
    [pscustomobject]@{ Msi = [bool]$ui.chkMsi.IsChecked; Limit = $limit; Prio = $ui.cmbPrio.SelectedIndex; Policy = $policy; Mask = $mask }
}

function Write-FormToDevice($it, $f) {
    $im = Get-IMPath $it.DeviceId
    $msiKey = "$im\MessageSignaledInterruptProperties"
    $apKey  = "$im\Affinity Policy"

    # only write MSISupported if it is already set, or if MSI is being turned on
    $curMsi = Get-RegVal $msiKey 'MSISupported'
    if (($null -ne $curMsi) -or $f.Msi) { Set-RegVal $msiKey 'MSISupported' ([int]$f.Msi) 'DWord' }
    if ($f.Limit -gt 0) { Set-RegVal $msiKey 'MessageNumberLimit' $f.Limit 'DWord' } else { Remove-RegVal $msiKey 'MessageNumberLimit' }

    if ($f.Prio -gt 0) { Set-RegVal $apKey 'DevicePriority' $f.Prio 'DWord' } else { Remove-RegVal $apKey 'DevicePriority' }
    if ($f.Policy -gt 0) { Set-RegVal $apKey 'DevicePolicy' $f.Policy 'DWord' } else { Remove-RegVal $apKey 'DevicePolicy' }
    if ($f.Policy -eq 4) { Set-RegVal $apKey 'AssignmentSetOverride' ([byte[]][BitConverter]::GetBytes([uint64]$f.Mask)) 'Binary' }
    else { Remove-RegVal $apKey 'AssignmentSetOverride' }
}

$ui.btnApply.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    $f = Get-FormValues
    if (-not $f) { return }
    # first change of the session: offer to back everything up before touching the registry
    if (-not (Confirm-Baseline)) { return }
    try {
        New-Batch
        Write-History $it.DeviceId $it.Name 'apply'
        Write-FormToDevice $it $f
        Set-Pending $it.DeviceId $true
        Refresh-Item $it
        $note = Disable-ProfileIfChanged $it.DeviceId
        $ui.status.Text = "Saved settings for '$($it.Name)'. Reboot (or restart the device) for them to take effect.$note"
    } catch {
        Write-Log "Apply failed for $($it.DeviceId): $($_.Exception.ToString())"
        $ui.status.Text = "Failed: $($_.Exception.Message)"
    }
})

$ui.btnApplySel.Add_Click({
    $sel = @($ui.lst.SelectedItems | Where-Object { -not $_.IsUsbChild })
    if ($sel.Count -lt 2) { return }
    $f = Get-FormValues
    if (-not $f) { return }
    $names = ($sel | Select-Object -First 12 | ForEach-Object { '  - ' + $_.Name }) -join "`n"
    if ($sel.Count -gt 12) { $names += "`n  ... and $($sel.Count - 12) more" }
    $msg = "Write the values currently shown on the right (MSI mode, message limit, priority, affinity policy and CPUs) to these $($sel.Count) devices?`n`n$names"
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - apply to selected', 'YesNo', 'Question') -ne 'Yes') { return }
    if (-not (Confirm-Baseline)) { return }
    $fail = 0
    New-Batch
    foreach ($it in $sel) {
        try {
            Write-History $it.DeviceId $it.Name 'apply-selected'
            Write-FormToDevice $it $f
            Set-Pending $it.DeviceId $true
            Read-ItemState $it
            Update-Mark $it
        } catch { $fail++; Write-Log "Bulk apply failed for $($it.DeviceId): $($_.Exception.Message)" }
    }
    Update-BaselineStatus
    if ($ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }
    if ($script:cur) { Load-Item $script:cur }
    $note = Disable-ProfileIfChanged @($sel | ForEach-Object { $_.DeviceId })
    $ui.status.Text = if ($fail) { "Applied to $($sel.Count - $fail) of $($sel.Count) devices ($fail failed - see warden.log). Reboot for changes to take effect." } else { "Applied to $($sel.Count) devices. Reboot (or restart the devices) for changes to take effect." }
    $ui.status.Text += $note
})

# ---------- reset to Windows default ----------
$ui.btnReset.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    $msg = "Reset '$($it.Name)' to Windows defaults?`n`nThis removes the MSI setting, message limit, interrupt priority and affinity policy values for this device, so the driver and Windows decide. A reboot is needed for it to take effect."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - reset to default', 'YesNo', 'Question') -ne 'Yes') { return }
    if (-not (Confirm-Baseline)) { return }
    try {
        New-Batch
        Write-History $it.DeviceId $it.Name 'reset-to-default'
        $blank = [pscustomobject]@{ id = $it.DeviceId; msiKey = $false; apKey = $false; msi = $null; limit = $null; priority = $null; policy = $null; mask = $null }
        Set-RegState $blank
        Set-Pending $it.DeviceId $true
        Refresh-Item $it
        $note = Disable-ProfileIfChanged $it.DeviceId
        $ui.status.Text = "'$($it.Name)' reset to Windows defaults. Reboot (or restart the device) for it to take effect.$note"
    } catch {
        Write-Log "Reset failed for $($it.DeviceId): $($_.Exception.ToString())"
        $ui.status.Text = "Failed: $($_.Exception.Message)"
    }
})

# ---------- restore original (from baseline) ----------
$ui.btnRestoreOrig.Add_Click({
    $it = $script:cur
    if (($null -eq $it) -or $it.IsUsbChild -or (-not $script:baseline.ContainsKey($it.DeviceId))) { return }
    $msg = "Restore '$($it.Name)' to the settings saved in your baseline backup (taken $($script:baselineInfo.Replace('T', ' ')))?"
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - restore original', 'YesNo', 'Question') -ne 'Yes') { return }
    try {
        New-Batch
        Write-History $it.DeviceId $it.Name 'restore-original'
        Set-RegState $script:baseline[$it.DeviceId]
        Set-Pending $it.DeviceId $true
        Refresh-Item $it
        $note = Disable-ProfileIfChanged $it.DeviceId
        $ui.status.Text = "'$($it.Name)' restored to its original settings. Reboot (or restart the device) for it to take effect.$note"
    } catch {
        Write-Log "Restore failed for $($it.DeviceId): $($_.Exception.ToString())"
        $ui.status.Text = "Failed: $($_.Exception.Message)"
    }
})

# ---------- restore all ----------
$ui.btnRestoreAll.Add_Click({
    $changed = @($script:devices | Where-Object { -not $_.IsUsbChild -and $_.ChangedMark })
    if ($changed.Count -eq 0) {
        [Windows.MessageBox]::Show($win, 'Nothing to restore. Every device already matches the baseline.', 'Interrupt Warden', 'OK', 'Information') | Out-Null
        return
    }
    $msg = "Restore $($changed.Count) modified device(s) to the settings saved in your baseline backup?`n`nA reboot is needed for the changes to take effect. You can undo this with 'Undo last change'."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - restore all', 'YesNo', 'Question') -ne 'Yes') { return }
    $fail = 0
    New-Batch
    foreach ($it in $changed) {
        try {
            Write-History $it.DeviceId $it.Name 'restore-all'
            Set-RegState $script:baseline[$it.DeviceId]
            Set-Pending $it.DeviceId $true
            Read-ItemState $it
            Update-Mark $it
        } catch { $fail++; Write-Log "Restore-all failed for $($it.DeviceId): $($_.Exception.Message)" }
    }
    Update-BaselineStatus
    if ($ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }
    if ($script:cur) { Load-Item $script:cur }
    $note = Disable-ProfileIfChanged @($changed | ForEach-Object { $_.DeviceId })
    $ui.status.Text = if ($fail) { "Restored with $fail failure(s). Reboot for changes to take effect." } else { "Restored $($changed.Count) device(s) to the baseline. Reboot for changes to take effect." }
    $ui.status.Text += $note
})

# ---------- undo last change ----------
$ui.btnUndo.Add_Click({
    $label = Get-UndoLabel
    if (-not $label) { return }
    if ([Windows.MessageBox]::Show($win, "$label`n`nPut the settings back the way they were before that change?", 'Interrupt Warden - undo', 'YesNo', 'Question') -ne 'Yes') { return }
    try {
        $ids = @(Undo-LastChange)
        foreach ($id in $ids) {
            $it = $script:devices | Where-Object { -not $_.IsUsbChild -and $_.DeviceId -eq $id } | Select-Object -First 1
            Set-Pending $id $true
            if ($it) { Read-ItemState $it; Update-Mark $it }
        }
        Update-BaselineStatus
        if ($ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }
        if ($script:cur) { Load-Item $script:cur }
        $note = Disable-ProfileIfChanged $ids
        $ui.status.Text = "Undone for $($ids.Count) device(s). Reboot (or restart the devices) for it to take effect.$note"
    } catch {
        Write-Log "Undo failed: $($_.Exception.ToString())"
        $ui.status.Text = "Undo failed: $($_.Exception.Message)"
    }
})

# ---------- manual backup / export ----------
$ui.btnBackup.Add_Click({
    if ($script:baseline.Count -gt 0) {
        $msg = "Replace the baseline with the settings the devices have right now?`n`nThe current baseline is kept in the 'baselines' folder next to your data, so nothing is lost. After this, 'Restore original' returns devices to the settings they have right now, not to the older baseline."
        if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - update baseline', 'YesNo', 'Question') -ne 'Yes') { return }
    }
    try {
        [void](New-Baseline)
        $ui.status.Text = "Backup saved to $DataDir"
    } catch {
        Write-Log "Backup failed: $($_.Exception.ToString())"
        $ui.status.Text = "Backup failed: $($_.Exception.Message)"
    }
})

$ui.btnExportReg.Add_Click({
    if ($script:baseline.Count -eq 0) { return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'Registry file (*.reg)|*.reg'
    $dlg.FileName = 'InterruptWarden-baseline.reg'
    $dlg.InitialDirectory = $DataDir
    if ($dlg.ShowDialog()) {
        try {
            $states = @($script:baseline.Values | Sort-Object name)
            [IO.File]::WriteAllText($dlg.FileName, (ConvertTo-RegText $states), [Text.Encoding]::Unicode)
            $ui.status.Text = "Exported baseline to $($dlg.FileName). Merge it as administrator to restore these settings."
        } catch {
            Write-Log "Export failed: $($_.Exception.ToString())"
            $ui.status.Text = "Export failed: $($_.Exception.Message)"
        }
    }
})

# ---------- open the selected device's key in regedit ----------
$ui.btnRegedit.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    try {
        $base = "SYSTEM\CurrentControlSet\Enum\$($it.DeviceId)"
        $target = $base
        foreach ($suffix in '\Device Parameters\Interrupt Management', '\Device Parameters', '') {
            if (Test-Path -LiteralPath "HKLM:\$base$suffix") { $target = "$base$suffix"; break }
        }
        $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Applets\Regedit'
        if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force | Out-Null }
        Set-ItemProperty -LiteralPath $k -Name 'LastKey' -Value "Computer\HKEY_LOCAL_MACHINE\$target"
        Start-Process -FilePath "$env:SystemRoot\regedit.exe"
        $ui.status.Text = "Opened Registry Editor at HKLM\$target (if it was already open, close it and click again)."
    } catch {
        Write-Log "Open regedit failed: $($_.Exception.ToString())"
        $ui.status.Text = "Could not open Registry Editor: $($_.Exception.Message)"
    }
})

# ---------- text report for support posts ----------
function Format-MaskCpus($mask) {
    $l = @()
    for ($i = 0; $i -lt 64; $i++) { if ((($mask -shr $i) -band 1) -eq 1) { $l += $i } }
    return ($l -join ',')
}

function New-Report {
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine('Interrupt Warden report - ' + (Get-Date).ToString('yyyy-MM-dd HH:mm'))
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1
        [void]$sb.AppendLine("OS:  $($os.Caption) (build $($os.BuildNumber))")
        [void]$sb.AppendLine("CPU: $($cpu.Name.Trim())")
    } catch { }
    if ($ui.lblCpuTopo.Text) { [void]$sb.AppendLine("Topology: $($ui.lblCpuTopo.Text)") }
    if ($script:settings.activeProfile) { [void]$sb.AppendLine("Active profile: $($script:settings.activeProfile)") }
    [void]$sb.AppendLine('')
    $lastCat = $null
    foreach ($d in ($script:devices | Sort-Object CategoryOrder, Seq)) {
        if ($d.IsUsbChild) {
            [void]$sb.AppendLine(('      ' + (' ' * (2 * $d.IndentLevel)) + '- ' + $d.Name))
            continue
        }
        if ($d.IrqCount -eq 0) { continue }
        if ($d.Category -ne $lastCat) { [void]$sb.AppendLine(''); [void]$sb.AppendLine("== $($d.Category) =="); $lastCat = $d.Category }
        $ven = ''
        if ($d.DeviceId -match 'VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})') { $ven = " [$($Matches[1]):$($Matches[2])]" }
        $mode = if ($d.MsiActive) { "MSI x$($d.IrqCount)" } else { "LINE irq $($d.Irq)" }
        $prio = $prioNames[[Math]::Min([Math]::Max($d.Priority, 0), 3)]
        $pol = $policyNames[[Math]::Min([Math]::Max($d.Policy, 0), 5)]
        $line = "{0,-34} {1}{2}" -f $mode, $d.Name, $ven
        if ($d.MsiKeyPresent -or $d.Priority -or $d.Policy -or $d.Limit -or $d.Mask) {
            $line += "`n      registry: MSISupported=" + $(if ($d.MsiOff) { '0' } elseif ($d.Msi) { '1' } else { 'unset' }) + ", limit=$($d.Limit), priority=$prio, policy=$pol"
            if ($d.Policy -eq 4) { $line += ", cpus=" + (Format-MaskCpus $d.Mask) }
        }
        if ($d.Topo) { $line += "`n      USB path (likely): $($d.Topo)" }
        if ($d.ChangedMark) { $line += "`n      (modified from baseline)" }
        [void]$sb.AppendLine($line)
    }
    $sb.ToString()
}

$ui.btnReport.Add_Click({
    if (-not $script:devices) { return }
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $text = New-Report
        $lines = ($text -split "`n").Count
        try {
            [Windows.Clipboard]::SetText($text)
            $ui.status.Text = "Report copied to the clipboard ($lines lines) - paste it into your forum or Discord post."
        } catch {
            $f = Join-Path $DataDir 'report.txt'
            [IO.File]::WriteAllText($f, $text, (New-Object Text.UTF8Encoding $false))
            $ui.status.Text = "Clipboard was busy; report saved to $f"
        }
    } catch {
        Write-Log "Report failed: $($_.Exception.ToString())"
        $ui.status.Text = "Report failed: $($_.Exception.Message)"
    } finally {
        $win.Cursor = $null
    }
})

# ---------- profiles ----------
function Update-ProfileList {
    $names = @(Get-ProfileNames)
    $ui.cmbProfile.Items.Clear()
    foreach ($n in $names) { [void]$ui.cmbProfile.Items.Add($n) }
    $ix = [Array]::IndexOf($names, $script:settings.activeProfile)
    $ui.cmbProfile.SelectedIndex = if ($ix -ge 0) { $ix } elseif ($names.Count) { 0 } else { -1 }
    $has = ($names.Count -gt 0)
    $ui.btnProfApply.IsEnabled = $has; $ui.btnProfExport.IsEnabled = $has; $ui.btnProfDelete.IsEnabled = $has
}

$ui.btnProfSave.Add_Click({
    if (-not $script:devices) { return }
    $default = if ($script:settings.activeProfile) { $script:settings.activeProfile } else { 'Gaming' }
    $name = Read-TextDialog 'Save profile' "Name for this profile. It stores the current interrupt settings (MSI mode, limit, priority, affinity) of every device that has custom values." $default
    if (-not $name) { return }
    if ($name -match '[\\/:*?"<>|]') { [Windows.MessageBox]::Show($win, 'Profile names cannot contain \ / : * ? " < > |', 'Interrupt Warden', 'OK', 'Warning') | Out-Null; return }
    if ((Test-Path -LiteralPath (Get-ProfilePath $name)) -and
        ([Windows.MessageBox]::Show($win, "A profile named '$name' already exists. Replace it?", 'Interrupt Warden', 'YesNo', 'Question') -ne 'Yes')) { return }
    try {
        $n = Save-Profile $name $false
        Update-ProfileList
        $ui.status.Text = "Saved profile '$name' ($n device(s) with custom settings)."
    } catch {
        Write-Log "Save profile failed: $($_.Exception.ToString())"
        $ui.status.Text = "Could not save the profile: $($_.Exception.Message)"
    }
})

# Applies a profile after confirming; shared by the Apply button and the drift banner.
function Invoke-ProfileApplyUi($name) {
    try {
        $entries = @(Read-ProfileEntries $name)
    } catch {
        Write-Log "Profile read failed ($name): $($_.Exception.Message)"
        [Windows.MessageBox]::Show($win, "Could not read profile '$name': $($_.Exception.Message)", 'Interrupt Warden', 'OK', 'Error') | Out-Null
        return
    }
    $msg = "Apply profile '$name'?`n`nDevices in the profile get its settings (matched by hardware ID). Devices that are not in the profile and currently have custom settings are reset to Windows defaults, so the system ends up matching the profile.`n`nYou can undo this with 'Undo last change'. A reboot is needed for the changes to take effect."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - apply profile', 'YesNo', 'Question') -ne 'Yes') { return }
    if (-not (Confirm-Baseline)) { return }
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $r = Invoke-ProfileApply $name
        foreach ($it in $script:devices) { if (-not $it.IsUsbChild) { Read-ItemState $it; Update-Mark $it } }
        Update-BaselineStatus
        if ($ui.cmbFilter.SelectedIndex -ge 3) { Update-Filter }
        if ($script:cur) { Load-Item $script:cur }
        Update-ProfileList
        $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed
        $t = "Profile '$name' applied: changed $(@($r.applied).Count) device(s). Reboot for it to take effect."
        if (@($r.missing).Count) { $t += " Not found on this PC: " + (@($r.missing) -join ', ') + '.' }
        $ui.status.Text = $t
    } catch {
        Write-Log "Apply profile failed: $($_.Exception.ToString())"
        $ui.status.Text = "Applying the profile failed: $($_.Exception.Message)"
    } finally {
        $win.Cursor = $null
    }
}

$ui.btnProfApply.Add_Click({
    $name = [string]$ui.cmbProfile.SelectedItem
    if ($name) { Invoke-ProfileApplyUi $name }
})

$ui.btnProfExport.Add_Click({
    $name = [string]$ui.cmbProfile.SelectedItem
    if (-not $name) { return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'Interrupt Warden profile (*.json)|*.json'
    $dlg.FileName = "$name.json"
    if ($dlg.ShowDialog()) {
        try { Copy-Item -LiteralPath (Get-ProfilePath $name) -Destination $dlg.FileName -Force; $ui.status.Text = "Exported profile '$name' to $($dlg.FileName)" }
        catch { Write-Log "Profile export failed: $($_.Exception.Message)"; $ui.status.Text = "Export failed: $($_.Exception.Message)" }
    }
})

$ui.btnProfImport.Add_Click({
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = 'Interrupt Warden profile (*.json)|*.json'
    if (-not $dlg.ShowDialog()) { return }
    try {
        $j = [IO.File]::ReadAllText($dlg.FileName) | ConvertFrom-Json
        if (-not $j.PSObject.Properties['devices']) { throw 'this file has no device list - it does not look like an Interrupt Warden profile.' }
        $name = if ($j.name) { [string]$j.name } else { [IO.Path]::GetFileNameWithoutExtension($dlg.FileName) }
        $name = ($name -replace '[\\/:*?"<>|]', '_').Trim()
        if ((Test-Path -LiteralPath (Get-ProfilePath $name)) -and
            ([Windows.MessageBox]::Show($win, "A profile named '$name' already exists. Replace it?", 'Interrupt Warden', 'YesNo', 'Question') -ne 'Yes')) { return }
        New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
        Copy-Item -LiteralPath $dlg.FileName -Destination (Get-ProfilePath $name) -Force
        Update-ProfileList
        $ix = [Array]::IndexOf(@(Get-ProfileNames), $name)
        if ($ix -ge 0) { $ui.cmbProfile.SelectedIndex = $ix }
        $ui.status.Text = "Imported profile '$name'. Select it and click Apply to use it."
    } catch {
        Write-Log "Profile import failed: $($_.Exception.Message)"
        [Windows.MessageBox]::Show($win, "Could not import the profile: $($_.Exception.Message)", 'Interrupt Warden', 'OK', 'Error') | Out-Null
    }
})

$ui.btnProfDelete.Add_Click({
    $name = [string]$ui.cmbProfile.SelectedItem
    if (-not $name) { return }
    if ([Windows.MessageBox]::Show($win, "Delete profile '$name'? This does not change any device settings.", 'Interrupt Warden', 'YesNo', 'Question') -ne 'Yes') { return }
    try {
        Remove-Item -LiteralPath (Get-ProfilePath $name) -Force
        if ($script:settings.activeProfile -eq $name) { $script:settings.activeProfile = ''; Save-Settings }
        $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed
        Update-ProfileList
        $ui.status.Text = "Deleted profile '$name'."
    } catch { Write-Log "Profile delete failed: $($_.Exception.Message)"; $ui.status.Text = "Could not delete the profile: $($_.Exception.Message)" }
})

# Called after the user changes devices in this app. If a changed device no longer matches the active profile,
# that was deliberate, so the profile stops being active (its file is kept) and is not offered for re-apply.
# Returns a note for the status bar, or '' if the profile stays active.
function Disable-ProfileIfChanged($ids) {
    $name = $script:settings.activeProfile
    if (-not $name) { return '' }
    try {
        if (-not (Test-Path -LiteralPath (Get-ProfilePath $name))) { return '' }
        foreach ($e in @(Read-ProfileEntries $name)) {
            $t = Find-ProfileTarget $e
            if (-not $t -or @($ids) -notcontains $t.DeviceId) { continue }
            $st = $e | Select-Object *
            $st.id = $t.DeviceId
            if (Test-StateEqual (Get-RegState $t.DeviceId) $st) { continue }
            $script:settings.activeProfile = ''
            Save-Settings
            $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed
            return " Profile '$name' is no longer active (it is still saved)."
        }
    } catch { Write-Log "Profile check failed: $($_.Exception.Message)" }
    return ''
}

# ---------- drift detection ----------
# A GPU driver install or a Windows feature update often rewrites MSI / affinity keys. If the active profile
# no longer matches the live registry, say so and offer a one-click re-apply.
function Test-ProfileDrift {
    $name = $script:settings.activeProfile
    if (-not $name -or -not $script:devices) { $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed; return }
    try {
        if (-not (Test-Path -LiteralPath (Get-ProfilePath $name))) { $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed; return }
        $drift = @(Get-ProfileDrift $name)
        if ($drift.Count -eq 0) { $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed; $script:driftDismissed = ''; return }
        $sig = ($drift -join '|')
        if ($sig -eq $script:driftDismissed) { return }
        $script:driftSig = $sig
        $list = ($drift | Select-Object -First 4) -join ', '
        if ($drift.Count -gt 4) { $list += ", and $($drift.Count - 4) more" }
        $ui.lblDrift.Text = "$($drift.Count) device(s) no longer match your profile '$name' (a driver update, Windows update or another tool may have rewritten them): $list"
        $ui.btnDriftApply.Tag = $name
        $ui.bannerDrift.Visibility = [Windows.Visibility]::Visible
    } catch { Write-Log "Drift check failed: $($_.Exception.Message)" }
}
$ui.btnDriftApply.Add_Click({ $n = [string]$ui.btnDriftApply.Tag; if ($n) { Invoke-ProfileApplyUi $n } })
$ui.btnDriftDismiss.Add_Click({ $script:driftDismissed = $script:driftSig; $ui.bannerDrift.Visibility = [Windows.Visibility]::Collapsed })

# ---------- go ----------
# The window is shown first; the device scan (in a background runspace) and the live monitor start once it is
# on screen, so launch feels instant and the window never freezes while scanning.
function Initialize-App {
    try {
        Load-Baseline
        Load-Settings
        Update-ProfileList
        Update-BaselineStatus
        Start-DeviceScan $false
    } catch {
        Write-Log "Startup failed: $($_.Exception.ToString())"
        $ui.status.Text = "Startup failed: $($_.Exception.Message)"
    }
    Start-LiveMonitor
}

$win.Add_ContentRendered({
    if ($script:started) { return }
    $script:started = $true
    if (-not $ShowConsole) { try { [ConHide]::Hide() } catch { } }
    Initialize-App
})

try {
    [void]$win.ShowDialog()
} catch {
    Write-Log "Window closed with an error: $($_.Exception.ToString())"
    [Windows.MessageBox]::Show("Interrupt Warden hit an error and has to close:`n`n$($_.Exception.Message)`n`nDetails were written to:`n$LogFile", 'Interrupt Warden', 'OK', 'Error') | Out-Null
}
