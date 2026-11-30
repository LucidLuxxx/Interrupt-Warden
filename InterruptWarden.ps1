<#
  Interrupt Warden
  MSI Utility-style interrupt editor with per-device CPU affinity, a live per-CPU
  interrupt monitor, baseline backups and one-click restore.
  Run via Run-InterruptWarden.bat (or: powershell -STA -ExecutionPolicy Bypass -File InterruptWarden.ps1)
  Needs Windows PowerShell 5.1 + administrator rights (auto-elevates).
  Backups live next to the script (baseline.json, baseline.reg, history.jsonl).
  NOTE: keep this file ASCII-only. Windows PowerShell 5.1 reads BOM-less files as ANSI,
  so any non-ASCII character here would show up garbled in the UI.
#>

# ---------- self-elevate ----------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList "-NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# One single compile step (each Add-Type spawns the C# compiler, so fewer blocks = faster launch).
Add-Type @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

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
    public static string BusDesc(string id) { return Str(id, "540b947e-8b40-45bc-a8a2-6a0b894cbda2", 4); }   // DEVPKEY_Device_BusReportedDeviceDesc

    // PCI address: (device << 16) | function. -1 when unavailable.
    public static long Address(string id) {
        uint t;
        byte[] b = Prop(id, "a45c254e-df1c-4efd-8020-67d146a850e0", 30, out t);   // DEVPKEY_Device_Address
        if (b == null || b.Length < 4) return -1;
        return BitConverter.ToUInt32(b, 0);
    }

}
"@

$CoreCount = [Math]::Min([Environment]::ProcessorCount, 64)
# Backups and history live in the same folder as this script (and the .bat launcher).
$DataDir      = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$BaselineJson = Join-Path $DataDir 'baseline.json'
$BaselineReg  = Join-Path $DataDir 'baseline.reg'
$HistoryFile  = Join-Path $DataDir 'history.jsonl'

$script:baseline = @{}
$script:baselineInfo = ''
$script:skipBackup = $false
$script:cur = $null
$script:devices = $null
$script:view = $null
$script:counters = @()
$script:started = $false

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
function Get-RegState($deviceId) {
    $im = Get-IMPath $deviceId
    $msiKey = "$im\MessageSignaledInterruptProperties"
    $apKey  = "$im\Affinity Policy"
    $mask = Get-RegVal $apKey 'AssignmentSetOverride'
    $maskText = $null
    if ($mask -and $mask.Length -gt 0) { $maskText = [Convert]::ToBase64String([byte[]]$mask) }
    [pscustomobject]@{
        id       = $deviceId
        msiKey   = (Test-RegKey $msiKey)
        apKey    = (Test-RegKey $apKey)
        msi      = (Get-RegVal $msiKey 'MSISupported')
        limit    = (Get-RegVal $msiKey 'MessageNumberLimit')
        priority = (Get-RegVal $apKey 'DevicePriority')
        policy   = (Get-RegVal $apKey 'DevicePolicy')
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

function Write-History($deviceId, $name, $action) {
    try {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
        $rec = [ordered]@{ time = (Get-Date).ToString('s'); action = $action; name = $name; before = (Get-RegState $deviceId) }
        Add-Content -LiteralPath $HistoryFile -Value (ConvertTo-Json -InputObject $rec -Compress -Depth 4)
    } catch { }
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
            $script:baseline = @{}
        }
    }
}

function New-Baseline {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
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
        return
    }
    $mark = ''
    if ($script:baseline.ContainsKey($it.DeviceId)) {
        if (-not (Test-StateEqual (Get-RegState $it.DeviceId) $script:baseline[$it.DeviceId])) {
            $mark = ([string][char]0x25CF) + ' modified'
        }
    }
    if ($it.ChangedMark -ne $mark) { $it.ChangedMark = $mark }
}

function Update-Marks {
    foreach ($it in $script:devices) { Update-Mark $it }
    Update-BaselineStatus
}

function Update-DeviceButtons {
    $ok = ($null -ne $script:cur) -and $script:baseline.ContainsKey($script:cur.DeviceId)
    $ui.btnRestoreOrig.IsEnabled = [bool]$ok
    $ui.btnRestartDev.IsEnabled = ($null -ne $script:cur) -and (-not $script:cur.IsUsbChild)
}

function Update-BaselineStatus {
    $has = ($script:baseline.Count -gt 0)
    if ($has) {
        $n = @($script:devices | Where-Object { -not $_.IsUsbChild -and $_.ChangedMark }).Count
        $ui.lblBase.Text = "Baseline saved " + $script:baselineInfo.Replace('T', ' ') + " - $n modified"
    } else {
        $ui.lblBase.Text = 'No baseline yet. You will be asked to back up before your first change.'
    }
    $ui.btnBackup.IsEnabled = (-not $has)
    $ui.btnRestoreAll.IsEnabled = $has
    $ui.btnExportReg.IsEnabled = $has
    Update-DeviceButtons
}

function Confirm-Baseline {
    if ($script:baseline.Count -gt 0 -or $script:skipBackup) { return $true }
    $msg = "Before your first change, Interrupt Warden can save a backup of the current interrupt settings (MSI mode, message limit, priority and CPU affinity) for every device.`n`nWith a backup you can restore any device, or all of them, at any time, and export a .reg file to recover if Windows will not boot.`n`nBack up now?"
    $r = [Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - back up first', 'YesNoCancel', 'Question')
    if ($r -eq 'Cancel') { return $false }
    if ($r -eq 'Yes') {
        try {
            [void](New-Baseline)
            $ui.status.Text = "Backup saved to $DataDir"
        } catch {
            [Windows.MessageBox]::Show($win, "Could not save the backup: $($_.Exception.Message)`n`nNo changes were made.", 'Interrupt Warden', 'OK', 'Error') | Out-Null
            return $false
        }
    } else {
        $script:skipBackup = $true
    }
    return $true
}

# ---------- device enumeration ----------
function Read-ItemState($item) {
    $s = Get-RegState $item.DeviceId
    $item.MsiKeyPresent = $s.msiKey
    $item.Msi      = ([int]$s.msi) -eq 1
    $item.Limit    = [int]$s.limit
    $item.Priority = [int]$s.priority
    $item.Policy   = [int]$s.policy
    if ($s.mask) { $item.Mask = Read-Mask ([Convert]::FromBase64String($s.mask)) } else { $item.Mask = [uint64]0 }
}

function Get-NameFromInstance($instanceId) {
    if (-not $instanceId) { return $null }
    $n = [Pnp]::BusDesc($instanceId)
    if ($n) { return $n }
    $n = [Pnp]::Name($instanceId)
    if ($n) { return $n }
    $null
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
        $cur = [Pnp]::Parent($cur)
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

function Find-UsbControllerParent($instanceId, $controllerIds) {
    # Walk the parent chain until we hit a known PCI USB controller (or give up).
    # PowerShell hashtables are case-insensitive for string keys, so no extra matching needed.
    $seen = @{}
    $cur = $instanceId
    for ($i = 0; $i -lt 12; $i++) {
        if (-not $cur -or $seen.ContainsKey($cur)) { break }
        $seen[$cur] = $true
        if ($controllerIds.ContainsKey($cur)) { return $cur }
        $cur = [Pnp]::Parent($cur)
    }
    $null
}

function Get-UsbControllerChildren($controllerIds) {
    # Map controller DeviceID -> unique list of connected leaf device names.
    # Walks the real PnP parent chain so a mouse/keyboard only appears under the
    # xHCI it is actually plugged into (not every controller).
    $map = @{}
    if ($controllerIds.Count -eq 0) { return $map }
    try {
        $seenNamesPerCtrl = @{}   # ctrlId -> hashtable of names (dedupe)
        foreach ($enum in 'USB', 'HID', 'USBSTOR', 'USBPRINT', 'BTH') {
            foreach ($depId in [Pnp]::List($enum)) {
                if ($depId -like 'USB\ROOT_HUB*') { continue }
                $ctrlId = Find-UsbControllerParent $depId $controllerIds
                if (-not $ctrlId) { continue }

                $name = Get-BestDeviceName $depId ([Pnp]::Name($depId))
                # Skip pure hubs
                if ($name -match '(?i)\bhub\b|^ASM107\d|^USB Root Hub') { continue }

                if (-not $map.ContainsKey($ctrlId)) {
                    $map[$ctrlId] = New-Object System.Collections.ArrayList
                    $seenNamesPerCtrl[$ctrlId] = @{}
                }
                if ($seenNamesPerCtrl[$ctrlId].ContainsKey($name)) { continue }

                $seenNamesPerCtrl[$ctrlId][$name] = $true
                [void]$map[$ctrlId].Add($name)
            }
        }
    } catch { }
    $map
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
                    $hubs = [Math]::Max(0, $n - ($k + 2))
                    break
                }
            }
            if (-not $chip) { $hubs = [Math]::Max(0, $n - 1) }
        }
        if ($chip -and $hubs -gt 0) { return 'Hub to chipset to CPU' }
        if ($chip) { return 'Chipset to CPU' }
        if ($hubs -gt 0) { return 'Hub to CPU' }
        return 'Direct to CPU'
    } catch { return $null }
}

function Get-Devices {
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
    $usbKids = Get-UsbControllerChildren $controllerIds

    foreach ($d in ($pci | Sort-Object Name)) {
        $item = New-Object DevItem
        $item.Name = $d.Name
        $item.DeviceId = $d.DeviceID
        $item.IndentLevel = 0
        $item.IsUsbChild = $false

        $irqs = @([CfgIrq]::Get($d.DeviceID))
        $item.IrqCount = $irqs.Count
        $item.Irq = if ($irqs.Count) { ($irqs -join ', ') } else { 'none' }
        $item.MsiActive = [bool]($irqs | Where-Object { $_ -lt 0 })

        Read-ItemState $item
        $item.Badge = if ($item.MsiActive) { 'MSI' } elseif ($irqs.Count) { 'LINE' } else { '-' }

        $ven = ''
        if ($d.DeviceID -match 'VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})') { $ven = "$($Matches[1]):$($Matches[2])" }

        $kids = @()
        if ($usbKids.ContainsKey($item.DeviceId)) { $kids = @($usbKids[$item.DeviceId]) }

        $item.IsUsbController = $controllerIds.ContainsKey($item.DeviceId)
        if ($item.IsUsbController) {
            $item.Topo = Get-UsbPath $item.DeviceId
            $item.Sub = if ($item.Topo) { $item.Topo } else { '' }
        } else {
            $item.Sub = ''
        }
        [void]$list.Add($item)

        # Insert informational child rows under USB controllers so the left pane
        # mirrors what USB TreeView shows (mouse, keyboard, etc. under the xHCI).
        foreach ($childName in ($kids | Sort-Object)) {
            $child = New-Object DevItem
            $child.Name = $childName
            $child.DeviceId = $item.DeviceId + '|child|' + $childName   # unique key, not a real DeviceID
            $child.IsUsbChild = $true
            $child.IsUsbController = $false
            $child.ParentControllerId = $item.DeviceId
            $child.IndentLevel = 1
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
            [void]$list.Add($child)
        }
    }
    , $list
}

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
    <Grid.ColumnDefinitions><ColumnDefinition Width="340"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>

    <!-- device list -->
    <Border Style="{StaticResource Card}" Grid.Column="0" Padding="14" Margin="0">
      <Grid>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <Grid Margin="4,0,0,10">
          <TextBlock Text="Devices" FontSize="20" FontWeight="Bold" VerticalAlignment="Center"/>
          <Button x:Name="btnRefresh" Content="Refresh" Style="{StaticResource Ghost}" HorizontalAlignment="Right" ToolTip="Re-scan devices and USB ports (F5). Also happens automatically when a device is plugged in or removed."/>
        </Grid>
        <TextBox x:Name="txtSearch" Grid.Row="1" Margin="0,0,0,8" ToolTip="Filter by name or IRQ"/>
        <ListBox x:Name="lst" Grid.Row="3" BorderThickness="0" Background="Transparent" HorizontalContentAlignment="Stretch"
                 ScrollViewer.HorizontalScrollBarVisibility="Disabled">
          <ListBox.ItemTemplate><DataTemplate>
            <Grid Margin="2,5">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <StackPanel>
                <TextBlock Text="{Binding DisplayName}" TextTrimming="CharacterEllipsis" FontWeight="SemiBold"/>
                <StackPanel Orientation="Horizontal">
                  <StackPanel.Style><Style TargetType="StackPanel">
                    <Style.Triggers><MultiDataTrigger>
                      <MultiDataTrigger.Conditions>
                        <Condition Binding="{Binding Sub}" Value=""/>
                        <Condition Binding="{Binding ChangedMark}" Value=""/>
                      </MultiDataTrigger.Conditions>
                      <Setter Property="Visibility" Value="Collapsed"/>
                    </MultiDataTrigger></Style.Triggers>
                  </Style></StackPanel.Style>
                  <TextBlock Text="{Binding Sub}" Foreground="#9AA1B2" FontSize="11" TextTrimming="CharacterEllipsis"/>
                  <TextBlock Text="{Binding ChangedMark}" Foreground="#F59E0B" FontSize="11" Margin="8,0,0,0"/>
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
            <Button x:Name="btnExportReg" Content="Export .reg" Style="{StaticResource Ghost}" Margin="0,0,0,6"/>
          </WrapPanel>
        </StackPanel>
      </Grid>
    </Border>

    <!-- details -->
    <ScrollViewer Grid.Column="2" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="detail" IsEnabled="False">
        <Border Style="{StaticResource Card}">
          <StackPanel>
            <TextBlock x:Name="lblName" FontSize="20" FontWeight="Bold" TextWrapping="Wrap"/>
            <TextBlock x:Name="lblId" Style="{StaticResource Label}" Margin="0,4,0,0" TextWrapping="Wrap"/>
            <TextBlock x:Name="lblTopo" Foreground="#A5B4FC" FontSize="12" Margin="0,8,0,0" TextWrapping="Wrap" Visibility="Collapsed"/>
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
              <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                <Button x:Name="btnAll" Content="All" Style="{StaticResource Ghost}" Margin="0,0,6,0"/>
                <Button x:Name="btnNone" Content="None" Style="{StaticResource Ghost}" Margin="0,0,6,0"/>
                <Button x:Name="btnEven" Content="Even" Style="{StaticResource Ghost}" Margin="0,0,6,0"/>
                <Button x:Name="btnOdd" Content="Odd" Style="{StaticResource Ghost}"/>
              </StackPanel>
            </Grid>
            <WrapPanel x:Name="wrapCores"/>
            <TextBlock x:Name="lblCoreHint" Foreground="#9AA1B2" FontSize="11" Margin="0,10,0,0" TextWrapping="Wrap"/>
          </StackPanel>
        </Border>

        <Border Style="{StaticResource Card}">
          <StackPanel>
            <Grid Margin="0,0,0,10">
              <TextBlock Text="LIVE INTERRUPTS / SEC PER CPU" Style="{StaticResource Label}" VerticalAlignment="Center" Margin="0"/>
              <CheckBox x:Name="chkLive" Content="Live" IsChecked="True" HorizontalAlignment="Right"/>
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
      </StackPanel>
    </ScrollViewer>

    <TextBlock x:Name="status" Grid.Row="1" Grid.ColumnSpan="3" Margin="2,12,0,0" Foreground="#9AA1B2" TextWrapping="Wrap"
               Text="Starting..."/>
  </Grid>
</Window>
'@

$win = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xaml))
$ui = @{}
foreach ($n in 'btnRefresh','txtSearch','lst','detail','lblName','lblId','lblTopo','lblIrq','lblMode','lblAlloc','chkMsi','lblKey','txtLimit','cmbPrio','cmbPolicy',
               'wrapCores','wrapLive','chkLive','lblLive','lblCoreHint','btnAll','btnNone','btnEven','btnOdd','btnRevert','btnApply','status',
               'lblBase','btnBackup','btnRestoreAll','btnExportReg','btnRestoreOrig','btnReset','btnRestartDev') { $ui[$n] = $win.FindName($n) }

# Backup buttons stay off until the device scan has finished (a backup of "nothing" would be useless).
$ui.btnBackup.IsEnabled = $false
$ui.btnRestoreAll.IsEnabled = $false
$ui.btnExportReg.IsEnabled = $false
$ui.btnRestoreOrig.IsEnabled = $false
$ui.btnRestartDev.IsEnabled = $false

$prioNames   = @('Undefined (default)', 'Low', 'Normal', 'High')
$policyNames = @('Machine default', 'All close processors', 'One close processor', 'All processors in machine', 'Specified processors', 'Spread messages across all processors')
$prioNames   | ForEach-Object { [void]$ui.cmbPrio.Items.Add($_) }
$policyNames | ForEach-Object { [void]$ui.cmbPolicy.Items.Add($_) }

$coreBoxes = @()
for ($i = 0; $i -lt $CoreCount; $i++) {
    $cb = New-Object Windows.Controls.CheckBox
    $cb.Content = "CPU $i"; $cb.Tag = $i
    $cb.Margin = '0,0,16,10'; $cb.MinWidth = 64
    [void]$ui.wrapCores.Children.Add($cb)
    $coreBoxes += $cb
}
if ([Environment]::ProcessorCount -gt 64) {
    $ui.lblCoreHint.Text = "Only the first 64 logical processors (processor group 0) can be targeted."
}

# ---------- live per-CPU interrupt monitor ----------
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

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.Add_Tick({
    $ctrs = $script:counters
    if (-not $ctrs.Count -or -not $ui.chkLive.IsChecked) { return }
    try {
        $vals = foreach ($c in $ctrs) { try { [double]$c.NextValue() } catch { 0.0 } }
        $max = [Math]::Max(200, ($vals | Measure-Object -Maximum).Maximum)
        $filter = ($ui.cmbPolicy.SelectedIndex -eq 4)
        for ($i = 0; $i -lt $CoreCount; $i++) {
            $liveBars[$i].Maximum = $max
            $liveBars[$i].Value = $vals[$i]
            $liveVals[$i].Text = [string][int]$vals[$i]
            $liveBars[$i].Foreground = if (-not $filter -or $coreBoxes[$i].IsChecked) { $brushOn } else { $brushOff }
        }
    } catch { }
})

# Performance counters are slow to create, so this runs after the window is already on screen.
function Start-LiveMonitor {
    try {
        $made = @()
        for ($i = 0; $i -lt $CoreCount; $i++) {
            $made += New-Object Diagnostics.PerformanceCounter('Processor Information', 'Interrupts/sec', "0,$i", $true)
        }
        foreach ($c in $made) { [void]$c.NextValue() }   # first read is always 0
        $script:counters = $made
        $ui.lblLive.Text = 'Bright bars = CPUs allowed for the selected device (all CPUs if its policy is not "Specified processors"). Counts are system-wide per CPU, so move your mouse and watch which CPUs jump.'
    } catch {
        $script:counters = @()
        $ui.lblLive.Text = "Performance counters unavailable: $($_.Exception.Message)"
    }
    $timer.Start()
}

$win.Add_SourceInitialized({ [DwmTitle]::Dark((New-Object Windows.Interop.WindowInteropHelper $win).Handle) })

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
        $ui.lblTopo.Text = "USB path: $($it.Topo)`nChain:  $(Get-PciChain $it.DeviceId)"
        $ui.lblTopo.Visibility = [Windows.Visibility]::Visible
    } else {
        $ui.lblTopo.Text = ''
        $ui.lblTopo.Visibility = [Windows.Visibility]::Collapsed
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
    if ($script:cur -and $script:cur.DeviceId -eq $it.DeviceId) { Load-Item $it }
}

$ui.lst.Add_SelectionChanged({ if ($script:refreshing) { return }; Load-Item $ui.lst.SelectedItem })
$ui.cmbPolicy.Add_SelectionChanged({ Update-CoreEnable })

function Update-Filter {
    if (-not $script:view -or -not $script:devices) { return }
    $q = $ui.txtSearch.Text.Trim().ToLower()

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
        $pm = (-not $q) -or
            $d.Name.ToLower().Contains($q) -or
            $d.Irq.Contains($q) -or
            $d.DeviceId.ToLower().Contains($q)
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

# ---------- refresh (manual button / F5, and automatic on USB plug/unplug) ----------
# Re-scans everything so a device moved to another USB port shows under its new controller.
# $keepEdits = automatic refresh: leave unsaved changes in the right-hand panel alone.
function Refresh-Devices($keepEdits) {
    if (-not $script:devices) { return }   # first scan hasn't finished yet
    $selId = if ($script:cur) { $script:cur.DeviceId } else { $null }
    $sel = $null
    $script:refreshing = $true
    try {
        $new = Get-Devices
        $script:devices = $new
        $script:view = [Windows.Data.CollectionViewSource]::GetDefaultView($new)
        $ui.lst.ItemsSource = $script:view
        Update-Filter
        Update-Marks
        if ($selId) { $sel = $new | Where-Object { -not $_.IsUsbChild -and $_.DeviceId -eq $selId } | Select-Object -First 1 }
        if ($sel) { $ui.lst.SelectedItem = $sel; $ui.lst.ScrollIntoView($sel) }
        $ui.status.Text = "Device list refreshed at $((Get-Date).ToString('h:mm:ss tt'))."
    } catch {
        $ui.status.Text = "Refresh failed: $($_.Exception.Message)"
    } finally {
        $script:refreshing = $false
    }
    if ($sel -and $keepEdits) { $script:cur = $sel; Update-DeviceButtons }
    else { Load-Item $sel }
}
$ui.btnRefresh.Add_Click({ Refresh-Devices $false })

# ---------- restart a USB controller (applies saved settings without a reboot) ----------
$ui.btnRestartDev.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    $kids = @($script:devices | Where-Object { $_.IsUsbChild -and $_.ParentControllerId -eq $it.DeviceId } | ForEach-Object { $_.Name })
    $msg = "Restart '$($it.Name)'?`n`n"
    if ($kids.Count) { $msg += "These devices will disconnect for a few seconds:`n  - " + ($kids -join "`n  - ") + "`n`n" }
    else { $msg += "No devices are connected to it.`n`n" }
    if ($it.IsUsbController) { $msg += "Keyboard or mouse on this controller will stop responding until it comes back.`n`n" }
    elseif ($it.Name -match 'NVM Express|NVMe|SATA|AHCI|RAID|Storage') { $msg += "WARNING: this is a storage controller. If Windows is installed on a drive behind it, restarting can freeze or crash the system. Save your work first.`n`n" }
    elseif ($it.Name -match 'GeForce|Radeon|NVIDIA|Display|Graphics|VGA') { $msg += "Your screen(s) will go black or flicker for a few seconds, and running games or GPU apps may crash.`n`n" }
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
        Refresh-Devices $false
        $ui.status.Text = if ($code -eq 0) { "Restarted '$($it.Name)'. Check Mode in use / Allocated vectors for the result." } else { "Restart failed (pnputil exit $code): $out" }
    } catch {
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
    } catch { }
})

$ui.btnAll.Add_Click({  Use-SpecifiedPolicy; foreach ($cb in $coreBoxes) { $cb.IsChecked = $true } })
$ui.btnNone.Add_Click({ Use-SpecifiedPolicy; foreach ($cb in $coreBoxes) { $cb.IsChecked = $false } })
$ui.btnEven.Add_Click({ Use-SpecifiedPolicy; foreach ($cb in $coreBoxes) { $cb.IsChecked = (([int]$cb.Tag % 2) -eq 0) } })
$ui.btnOdd.Add_Click({  Use-SpecifiedPolicy; foreach ($cb in $coreBoxes) { $cb.IsChecked = (([int]$cb.Tag % 2) -eq 1) } })
$ui.btnRevert.Add_Click({ Load-Item $script:cur })

# ---------- apply ----------
$ui.btnApply.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    $limit = 0
    if (-not [int]::TryParse($ui.txtLimit.Text.Trim(), [ref]$limit) -or $limit -lt 0 -or $limit -gt 2048) {
        [Windows.MessageBox]::Show($win, 'Message limit must be a whole number between 0 and 2048.', 'Invalid value', 'OK', 'Warning') | Out-Null
        return
    }
    $policy = $ui.cmbPolicy.SelectedIndex
    [uint64]$mask = 0
    foreach ($cb in $coreBoxes) { if ($cb.IsChecked) { $mask = $mask -bor ([uint64]1 -shl [int]$cb.Tag) } }
    if ($policy -eq 4 -and $mask -eq 0) {
        [Windows.MessageBox]::Show($win, 'Select at least one CPU for "Specified processors".', 'No cores selected', 'OK', 'Warning') | Out-Null
        return
    }
    $msi = [bool]$ui.chkMsi.IsChecked
    $prio = $ui.cmbPrio.SelectedIndex

    # first change of the session: offer to back everything up before touching the registry
    if (-not (Confirm-Baseline)) { return }

    try {
        Write-History $it.DeviceId $it.Name 'apply'

        $im = Get-IMPath $it.DeviceId
        $msiKey = "$im\MessageSignaledInterruptProperties"
        $apKey  = "$im\Affinity Policy"

        # only write MSISupported if it is already set, or if MSI is being turned on
        $curMsi = Get-RegVal $msiKey 'MSISupported'
        if (($null -ne $curMsi) -or $msi) { Set-RegVal $msiKey 'MSISupported' ([int]$msi) 'DWord' }
        if ($limit -gt 0) { Set-RegVal $msiKey 'MessageNumberLimit' $limit 'DWord' } else { Remove-RegVal $msiKey 'MessageNumberLimit' }

        if ($prio -gt 0) { Set-RegVal $apKey 'DevicePriority' $prio 'DWord' } else { Remove-RegVal $apKey 'DevicePriority' }
        if ($policy -gt 0) { Set-RegVal $apKey 'DevicePolicy' $policy 'DWord' } else { Remove-RegVal $apKey 'DevicePolicy' }
        if ($policy -eq 4) { Set-RegVal $apKey 'AssignmentSetOverride' ([byte[]][BitConverter]::GetBytes($mask)) 'Binary' }
        else { Remove-RegVal $apKey 'AssignmentSetOverride' }

        Refresh-Item $it
        $ui.status.Text = "Saved settings for '$($it.Name)'. Reboot (or disable/enable the device) for them to take effect."
    } catch {
        $ui.status.Text = "Failed: $($_.Exception.Message)"
    }
})

# ---------- reset to Windows default ----------
$ui.btnReset.Add_Click({
    $it = $script:cur
    if (-not $it -or $it.IsUsbChild) { return }
    $msg = "Reset '$($it.Name)' to Windows defaults?`n`nThis removes the MSI setting, message limit, interrupt priority and affinity policy values for this device, so the driver and Windows decide. A reboot is needed for it to take effect."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - reset to default', 'YesNo', 'Question') -ne 'Yes') { return }
    if (-not (Confirm-Baseline)) { return }
    try {
        Write-History $it.DeviceId $it.Name 'reset-to-default'
        $blank = [pscustomobject]@{ id = $it.DeviceId; msiKey = $false; apKey = $false; msi = $null; limit = $null; priority = $null; policy = $null; mask = $null }
        Set-RegState $blank
        Refresh-Item $it
        $ui.status.Text = "'$($it.Name)' reset to Windows defaults. Reboot (or disable/enable the device) for it to take effect."
    } catch {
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
        Write-History $it.DeviceId $it.Name 'restore-original'
        Set-RegState $script:baseline[$it.DeviceId]
        Refresh-Item $it
        $ui.status.Text = "'$($it.Name)' restored to its original settings. Reboot (or disable/enable the device) for it to take effect."
    } catch {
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
    $msg = "Restore $($changed.Count) modified device(s) to the settings saved in your baseline backup?`n`nA reboot is needed for the changes to take effect."
    if ([Windows.MessageBox]::Show($win, $msg, 'Interrupt Warden - restore all', 'YesNo', 'Question') -ne 'Yes') { return }
    $fail = 0
    foreach ($it in $changed) {
        try {
            Write-History $it.DeviceId $it.Name 'restore-all'
            Set-RegState $script:baseline[$it.DeviceId]
            Read-ItemState $it
            Update-Mark $it
        } catch { $fail++ }
    }
    Update-BaselineStatus
    if ($script:cur) { Load-Item $script:cur }
    $ui.status.Text = if ($fail) { "Restored with $fail failure(s). Reboot for changes to take effect." } else { "Restored $($changed.Count) device(s) to the baseline. Reboot for changes to take effect." }
})

# ---------- manual backup / export ----------
$ui.btnBackup.Add_Click({
    try {
        [void](New-Baseline)
        $ui.status.Text = "Backup saved to $DataDir"
    } catch {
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
            $ui.status.Text = "Export failed: $($_.Exception.Message)"
        }
    }
})

# ---------- go ----------
# The window is shown first; the (now fast) device scan and live monitor start once it is on screen,
# so launch feels instant instead of staring at nothing.
function Initialize-App {
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try {
        $ui.status.Text = 'Scanning devices...'
        $script:devices = Get-Devices
        $script:view = [Windows.Data.CollectionViewSource]::GetDefaultView($script:devices)
        $ui.lst.ItemsSource = $script:view
        Update-Filter
        Load-Baseline
        Update-Marks
        $ui.status.Text = 'Changes are written to the registry and take effect after a reboot (or device restart).'
    } catch {
        $ui.status.Text = "Device scan failed: $($_.Exception.Message)"
    } finally {
        $win.Cursor = $null
    }
    Start-LiveMonitor
}

$win.Add_ContentRendered({
    if ($script:started) { return }
    $script:started = $true
    Initialize-App
})

[void]$win.ShowDialog()
