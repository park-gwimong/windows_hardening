#Requires -Version 5.1

# ISO 27001 basic endpoint check - core logic (collect, evaluate, score, send).
# Read-only: nothing in this module changes a system setting.
# This file is intentionally ASCII-only so Windows PowerShell 5.1 reads it the same
# with or without a BOM. All user-facing (Korean) text lives in the JSON files.

$script:ClientVersion = '1.2.0'
$script:SchemaVersion = 1

Function Get-IsoClientVersion { Return $script:ClientVersion }

Function Read-IsoJsonFile {
    Param ([Parameter(Mandatory = $true)][String] $Path)
    $Text = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    Return ($Text | ConvertFrom-Json)
}

Function Resolve-IsoDataFile {
    # Packaged layout keeps every file next to the script; the repository keeps the catalog one level up.
    Param ([String] $BaseDirectory, [String[]] $Candidates)
    ForEach ($Candidate in $Candidates) {
        $Path = Join-Path $BaseDirectory $Candidate
        If (Test-Path -LiteralPath $Path -PathType Leaf) { Return $Path }
    }
    Throw "Required file not found. Looked for: $($Candidates -join ', ') under $BaseDirectory"
}

Function Get-IsoCatalog {
    Param ([String] $BaseDirectory = $PSScriptRoot)
    Read-IsoJsonFile -Path (Resolve-IsoDataFile -BaseDirectory $BaseDirectory -Candidates @('checks.json', '..\catalog\checks.json'))
}

Function Get-IsoStrings {
    Param ([String] $BaseDirectory = $PSScriptRoot)
    Read-IsoJsonFile -Path (Resolve-IsoDataFile -BaseDirectory $BaseDirectory -Candidates @('strings.ko.json'))
}

Function Get-IsoClientConfig {
    Param ([String] $Path = (Join-Path $PSScriptRoot 'client-config.json'))
    $Config = [ordered]@{ serverUrl = ''; token = ''; allowInsecureHttp = $false; organization = '' }
    If (Test-Path -LiteralPath $Path -PathType Leaf) {
        $Loaded = Read-IsoJsonFile -Path $Path
        ForEach ($Key in @($Config.Keys)) {
            $Property = $Loaded.PSObject.Properties[$Key]
            If ($null -ne $Property -and $null -ne $Property.Value) { $Config[$Key] = $Property.Value }
        }
    }
    Return $Config
}

Function Get-IsoRegValue {
    # Returns $null when the key or value is missing or unreadable.
    Param ([String] $Path, [String] $Name)
    Try {
        $Item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        $Property = $Item.PSObject.Properties[$Name]
        If ($null -ne $Property) { Return $Property.Value }
    } Catch { }
    Return $null
}

Function ConvertFrom-IsoSecurityCenterState {
    # Windows Security Center productState: 0xPPEEUU. EE bit 0x10 = enabled, UU 0x00 = up to date.
    Param ([Int64] $ProductState)
    Return @{
        Enabled = ((($ProductState -shr 8) -band 0x10) -ne 0)
        UpToDate = (($ProductState -band 0xFF) -eq 0)
    }
}

Function Get-IsoSecurityCenterProduct {
    Param ([String] $ClassName)
    Try {
        $Items = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName $ClassName -ErrorAction Stop)
    } Catch {
        Return $null
    }
    $Products = @()
    ForEach ($Item in $Items) {
        $State = ConvertFrom-IsoSecurityCenterState -ProductState ([Int64]$Item.productState)
        $Products += @{ Name = [String]$Item.displayName; Enabled = $State.Enabled; UpToDate = $State.UpToDate }
    }
    Return , $Products
}

Function Get-IsoPasswordPolicy {
    # Language-neutral read of the local account policy (works for standard users).
    If (-not ('Iso27001Check.NativePolicy' -as [Type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace Iso27001Check
{
    [StructLayout(LayoutKind.Sequential)]
    public struct Modals0
    {
        public uint MinimumPasswordLength;
        public uint MaximumPasswordAgeSeconds;
        public uint MinimumPasswordAgeSeconds;
        public uint ForceLogoffSeconds;
        public uint PasswordHistoryLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Modals3
    {
        public uint LockoutDurationSeconds;
        public uint LockoutObservationSeconds;
        public uint LockoutThreshold;
    }

    public static class NativePolicy
    {
        [DllImport("Netapi32.dll", ExactSpelling = true)]
        private static extern uint NetUserModalsGet(IntPtr server, uint level, out IntPtr buffer);
        [DllImport("Netapi32.dll", ExactSpelling = true)]
        private static extern uint NetApiBufferFree(IntPtr buffer);

        private static object Read(uint level, Type type)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                uint status = NetUserModalsGet(IntPtr.Zero, level, out buffer);
                if (status != 0) throw new Win32Exception((int)status);
                if (buffer == IntPtr.Zero) throw new InvalidOperationException("No policy returned.");
                return Marshal.PtrToStructure(buffer, type);
            }
            finally
            {
                if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
            }
        }

        public static Modals0 ReadPassword() { return (Modals0)Read(0, typeof(Modals0)); }
        public static Modals3 ReadLockout() { return (Modals3)Read(3, typeof(Modals3)); }
    }
}
'@
    }
    $Password = [Iso27001Check.NativePolicy]::ReadPassword()
    $Lockout = [Iso27001Check.NativePolicy]::ReadLockout()
    # TIMEQ_FOREVER (all bits set) means the password never expires; reported as -1.
    $MaxAgeSeconds = [Int64]$Password.MaximumPasswordAgeSeconds
    $MaxAgeDays = -1
    If ($MaxAgeSeconds -lt 4294967295) { $MaxAgeDays = [Int][Math]::Floor($MaxAgeSeconds / 86400) }
    Return @{
        MinLength = [Int]$Password.MinimumPasswordLength
        MaxAgeDays = $MaxAgeDays
        LockoutThreshold = [Int]$Lockout.LockoutThreshold
    }
}

Function ConvertFrom-IsoPowerCfgOutput {
    # 'powercfg /q <scheme> <subgroup> <setting>' prints localized labels, but the last two
    # hexadecimal values are always the current AC and DC setting. Returns AC seconds or $null.
    Param ([String[]] $Lines)
    $Values = @()
    ForEach ($Line in $Lines) {
        ForEach ($Match in [Regex]::Matches([String]$Line, '0x[0-9a-fA-F]{8}')) { $Values += $Match.Value }
    }
    If ($Values.Count -lt 2) { Return $null }
    Return [Convert]::ToInt64($Values[$Values.Count - 2], 16)
}

Function Get-IsoLastUpdateDate {
    $Dates = New-Object 'System.Collections.Generic.List[DateTime]'
    Try {
        ForEach ($HotFix in @(Get-HotFix -ErrorAction Stop)) {
            If ($HotFix.InstalledOn -is [DateTime]) { $Dates.Add($HotFix.InstalledOn) }
        }
    } Catch { }
    Try {
        $Searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $Count = $Searcher.GetTotalHistoryCount()
        If ($Count -gt 0) {
            ForEach ($Entry in $Searcher.QueryHistory(0, [Math]::Min($Count, 200))) {
                # Successful installations only; antivirus definition/platform and MSRT updates
                # arrive almost daily and would hide a missing Windows patch.
                If ($Entry.Operation -eq 1 -and $Entry.ResultCode -eq 2 -and
                    [String]$Entry.Title -notmatch 'KB2267602|KB4052623|KB890830|KB5007651') {
                    $Dates.Add(([DateTime]$Entry.Date).ToLocalTime())
                }
            }
        }
    } Catch { }
    If ($Dates.Count -eq 0) { Return $null }
    Return ($Dates | Sort-Object -Descending | Select-Object -First 1)
}

Function Get-IsoShares {
    # Shared folders except IPC$ and printer shares. Win32_Share shows what is shared right now; when it
    # cannot be read, the registry gives the saved shares and whether Windows recreates the default shares.
    $Names = $null
    Try {
        $Names = @(Get-CimInstance -ClassName Win32_Share -ErrorAction Stop |
            Where-Object { (([Int64]$_.Type) -band 3) -eq 0 -and [String]$_.Name -ne 'print$' } |
            ForEach-Object { [String]$_.Name })
        $Source = 'live'
    } Catch {
        $Names = $null
    }
    If ($null -eq $Names) {
        $Key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares' -ErrorAction Stop
        $Names = @($Key.GetValueNames() | Where-Object { $_ -and [String]$_ -ne 'print$' } | ForEach-Object { [String]$_ })
        $AutoShare = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'AutoShareWks'
        If ($null -eq $AutoShare -or [Int]$AutoShare -ne 0) { $Names += 'default shares (C$, ADMIN$)' }
        $Source = 'registry'
    }
    Return @{ Names = $Names; Source = $Source }
}

Function Get-IsoInstalledProgramNames {
    # Display names of installed programs. They stay on this PC; only names that match a listed pattern are reported.
    $Names = @()
    ForEach ($Root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')) {
        Try {
            ForEach ($Key in @(Get-ChildItem -LiteralPath $Root -ErrorAction Stop)) {
                $Name = $Key.GetValue('DisplayName')
                If ($Name) { $Names += [String]$Name }
            }
        } Catch { }
    }
    Return @($Names | Sort-Object -Unique)
}

Function ConvertFrom-IsoBcdOutput {
    # 'bcdedit /enum bootmgr' lists the boot menu under 'displayorder', one {identifier} per line; field
    # names are not localized. Returns the number of entries, or $null when the store could not be read.
    Param ([String[]] $Lines)
    $Count = 0
    $InOrder = $false
    ForEach ($Line in $Lines) {
        $Text = [String]$Line
        If ($Text -match '^displayorder\s+\{') {
            $InOrder = $true
            $Count++
        } ElseIf ($InOrder -and $Text -match '^\s+\{') {
            $Count++
        } Else {
            $InOrder = $false
        }
    }
    If ($Count -eq 0) { Return $null }
    Return $Count
}

Function Get-IsoStartupEntries {
    # Programs started at sign-in: the Run/RunOnce registry keys and the Startup folders.
    $List = @()
    ForEach ($Path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce')) {
        Try {
            $Key = Get-Item -LiteralPath $Path -ErrorAction Stop
            ForEach ($ValueName in @($Key.GetValueNames())) {
                If ($ValueName) { $List += @{ Name = [String]$ValueName; Command = [String]$Key.GetValue($ValueName) } }
            }
        } Catch { }
    }
    ForEach ($Folder in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        If ($Folder -and (Test-Path -LiteralPath $Folder -PathType Container)) {
            ForEach ($File in @(Get-ChildItem -LiteralPath $Folder -File -ErrorAction SilentlyContinue)) {
                $List += @{ Name = [String]$File.Name; Command = [String]$File.FullName }
            }
        }
    }
    Return @{ Items = $List }
}

Function Get-IsoUnsignedProcesses {
    # Running programs this user can see whose file has no valid digital signature. Windows' own folder
    # and Store apps (signed as a package, not per file) are skipped.
    $Paths = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { Try { [String]$_.Path } Catch { '' } } |
        Where-Object { $_ } | Sort-Object -Unique)
    $Windows = ([String]$env:SystemRoot).TrimEnd('\') + '\'
    $Unsigned = @()
    $Checked = 0
    ForEach ($Path in $Paths) {
        If ($Path.StartsWith($Windows, [StringComparison]::OrdinalIgnoreCase) -or $Path -match '\\WindowsApps\\') { Continue }
        Try {
            $Signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $Checked++
            If ([String]$Signature.Status -ne 'Valid') { $Unsigned += $Path }
        } Catch { }
    }
    Return @{ Checked = $Checked; Paths = $Unsigned }
}

Function Get-IsoFacts {
    <#
    .SYNOPSIS
        Collects raw, read-only facts about this PC. A $null fact means "could not be determined".
    .PARAMETER Progress
        Optional script block called as & $Progress <stepNumber> <stepCount> between collectors.
    #>
    Param ([ScriptBlock] $Progress)

    $Facts = @{}
    $Collectors = [ordered]@{
        AvProducts = { Get-IsoSecurityCenterProduct -ClassName 'AntiVirusProduct' }
        Defender = {
            $Status = Get-MpComputerStatus -ErrorAction Stop
            @{ RealTime = [Bool]$Status.RealTimeProtectionEnabled; SignatureAgeDays = [Int]$Status.AntivirusSignatureAge }
        }
        FirewallProfiles = {
            Try {
                $FwProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
            } Catch {
                $FwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop)
            }
            $List = @()
            ForEach ($FwProfile in $FwProfiles) {
                $List += @{ Name = [String]$FwProfile.Name; Enabled = ([String]$FwProfile.Enabled -eq 'True') }
            }
            , $List
        }
        FirewallProducts = { Get-IsoSecurityCenterProduct -ClassName 'FirewallProduct' }
        LastUpdateDate = { Get-IsoLastUpdateDate }
        AutoUpdateDisabled = {
            $Policy = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate'
            $Service = Get-Service -Name wuauserv -ErrorAction Stop
            (($Policy -eq 1) -or ([String]$Service.StartType -eq 'Disabled'))
        }
        Os = {
            $Os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            @{ Caption = [String]$Os.Caption; Version = [String]$Os.Version; Build = [Int]$Os.BuildNumber; ProductType = [Int]$Os.ProductType }
        }
        BitLockerProtection = {
            $Shell = New-Object -ComObject Shell.Application
            $Value = $Shell.NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
            If ($null -eq $Value) { $null } Else { [Int]$Value }
        }
        ScreenSaver = {
            $Values = @{}
            ForEach ($Name in @('ScreenSaveActive', 'ScreenSaverIsSecure', 'ScreenSaveTimeOut')) {
                $Value = Get-IsoRegValue -Path 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' -Name $Name
                If ($null -eq $Value) { $Value = Get-IsoRegValue -Path 'HKCU:\Control Panel\Desktop' -Name $Name }
                $Values[$Name] = $Value
            }
            $Timeout = 0
            [Void][Int]::TryParse([String]$Values.ScreenSaveTimeOut, [ref]$Timeout)
            @{ Active = ([String]$Values.ScreenSaveActive -eq '1'); Secure = ([String]$Values.ScreenSaverIsSecure -eq '1'); Timeout = $Timeout }
        }
        InactivityLimit = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs'
            If ($null -eq $Value) { 0 } Else { [Int]$Value }
        }
        SleepTimeoutAc = {
            $Lines = @(& powercfg.exe /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null)
            ConvertFrom-IsoPowerCfgOutput -Lines $Lines
        }
        PasswordPolicy = { Get-IsoPasswordPolicy }
        IsAdminMember = {
            $Lines = @(& whoami.exe /groups /fo csv /nh 2>$null)
            If ($Lines.Count -eq 0) { $null } Else { (($Lines -join "`n") -match 'S-1-5-32-544') }
        }
        GuestEnabled = {
            $Guest = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop |
                Where-Object { [String]$_.SID -like 'S-1-5-21-*-501' })
            If ($Guest.Count -eq 0) { $false } Else { (-not [Bool]$Guest[0].Disabled) }
        }
        AutoLogon = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'AutoAdminLogon'
            ([String]$Value -eq '1')
        }
        UacEnabled = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
            If ($null -eq $Value) { $null } Else { ([Int]$Value -eq 1) }
        }
        RdpEnabled = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'fDenyTSConnections'
            If ($null -eq $Value) {
                $Value = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
            }
            If ($null -eq $Value) { $null } Else { ([Int]$Value -eq 0) }
        }
        Smb1Enabled = {
            $Server = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1'
            $ServerDriver = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\srv'
            $ClientStart = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -Name 'Start'
            $ServerOn = ($Server -eq 1) -or ($null -eq $Server -and $ServerDriver)
            $ClientOn = ($null -ne $ClientStart -and [Int]$ClientStart -ne 4)
            ($ServerOn -or $ClientOn)
        }
        AutoPlayDisabled = {
            $Disabled = $false
            If ((Get-IsoRegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' -Name 'DisableAutoplay') -eq 1) {
                $Disabled = $true
            }
            ForEach ($Hive in @('HKLM', 'HKCU')) {
                $Value = Get-IsoRegValue -Path "${Hive}:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name 'NoDriveTypeAutoRun'
                If ($null -ne $Value -and (([Int64]$Value -band 0xFF) -eq 0xFF)) { $Disabled = $true }
            }
            $Disabled
        }
        SecureBoot = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
            If ($null -eq $Value) { $null } Else { ([Int]$Value -eq 1) }
        }
        # --- Facts used only by the vulnerability checklist (PC-xx / H-xx) -----------------
        # List facts are wrapped in a hashtable so an empty list is not mistaken for "not collected".
        RecoveryConsoleAutoLogon = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' -Name 'SecurityLevel'
            ($null -ne $Value -and [Int]$Value -eq 1)
        }
        Shares = { Get-IsoShares }
        RunningServices = {
            $Names = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { Try { [String]$_.Status -eq 'Running' } Catch { $false } } | ForEach-Object { [String]$_.Name })
            If ($Names.Count -eq 0) { Throw 'No service could be listed.' }
            @{ Names = $Names }
        }
        InstalledPrograms = { @{ Names = @(Get-IsoInstalledProgramNames) } }
        Volumes = {
            $List = @()
            ForEach ($Disk in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
                $List += @{ Name = [String]$Disk.DeviceID; FileSystem = [String]$Disk.FileSystem }
            }
            @{ Items = $List }
        }
        BootEntryCount = {
            # Needs administrator rights; without them the output has no entries and the fact stays $null.
            ConvertFrom-IsoBcdOutput -Lines @(& bcdedit.exe /enum bootmgr 2>$null)
        }
        OtherWindowsVolumes = {
            $Found = @()
            ForEach ($Disk in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
                $Root = [String]$Disk.DeviceID
                If ($Root -and $Root -ne [String]$env:SystemDrive -and
                    (Test-Path -LiteralPath ($Root + '\Windows\System32\ntoskrnl.exe') -PathType Leaf)) { $Found += $Root }
            }
            @{ Names = $Found }
        }
        IeCachePersistent = {
            # 0 = empty the temporary internet files folder when the browser closes; -1 = not set.
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' -Name 'Persistent'
            If ($null -eq $Value) {
                $Value = Get-IsoRegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' -Name 'Persistent'
            }
            If ($null -eq $Value) { -1 } Else { [Int]$Value }
        }
        ActiveXFiles = {
            $Folder = Join-Path ([String]$env:SystemRoot) 'Downloaded Program Files'
            $Names = @()
            If (Test-Path -LiteralPath $Folder -PathType Container) {
                $Names = @(Get-ChildItem -LiteralPath $Folder -File -ErrorAction Stop |
                    Where-Object { @('.ocx', '.dll', '.cab', '.exe') -contains ([String]$_.Extension).ToLowerInvariant() } |
                    ForEach-Object { [String]$_.Name })
            }
            @{ Names = $Names }
        }
        RemoteAssistanceEnabled = {
            $Value = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'fAllowToGetHelp'
            If ($null -eq $Value) {
                $Value = Get-IsoRegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name 'fAllowToGetHelp'
            }
            If ($null -eq $Value) { $null } Else { ([Int]$Value -ne 0) }
        }
        AppInit = {
            $Load = 0
            $Dlls = @()
            $Readable = $false
            ForEach ($Path in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
                If (Test-Path -LiteralPath $Path) { $Readable = $true }
                $Value = Get-IsoRegValue -Path $Path -Name 'LoadAppInit_DLLs'
                If ($null -ne $Value -and [Int]$Value -ne 0) { $Load = [Int]$Value }
                $Names = ([String](Get-IsoRegValue -Path $Path -Name 'AppInit_DLLs')).Trim()
                If ($Names) { $Dlls += $Names }
            }
            If (-not $Readable) { Throw 'The AppInit registry key could not be read.' }
            @{ Load = $Load; Dlls = $Dlls }
        }
        ExeAssociation = {
            @{
                Extension = [String](Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Classes\.exe' -Name '(default)')
                Command = [String](Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Classes\exefile\shell\open\command' -Name '(default)')
                UserExtension = [String](Get-IsoRegValue -Path 'HKCU:\Software\Classes\.exe' -Name '(default)')
                UserCommand = [String](Get-IsoRegValue -Path 'HKCU:\Software\Classes\exefile\shell\open\command' -Name '(default)')
            }
        }
        Services = {
            $List = @()
            ForEach ($Service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
                $List += @{ Name = [String]$Service.Name; Path = [String]$Service.PathName }
            }
            If ($List.Count -eq 0) { Throw 'No service could be listed.' }
            @{ Items = $List }
        }
        IfeoDebuggers = {
            $Found = @()
            $Root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
            ForEach ($Key in @(Get-ChildItem -LiteralPath $Root -ErrorAction Stop)) {
                $Debugger = $Key.GetValue('Debugger')
                If ($Debugger) { $Found += ([String]$Key.PSChildName + '=' + [String]$Debugger) }
            }
            @{ Names = $Found }
        }
        Winlogon = {
            $Machine = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            @{
                Shell = [String](Get-IsoRegValue -Path $Machine -Name 'Shell')
                Userinit = [String](Get-IsoRegValue -Path $Machine -Name 'Userinit')
                UserShell = [String](Get-IsoRegValue -Path 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'Shell')
            }
        }
        StartupEntries = { Get-IsoStartupEntries }
        UnsignedProcesses = { Get-IsoUnsignedProcesses }
    }

    $Step = 0
    ForEach ($Name in @($Collectors.Keys)) {
        $Step++
        If ($Progress) { & $Progress $Step $Collectors.Count }
        Try {
            $Facts[$Name] = & $Collectors[$Name]
        } Catch {
            $Facts[$Name] = $null
        }
    }
    Return $Facts
}

Function New-IsoResult {
    Param ([String] $Id, [ValidateSet('pass', 'fail', 'unknown')][String] $Status, [String] $Value = '')
    Return [ordered]@{ id = $Id; status = $Status; value = $Value }
}

Function ConvertTo-IsoStatus {
    # $null -> unknown, $true -> pass, $false -> fail
    Param ($Good)
    If ($null -eq $Good) { Return 'unknown' }
    If ($Good) { Return 'pass' }
    Return 'fail'
}

Function Test-IsoFacts {
    <#
    .SYNOPSIS
        Pure evaluation of collected facts against the catalog thresholds. No system access.
    #>
    Param (
        [Parameter(Mandatory = $true)][Hashtable] $Facts,
        [Parameter(Mandatory = $true)] $Params,
        [DateTime] $Now = (Get-Date)
    )

    $Results = @()

    # --- AV-01 / AV-02: antivirus enabled and current -------------------------------------
    $AvEnabled = $null
    $AvCurrent = $null
    $AvEvidence = @()
    If ($null -ne $Facts.AvProducts) {
        $AvEnabled = $false
        ForEach ($Product in $Facts.AvProducts) {
            $AvEvidence += "$($Product.Name): enabled=$($Product.Enabled), upToDate=$($Product.UpToDate)"
            If ($Product.Enabled) {
                $AvEnabled = $true
                If ($Product.UpToDate) { $AvCurrent = $true } ElseIf ($null -eq $AvCurrent) { $AvCurrent = $false }
            }
        }
    }
    If ($null -ne $Facts.Defender) {
        $AvEvidence += "Defender: realTime=$($Facts.Defender.RealTime), signatureAgeDays=$($Facts.Defender.SignatureAgeDays)"
        If ($Facts.Defender.RealTime) {
            $AvEnabled = $true
            If ($Facts.Defender.SignatureAgeDays -le [Int]$Params.maxSignatureAgeDays) { $AvCurrent = $true } ElseIf ($AvCurrent -ne $true) { $AvCurrent = $false }
        } ElseIf ($null -eq $AvEnabled) {
            $AvEnabled = $false
        }
    }
    If ($AvEnabled -eq $false) { $AvCurrent = $false }
    $Results += New-IsoResult -Id 'AV-01' -Status (ConvertTo-IsoStatus $AvEnabled) -Value ($AvEvidence -join '; ')
    $Results += New-IsoResult -Id 'AV-02' -Status (ConvertTo-IsoStatus $AvCurrent) -Value ($AvEvidence -join '; ')

    # --- FW-01: firewall on for every profile (or a third-party firewall is on) -----------
    $FwGood = $null
    $FwEvidence = @()
    If ($null -ne $Facts.FirewallProfiles -and @($Facts.FirewallProfiles).Count -gt 0) {
        $FwGood = $true
        ForEach ($FwProfile in $Facts.FirewallProfiles) {
            $FwEvidence += "$($FwProfile.Name)=$($FwProfile.Enabled)"
            If (-not $FwProfile.Enabled) { $FwGood = $false }
        }
    }
    If ($FwGood -ne $true -and $null -ne $Facts.FirewallProducts) {
        ForEach ($Product in $Facts.FirewallProducts) {
            $FwEvidence += "$($Product.Name): enabled=$($Product.Enabled)"
            If ($Product.Enabled) { $FwGood = $true }
        }
    }
    $Results += New-IsoResult -Id 'FW-01' -Status (ConvertTo-IsoStatus $FwGood) -Value ($FwEvidence -join '; ')

    # --- UPD-01: a Windows update was installed recently -----------------------------------
    If ($null -eq $Facts.LastUpdateDate) {
        $Results += New-IsoResult -Id 'UPD-01' -Status 'unknown'
    } Else {
        $Age = [Int][Math]::Floor(($Now - [DateTime]$Facts.LastUpdateDate).TotalDays)
        $Results += New-IsoResult -Id 'UPD-01' -Status (ConvertTo-IsoStatus ($Age -le [Int]$Params.maxUpdateAgeDays)) `
            -Value "lastInstalled=$(([DateTime]$Facts.LastUpdateDate).ToString('yyyy-MM-dd')), ageDays=$Age"
    }

    # --- UPD-02: automatic updates not disabled -------------------------------------------
    $AutoUpdateGood = $null
    If ($null -ne $Facts.AutoUpdateDisabled) { $AutoUpdateGood = (-not $Facts.AutoUpdateDisabled) }
    $Results += New-IsoResult -Id 'UPD-02' -Status (ConvertTo-IsoStatus $AutoUpdateGood) -Value "autoUpdateDisabled=$($Facts.AutoUpdateDisabled)"

    # --- OS-01: supported Windows release --------------------------------------------------
    If ($null -eq $Facts.Os) {
        $Results += New-IsoResult -Id 'OS-01' -Status 'unknown'
    } ElseIf ($Facts.Os.ProductType -ne 1) {
        # Server editions follow a different lifecycle; leave to the administrator.
        $Results += New-IsoResult -Id 'OS-01' -Status 'unknown' -Value "$($Facts.Os.Caption) build $($Facts.Os.Build) (server edition)"
    } Else {
        $Results += New-IsoResult -Id 'OS-01' -Status (ConvertTo-IsoStatus ($Facts.Os.Build -ge [Int]$Params.minSupportedClientBuild)) `
            -Value "$($Facts.Os.Caption) build $($Facts.Os.Build)"
    }

    # --- ENC-01: system drive encrypted ----------------------------------------------------
    # System.Volume.BitLockerProtection: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 on (locked)
    $EncGood = $null
    If ($null -ne $Facts.BitLockerProtection) {
        If (@(1, 3, 6) -contains $Facts.BitLockerProtection) { $EncGood = $true }
        ElseIf (@(2, 4, 5) -contains $Facts.BitLockerProtection) { $EncGood = $false }
    }
    $Results += New-IsoResult -Id 'ENC-01' -Status (ConvertTo-IsoStatus $EncGood) -Value "bitLockerProtection=$($Facts.BitLockerProtection)"

    # --- LOCK-01: automatic screen lock ----------------------------------------------------
    $Limit = [Int]$Params.maxLockTimeoutSeconds
    $LockGood = $null
    $LockEvidence = @()
    If ($null -ne $Facts.ScreenSaver) {
        $LockEvidence += "screenSaver: active=$($Facts.ScreenSaver.Active), secure=$($Facts.ScreenSaver.Secure), timeout=$($Facts.ScreenSaver.Timeout)"
        $LockGood = ($Facts.ScreenSaver.Active -and $Facts.ScreenSaver.Secure -and $Facts.ScreenSaver.Timeout -gt 0 -and $Facts.ScreenSaver.Timeout -le $Limit)
    }
    If ($null -ne $Facts.InactivityLimit) {
        $LockEvidence += "inactivityLimit=$($Facts.InactivityLimit)"
        If ($Facts.InactivityLimit -gt 0 -and $Facts.InactivityLimit -le $Limit) { $LockGood = $true } ElseIf ($null -eq $LockGood) { $LockGood = $false }
    }
    If ($null -ne $Facts.SleepTimeoutAc) {
        $LockEvidence += "sleepTimeoutAc=$($Facts.SleepTimeoutAc)"
        If ($Facts.SleepTimeoutAc -gt 0 -and $Facts.SleepTimeoutAc -le $Limit) { $LockGood = $true } ElseIf ($null -eq $LockGood) { $LockGood = $false }
    }
    $Results += New-IsoResult -Id 'LOCK-01' -Status (ConvertTo-IsoStatus $LockGood) -Value ($LockEvidence -join '; ')

    # --- PWD-01 / PWD-02: password length and lockout policy -------------------------------
    If ($null -eq $Facts.PasswordPolicy) {
        $Results += New-IsoResult -Id 'PWD-01' -Status 'unknown'
        $Results += New-IsoResult -Id 'PWD-02' -Status 'unknown'
    } Else {
        $Policy = $Facts.PasswordPolicy
        $Results += New-IsoResult -Id 'PWD-01' -Status (ConvertTo-IsoStatus ($Policy.MinLength -ge [Int]$Params.minPasswordLength)) `
            -Value "minimumPasswordLength=$($Policy.MinLength)"
        $Results += New-IsoResult -Id 'PWD-02' `
            -Status (ConvertTo-IsoStatus ($Policy.LockoutThreshold -ge 1 -and $Policy.LockoutThreshold -le [Int]$Params.maxLockoutThreshold)) `
            -Value "lockoutThreshold=$($Policy.LockoutThreshold)"
    }

    # --- Simple true/false facts -----------------------------------------------------------
    # Each entry: check id, fact name, and whether a $true fact is the good state.
    $Simple = @(
        @('ACC-01', 'IsAdminMember', $false),
        @('ACC-02', 'GuestEnabled', $false),
        @('ACC-03', 'AutoLogon', $false),
        @('UAC-01', 'UacEnabled', $true),
        @('RDP-01', 'RdpEnabled', $false),
        @('SMB-01', 'Smb1Enabled', $false),
        @('USB-01', 'AutoPlayDisabled', $true),
        @('BOOT-01', 'SecureBoot', $true)
    )
    ForEach ($Entry in $Simple) {
        $Fact = $Facts[$Entry[1]]
        $Good = $null
        If ($null -ne $Fact) { $Good = ([Bool]$Fact -eq $Entry[2]) }
        $Results += New-IsoResult -Id $Entry[0] -Status (ConvertTo-IsoStatus $Good) -Value "$($Entry[1])=$Fact"
    }

    Return $Results
}

Function Join-IsoNames {
    # Short evidence text: at most $Limit names, then how many were left out.
    Param ($Names, [Int] $Limit = 8)
    $All = @($Names)
    If ($All.Count -eq 0) { Return 'none' }
    If ($All.Count -le $Limit) { Return ($All -join ', ') }
    Return ((@($All[0..($Limit - 1)]) -join ', ') + " (+$($All.Count - $Limit) more)")
}

Function Find-IsoMatches {
    # The names that contain one of the patterns (plain text, case-insensitive). Wrap the call in @().
    Param ($Names, $Patterns)
    $Found = @()
    ForEach ($Name in @($Names)) {
        ForEach ($Pattern in @($Patterns)) {
            If ([String]$Pattern -and ([String]$Name).IndexOf([String]$Pattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $Found += [String]$Name
                Break
            }
        }
    }
    Return $Found
}

Function Test-IsoBaselineFacts {
    <#
    .SYNOPSIS
        Pure evaluation of the vulnerability checklist (catalog 'baseline': PC-xx and H-xx). No system access.
        An item with 'from' takes the result of the ISO checks it names; 'question' items are answered by the
        person and are not produced here; 'manual' items are always reported as unknown (to be reviewed).
    #>
    Param (
        [Parameter(Mandatory = $true)][Hashtable] $Facts,
        [Parameter(Mandatory = $true)] $Catalog,
        $IsoResults = @()
    )

    $Results = @()
    If ($null -eq $Catalog.baseline) { Return $Results }
    $Limits = $Catalog.baseline.params
    $TempPath = '\\(Temp|Tmp)\\'
    # id -> @{ Good = $true / $false / $null (could not be decided); Value = evidence }
    $Own = @{}

    $Policy = $Facts.PasswordPolicy
    If ($null -ne $Policy -and $null -ne $Policy.MaxAgeDays) {
        $Age = [Int]$Policy.MaxAgeDays
        $AgeText = 'unlimited'
        If ($Age -ge 0) { $AgeText = [String]$Age }
        $Own['PC-01'] = @{ Good = ($Age -ge 1 -and $Age -le [Int]$Limits.maxPasswordAgeDays); Value = "maximumPasswordAgeDays=$AgeText" }
    }
    If ($null -ne $Policy -and $null -ne $Policy.MinLength) {
        $Own['PC-02'] = @{ Good = ([Int]$Policy.MinLength -ge [Int]$Limits.minPasswordLength); Value = "minimumPasswordLength=$($Policy.MinLength)" }
    }
    If ($null -ne $Facts.RecoveryConsoleAutoLogon) {
        $Own['PC-15'] = @{ Good = (-not $Facts.RecoveryConsoleAutoLogon); Value = "recoveryConsoleAutoLogon=$($Facts.RecoveryConsoleAutoLogon)" }
    }
    If ($null -ne $Facts.Shares) {
        $Names = @($Facts.Shares.Names)
        $Own['PC-03'] = @{ Good = ($Names.Count -eq 0); Value = "shares=$(Join-IsoNames $Names); source=$($Facts.Shares.Source)" }
    }
    If ($null -ne $Facts.RunningServices) {
        $Names = @($Facts.RunningServices.Names | Where-Object { @($Limits.unnecessaryServices) -contains $_ })
        $Own['PC-04'] = @{ Good = ($Names.Count -eq 0); Value = "unnecessaryRunning=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.InstalledPrograms) {
        $Names = @(Find-IsoMatches -Names $Facts.InstalledPrograms.Names -Patterns $Limits.messengerPatterns)
        $Own['PC-05'] = @{ Good = ($Names.Count -eq 0); Value = "messengers=$(Join-IsoNames $Names)" }
        $Names = @(Find-IsoMatches -Names $Facts.InstalledPrograms.Names -Patterns $Limits.harmfulProgramPatterns)
        $Own['H-07'] = @{ Good = ($Names.Count -eq 0); Value = "listedPrograms=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.Volumes) {
        # A locked BitLocker volume reports no file system; it is left out.
        $Known = @($Facts.Volumes.Items | Where-Object { $_.FileSystem })
        $Bad = @($Known | Where-Object { @('NTFS', 'ReFS') -notcontains [String]$_.FileSystem })
        If ($Known.Count -gt 0) {
            $Own['PC-16'] = @{ Good = ($Bad.Count -eq 0); Value = (@($Known | ForEach-Object { "$($_.Name)=$($_.FileSystem)" }) -join ', ') }
        }
    }
    If ($null -ne $Facts.BootEntryCount) {
        $Own['PC-17'] = @{ Good = ([Int]$Facts.BootEntryCount -le 1); Value = "bootEntries=$($Facts.BootEntryCount)" }
    } ElseIf ($null -ne $Facts.OtherWindowsVolumes -and @($Facts.OtherWindowsVolumes.Names).Count -gt 0) {
        $Own['PC-17'] = @{ Good = $false; Value = "otherWindowsOn=$(Join-IsoNames $Facts.OtherWindowsVolumes.Names)" }
    } Else {
        $Own['PC-17'] = @{ Good = $null; Value = 'boot configuration needs administrator rights' }
    }
    If ($null -ne $Facts.IeCachePersistent) {
        $Persistent = [Int]$Facts.IeCachePersistent
        $PersistentText = 'notSet'
        If ($Persistent -ge 0) { $PersistentText = [String]$Persistent }
        $Own['PC-18'] = @{ Good = ($Persistent -eq 0); Value = "persistent=$PersistentText" }
    }

    # PC-12: the screen saver (or the machine inactivity limit) locks the screen within the limit.
    $LockLimit = [Int]$Limits.maxScreenSaverSeconds
    $LockGood = $null
    $LockEvidence = @()
    If ($null -ne $Facts.ScreenSaver) {
        $LockEvidence += "screenSaver: active=$($Facts.ScreenSaver.Active), secure=$($Facts.ScreenSaver.Secure), timeout=$($Facts.ScreenSaver.Timeout)"
        $LockGood = ($Facts.ScreenSaver.Active -and $Facts.ScreenSaver.Secure -and $Facts.ScreenSaver.Timeout -gt 0 -and $Facts.ScreenSaver.Timeout -le $LockLimit)
    }
    If ($null -ne $Facts.InactivityLimit) {
        $LockEvidence += "inactivityLimit=$($Facts.InactivityLimit)"
        If ($Facts.InactivityLimit -gt 0 -and $Facts.InactivityLimit -le $LockLimit) { $LockGood = $true } ElseIf ($null -eq $LockGood) { $LockGood = $false }
    }
    $Own['PC-12'] = @{ Good = $LockGood; Value = ($LockEvidence -join '; ') }

    If ($null -ne $Facts.ActiveXFiles) {
        $Names = @($Facts.ActiveXFiles.Names)
        $Own['PC-14'] = @{ Good = ($Names.Count -eq 0); Value = "activeXFiles=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.RemoteAssistanceEnabled) {
        $Own['PC-19'] = @{ Good = (-not $Facts.RemoteAssistanceEnabled); Value = "remoteAssistanceEnabled=$($Facts.RemoteAssistanceEnabled)" }
    }
    If ($null -ne $Facts.AppInit) {
        $Own['H-01'] = @{ Good = ([Int]$Facts.AppInit.Load -eq 0); Value = "loadAppInitDlls=$($Facts.AppInit.Load); appInitDlls=$(Join-IsoNames $Facts.AppInit.Dlls)" }
    }
    If ($null -ne $Facts.Services) {
        $Names = @($Facts.Services.Items | Where-Object { [String]$_.Path -match ('\\Users\\|\\Downloads\\|' + $TempPath) } | ForEach-Object { [String]$_.Name })
        $Own['H-02'] = @{ Good = ($Names.Count -eq 0); Value = "servicesInUserOrTempFolders=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.ExeAssociation -and ($Facts.ExeAssociation.Extension -or $Facts.ExeAssociation.Command)) {
        $Extension = [String]$Facts.ExeAssociation.Extension
        $Command = [String]$Facts.ExeAssociation.Command
        If ($Facts.ExeAssociation.UserExtension) { $Extension = [String]$Facts.ExeAssociation.UserExtension }
        If ($Facts.ExeAssociation.UserCommand) { $Command = [String]$Facts.ExeAssociation.UserCommand }
        $Own['H-03'] = @{ Good = ($Extension -eq 'exefile' -and $Command.Trim() -eq '"%1" %*'); Value = "exeClass=$Extension; openCommand=$Command" }
    }
    If ($null -ne $Facts.IfeoDebuggers) {
        $Names = @($Facts.IfeoDebuggers.Names)
        $Own['H-05'] = @{ Good = ($Names.Count -eq 0); Value = "debuggers=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.Winlogon -and ($Facts.Winlogon.Shell -or $Facts.Winlogon.Userinit)) {
        $ShellGood = (([String]$Facts.Winlogon.Shell).Trim() -eq 'explorer.exe') -and (-not $Facts.Winlogon.UserShell)
        $UserinitGood = ([String]$Facts.Winlogon.Userinit -match '^\s*([A-Za-z]:\\Windows\\system32\\)?userinit\.exe\s*,?\s*$')
        $Own['H-06'] = @{ Good = ($ShellGood -and $UserinitGood)
            Value = "shell=$($Facts.Winlogon.Shell); userinit=$($Facts.Winlogon.Userinit); userShell=$($Facts.Winlogon.UserShell)" }
    }
    If ($null -ne $Facts.StartupEntries) {
        $Entries = @($Facts.StartupEntries.Items)
        # A script host as the program itself, not as part of a folder name.
        $Launcher = '(^|[\\"\s])(wscript|cscript|mshta|powershell|pwsh)\.exe(["\s]|$)|^\s*(wscript|cscript|mshta|powershell|pwsh)(\s|$)'
        $ScriptFile = '\.(vbs|vbe|js|jse|wsf|wsh|hta|ps1|scr)"?\s*$'
        $Names = @($Entries | Where-Object { [String]$_.Command -match $TempPath -or [String]$_.Command -match $Launcher -or [String]$_.Command -match $ScriptFile } |
            ForEach-Object { [String]$_.Name })
        $Own['H-08'] = @{ Good = ($Names.Count -eq 0); Value = "startupEntries=$($Entries.Count); suspicious=$(Join-IsoNames $Names)" }
    }
    If ($null -ne $Facts.UnsignedProcesses) {
        $Paths = @($Facts.UnsignedProcesses.Paths)
        $Files = @($Paths | ForEach-Object { ([String]$_).Substring(([String]$_).LastIndexOf('\') + 1) })
        # No signature is not proof of malware: only a temporary-folder location decides; the rest is reviewed.
        $ProcessGood = $null
        If ($Paths.Count -eq 0 -and [Int]$Facts.UnsignedProcesses.Checked -gt 0) { $ProcessGood = $true }
        ElseIf (@($Paths | Where-Object { [String]$_ -match $TempPath }).Count -gt 0) { $ProcessGood = $false }
        $Own['H-09'] = @{ Good = $ProcessGood; Value = "checked=$($Facts.UnsignedProcesses.Checked); unsigned=$(Join-IsoNames $Files)" }
    }

    $IsoStatus = @{}
    $IsoValue = @{}
    ForEach ($Result in @($IsoResults)) {
        $IsoStatus[[String]$Result.id] = [String]$Result.status
        $IsoValue[[String]$Result.id] = [String]$Result.value
    }
    ForEach ($Item in @($Catalog.baseline.items)) {
        $Id = [String]$Item.id
        If ([String]$Item.type -eq 'question') { Continue }
        $Sources = @($Item.from | Where-Object { $_ })
        If ($Sources.Count -gt 0) {
            $Statuses = @()
            $Evidence = @()
            ForEach ($Source in $Sources) {
                $Status = $IsoStatus[[String]$Source]
                If (-not $Status) { $Status = 'unknown' }
                $Statuses += $Status
                $Evidence += ([String]$Source + ': ' + [String]$IsoValue[[String]$Source])
            }
            $Combined = 'pass'
            If ($Statuses -contains 'fail') { $Combined = 'fail' } ElseIf ($Statuses -contains 'unknown') { $Combined = 'unknown' }
            $Results += New-IsoResult -Id $Id -Status $Combined -Value ($Evidence -join ' | ')
        } ElseIf ([String]$Item.type -eq 'manual') {
            $Results += New-IsoResult -Id $Id -Status 'unknown' -Value 'manual review'
        } ElseIf ($Own.ContainsKey($Id)) {
            $Results += New-IsoResult -Id $Id -Status (ConvertTo-IsoStatus $Own[$Id].Good) -Value ([String]$Own[$Id].Value)
        } Else {
            $Results += New-IsoResult -Id $Id -Status 'unknown'
        }
    }
    Return $Results
}

Function Get-IsoQuestions {
    # Everything the person answers: the ISO questions, then the checklist items of type 'question'.
    Param ([Parameter(Mandatory = $true)] $Catalog)
    $List = @($Catalog.questions)
    If ($null -ne $Catalog.baseline) {
        ForEach ($Item in @($Catalog.baseline.items)) {
            If ([String]$Item.type -eq 'question') { $List += [PSCustomObject]@{ id = [String]$Item.id; title = [String]$Item.question } }
        }
    }
    Return $List
}

Function Get-IsoCatalogItems {
    # id -> catalog entry for everything a result can refer to (ISO checks, questions, checklist items).
    Param ([Parameter(Mandatory = $true)] $Catalog)
    $Items = @{}
    ForEach ($Item in (@($Catalog.checks) + @($Catalog.questions))) { $Items[[String]$Item.id] = $Item }
    If ($null -ne $Catalog.baseline) {
        ForEach ($Item in @($Catalog.baseline.items)) { $Items[[String]$Item.id] = $Item }
    }
    Return $Items
}

Function Select-IsoShownResults {
    # Results to show the person. A checklist item that only repeats ISO checks ('from') would list the same
    # problem twice, so it is left out here; it is still sent to the server.
    Param ($Results, [Parameter(Mandatory = $true)] $Catalog)
    $Items = Get-IsoCatalogItems -Catalog $Catalog
    Return @($Results | Where-Object {
            $Item = $Items[[String]$_.id]
            ($null -eq $Item) -or (@($Item.from | Where-Object { $_ }).Count -eq 0)
        })
}

Function Get-IsoBaselineScore {
    <#
    .SYNOPSIS
        Security level against the vulnerability checklist: passed weight / (passed + failed weight) x 100.
        Unknown results are excluded. Score is $null when nothing could be evaluated.
        The server recomputes this with the same rule (score_baseline); keep both in sync.
    #>
    Param ([Parameter(Mandatory = $true)] $Results, [Parameter(Mandatory = $true)] $Catalog)
    $Summary = @{ Score = $null; Pass = 0; Fail = 0; Unknown = 0 }
    If ($null -eq $Catalog.baseline) { Return $Summary }
    $Status = @{}
    ForEach ($Result in @($Results)) { $Status[[String]$Result.id] = [String]$Result.status }
    $Earned = 0
    $Possible = 0
    ForEach ($Item in @($Catalog.baseline.items)) {
        $Weight = [Int]$Catalog.baseline.weights.PSObject.Properties[[String]$Item.severity].Value
        Switch ([String]$Status[[String]$Item.id]) {
            'pass' { $Summary.Pass++; $Earned += $Weight; $Possible += $Weight }
            'fail' { $Summary.Fail++; $Possible += $Weight }
            'unknown' { $Summary.Unknown++ }
        }
    }
    If ($Possible -gt 0) { $Summary.Score = [Int][Math]::Round(100.0 * $Earned / $Possible) }
    Return $Summary
}

Function ConvertTo-IsoAnswerResult {
    # Every question is phrased so that "yes" is the secure answer.
    Param ([String] $Id, [ValidateSet('yes', 'no', 'unknown')][String] $Answer)
    $Status = 'unknown'
    If ($Answer -eq 'yes') { $Status = 'pass' } ElseIf ($Answer -eq 'no') { $Status = 'fail' }
    Return (New-IsoResult -Id $Id -Status $Status -Value "answer=$Answer")
}

Function Get-IsoScore {
    <#
    .SYNOPSIS
        Weighted score (high=3, medium=2, low=1) over pass/fail results; unknown results are excluded.
        Results of the vulnerability checklist are scored separately (Get-IsoBaselineScore) and skipped here.
        Grade: risk = any high-severity failure or score below 60; warn = any other failure; good = none.
        The server recomputes this with the same rule; keep both in sync.
    #>
    Param ([Parameter(Mandatory = $true)] $Results, [Parameter(Mandatory = $true)] $Catalog)

    $Severity = @{}
    ForEach ($Item in (@($Catalog.checks) + @($Catalog.questions))) { $Severity[[String]$Item.id] = [String]$Item.severity }
    $Baseline = @{}
    If ($null -ne $Catalog.baseline) { ForEach ($Item in @($Catalog.baseline.items)) { $Baseline[[String]$Item.id] = $true } }
    $Weights = @{ high = 3; medium = 2; low = 1 }
    $Earned = 0; $Possible = 0; $Pass = 0; $Fail = 0; $Unknown = 0; $HighFail = $false
    ForEach ($Result in $Results) {
        If ($Baseline.ContainsKey([String]$Result.id)) { Continue }
        $Level = $Severity[[String]$Result.id]
        If (-not $Weights.ContainsKey([String]$Level)) { $Level = 'medium' }
        Switch ([String]$Result.status) {
            'pass' { $Pass++; $Earned += $Weights[$Level]; $Possible += $Weights[$Level] }
            'fail' { $Fail++; $Possible += $Weights[$Level]; If ($Level -eq 'high') { $HighFail = $true } }
            Default { $Unknown++ }
        }
    }
    $Score = 0
    If ($Possible -gt 0) { $Score = [Int][Math]::Round(100.0 * $Earned / $Possible) }
    $Grade = 'good'
    If ($Possible -eq 0) { $Grade = 'warn' }
    ElseIf ($HighFail -or $Score -lt 60) { $Grade = 'risk' }
    ElseIf ($Fail -gt 0) { $Grade = 'warn' }
    Return @{ Score = $Score; Grade = $Grade; Pass = $Pass; Fail = $Fail; Unknown = $Unknown }
}

Function Get-IsoDeviceInfo {
    Param ([Hashtable] $Facts)

    $DeviceId = ''
    $MachineGuid = Get-IsoRegValue -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid'
    If ($MachineGuid) {
        # Hash so the raw Windows machine GUID never leaves the PC.
        $Sha = [Security.Cryptography.SHA256]::Create()
        Try {
            $Hash = $Sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('iso27001check:' + [String]$MachineGuid))
        } Finally {
            $Sha.Dispose()
        }
        $DeviceId = (-join ($Hash | ForEach-Object { $_.ToString('x2') })).Substring(0, 32)
    } Else {
        $DeviceId = ('host-' + [String]$env:COMPUTERNAME).ToLowerInvariant()
    }

    $Manufacturer = ''; $Model = ''
    Try {
        $System = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $Manufacturer = [String]$System.Manufacturer
        $Model = [String]$System.Model
    } Catch { }

    $Caption = ''; $Version = ''; $Build = 0
    If ($Facts -and $null -ne $Facts.Os) {
        $Caption = $Facts.Os.Caption; $Version = $Facts.Os.Version; $Build = $Facts.Os.Build
    }
    Return [ordered]@{
        deviceId = $DeviceId
        hostname = [String]$env:COMPUTERNAME
        osCaption = $Caption
        osVersion = $Version
        osBuild = $Build
        manufacturer = $Manufacturer
        model = $Model
    }
}

Function Get-IsoInventory {
    <#
    .SYNOPSIS
        Hardware specification and current state of this PC for asset management. Read-only.
        Every part is collected independently; a part that cannot be read is left empty.
    #>
    $Inventory = [ordered]@{
        cpuName = ''; cpuCores = 0; cpuLogical = 0; memoryBytes = [Int64]0
        serialNumber = ''; biosVersion = ''; architecture = [String]$env:PROCESSOR_ARCHITECTURE
        osInstallDate = ''; lastBootTime = ''; domain = ''; partOfDomain = $false; hasBattery = $false
        disks = @(); networkAdapters = @(); gpus = @()
    }
    Try {
        $Processors = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
        If ($Processors.Count -gt 0) {
            $Inventory.cpuName = ([String]$Processors[0].Name).Trim()
            $Inventory.cpuCores = [Int](($Processors | Measure-Object -Property NumberOfCores -Sum).Sum)
            $Inventory.cpuLogical = [Int](($Processors | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)
        }
    } Catch { }
    Try {
        $System = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $Inventory.memoryBytes = [Int64]$System.TotalPhysicalMemory
        $Inventory.domain = [String]$System.Domain
        $Inventory.partOfDomain = [Bool]$System.PartOfDomain
    } Catch { }
    Try {
        $Bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $Inventory.serialNumber = ([String]$Bios.SerialNumber).Trim()
        $Inventory.biosVersion = ([String]$Bios.SMBIOSBIOSVersion).Trim()
    } Catch { }
    Try {
        $Os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        If ($Os.InstallDate -is [DateTime]) { $Inventory.osInstallDate = ([DateTimeOffset]$Os.InstallDate).ToString('o') }
        If ($Os.LastBootUpTime -is [DateTime]) { $Inventory.lastBootTime = ([DateTimeOffset]$Os.LastBootUpTime).ToString('o') }
    } Catch { }
    Try {
        $Disks = @()
        ForEach ($Disk in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
            $Disks += [ordered]@{ name = [String]$Disk.DeviceID; sizeBytes = [Int64]$Disk.Size; freeBytes = [Int64]$Disk.FreeSpace }
        }
        $Inventory.disks = $Disks
    } Catch { }
    Try {
        $Adapters = @()
        ForEach ($Adapter in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
            $Address = @($Adapter.IPAddress | Where-Object { [String]$_ -match '^\d{1,3}(\.\d{1,3}){3}$' }) | Select-Object -First 1
            $Adapters += [ordered]@{ name = [String]$Adapter.Description; mac = [String]$Adapter.MACAddress; ipv4 = [String]$Address }
        }
        $Inventory.networkAdapters = $Adapters
    } Catch { }
    Try {
        $Inventory.gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | ForEach-Object { [String]$_.Name })
    } Catch { }
    Try {
        $Inventory.hasBattery = (@(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop).Count -gt 0)
    } Catch { }
    Return $Inventory
}

Function New-IsoPayload {
    Param (
        [Parameter(Mandatory = $true)] $Results,
        [Parameter(Mandatory = $true)] $Device,
        [Parameter(Mandatory = $true)] $Catalog,
        [String] $EmployeeId = '',
        [String] $Name = '',
        [String] $Department = '',
        $Inventory = $null
    )
    $User = [String]$env:USERNAME
    If ($env:USERDOMAIN) { $User = "$($env:USERDOMAIN)\$User" }
    Return [ordered]@{
        schemaVersion = $script:SchemaVersion
        submissionId = [Guid]::NewGuid().ToString()
        clientVersion = $script:ClientVersion
        catalogVersion = [String]$Catalog.version
        submittedAt = [DateTimeOffset]::Now.ToString('o')
        device = $Device
        person = [ordered]@{ employeeId = $EmployeeId.Trim(); name = $Name.Trim(); department = $Department.Trim(); windowsUser = $User }
        inventory = $Inventory
        results = @($Results)
    }
}

Function ConvertTo-IsoJson {
    Param ([Parameter(Mandatory = $true)] $Payload)
    Return (ConvertTo-Json -InputObject $Payload -Depth 8 -Compress)
}

Function Send-IsoJson {
    <#
    .SYNOPSIS
        Posts one result document to the collection server. Returns @{ Ok; Code; Message }.
        Code: Sent, NotConfigured, InsecureUrl, Rejected (server refused it; do not retry), SendFailed.
    #>
    Param ([Parameter(Mandatory = $true)][String] $Json, [Parameter(Mandatory = $true)] $Config)

    $Url = ([String]$Config.serverUrl).Trim()
    If (-not $Url -or -not [String]$Config.token) { Return @{ Ok = $false; Code = 'NotConfigured'; Message = '' } }
    $IsHttps = $Url -match '^https://'
    If (-not $IsHttps -and -not ($Url -match '^http://' -and $Config.allowInsecureHttp -eq $true)) {
        Return @{ Ok = $false; Code = 'InsecureUrl'; Message = 'serverUrl must start with https://' }
    }
    Try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $Bytes = [Text.Encoding]::UTF8.GetBytes($Json)
        $Endpoint = $Url.TrimEnd('/') + '/api/v1/submissions'
        $Headers = @{ Authorization = 'Bearer ' + [String]$Config.token }
        [Void](Invoke-RestMethod -Uri $Endpoint -Method Post -Body $Bytes -ContentType 'application/json; charset=utf-8' `
            -Headers $Headers -TimeoutSec 30 -ErrorAction Stop)
        Return @{ Ok = $true; Code = 'Sent'; Message = '' }
    } Catch {
        $Code = 'SendFailed'
        $Response = $_.Exception.Response
        If ($null -ne $Response) {
            $Status = 0
            Try { $Status = [Int]$Response.StatusCode } Catch { }
            If ($Status -ge 400 -and $Status -lt 500 -and $Status -ne 408 -and $Status -ne 429) { $Code = 'Rejected' }
        }
        Return @{ Ok = $false; Code = $Code; Message = [String]$_.Exception.Message }
    }
}

Function Get-IsoPendingDirectory {
    $Base = $env:LOCALAPPDATA
    If (-not $Base) { $Base = [IO.Path]::GetTempPath() }
    Return (Join-Path $Base 'Iso27001Check\pending')
}

Function Save-IsoPending {
    Param ([Parameter(Mandatory = $true)][String] $Json, [String] $Directory = (Get-IsoPendingDirectory))
    If (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
        [Void](New-Item -ItemType Directory -Path $Directory -Force)
    }
    $Path = Join-Path $Directory ("result-{0}-{1}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [Guid]::NewGuid().ToString('N').Substring(0, 8))
    [IO.File]::WriteAllText($Path, $Json, (New-Object Text.UTF8Encoding($false)))
    Return $Path
}

Function Send-IsoPending {
    # Re-sends results that could not be delivered earlier. Returns the number delivered.
    Param ([Parameter(Mandatory = $true)] $Config, [String] $Directory = (Get-IsoPendingDirectory))
    $Sent = 0
    If (-not (Test-Path -LiteralPath $Directory -PathType Container)) { Return $Sent }
    ForEach ($File in @(Get-ChildItem -LiteralPath $Directory -Filter 'result-*.json' -File | Sort-Object Name)) {
        $Json = [IO.File]::ReadAllText($File.FullName, [Text.Encoding]::UTF8)
        $Outcome = Send-IsoJson -Json $Json -Config $Config
        If ($Outcome.Ok -or $Outcome.Code -eq 'Rejected') {
            # Delivered, or the server will never accept it: either way stop retrying.
            Remove-Item -LiteralPath $File.FullName -Force -ErrorAction SilentlyContinue
            If ($Outcome.Ok) { $Sent++ }
        } Else {
            Break
        }
    }
    Return $Sent
}

Function Submit-IsoPayload {
    <#
    .SYNOPSIS
        Sends the payload; when delivery fails for a retryable reason the result is queued on disk.
        Returns @{ Ok; Code; Message; PendingPath }. Use -NoQueue when retrying a result that is already queued.
    #>
    Param ([Parameter(Mandatory = $true)] $Payload, [Parameter(Mandatory = $true)] $Config, [Switch] $NoQueue)
    $Json = ConvertTo-IsoJson -Payload $Payload
    $Outcome = Send-IsoJson -Json $Json -Config $Config
    $Outcome.PendingPath = ''
    If ($Outcome.Ok) {
        [Void](Send-IsoPending -Config $Config)
    } ElseIf ($Outcome.Code -eq 'SendFailed' -and -not $NoQueue) {
        Try { $Outcome.PendingPath = Save-IsoPending -Json $Json } Catch { }
    }
    Return $Outcome
}

Function Format-IsoResultText {
    <#
    .SYNOPSIS
        Plain-language result text for the person who ran the check (GUI, console and saved file).
    #>
    Param (
        [Parameter(Mandatory = $true)] $Results,
        [Parameter(Mandatory = $true)] $Catalog,
        [Parameter(Mandatory = $true)] $Strings
    )
    $Items = Get-IsoCatalogItems -Catalog $Catalog
    $Shown = Select-IsoShownResults -Results $Results -Catalog $Catalog
    $NewLine = "`r`n"
    $Builder = New-Object Text.StringBuilder
    $Sections = @(
        @('fail', $Strings.sectionFail, $Strings.statusFail),
        @('unknown', $Strings.sectionUnknown, $Strings.statusUnknown),
        @('pass', $Strings.sectionPass, $Strings.statusPass)
    )
    ForEach ($Section in $Sections) {
        [Void]$Builder.Append([String]$Section[1] + $NewLine)
        $Matching = @($Shown | Where-Object { [String]$_.status -eq $Section[0] })
        If ($Matching.Count -eq 0) { [Void]$Builder.Append('  ' + [String]$Strings.noneText + $NewLine) }
        ForEach ($Result in $Matching) {
            $Item = $Items[[String]$Result.id]
            $Title = [String]$Result.id
            If ($null -ne $Item) { $Title = [String]$Item.title }
            [Void]$Builder.Append('  ' + [String]$Section[2] + ' ' + $Title + $NewLine)
            If ($Section[0] -eq 'fail' -and $null -ne $Item) {
                [Void]$Builder.Append('      ' + [String]$Strings.whyLabel + ': ' + [String]$Item.why + $NewLine)
                [Void]$Builder.Append('      ' + [String]$Strings.fixLabel + ': ' + [String]$Item.fix + $NewLine + $NewLine)
            }
        }
        [Void]$Builder.Append($NewLine)
    }
    Return $Builder.ToString()
}

Function Get-IsoGradeText {
    Param ([String] $Grade, [Parameter(Mandatory = $true)] $Strings)
    Switch ($Grade) {
        'good' { Return @{ Label = [String]$Strings.gradeGood; Body = [String]$Strings.gradeGoodBody } }
        'risk' { Return @{ Label = [String]$Strings.gradeRisk; Body = [String]$Strings.gradeRiskBody } }
        Default { Return @{ Label = [String]$Strings.gradeWarn; Body = [String]$Strings.gradeWarnBody } }
    }
}

Function Get-IsoSendMessage {
    Param ($Outcome, [Parameter(Mandatory = $true)] $Strings)
    If ($Outcome.Ok) { Return [String]$Strings.sendOk }
    If ($Outcome.Code -eq 'NotConfigured') { Return [String]$Strings.sendNotConfigured }
    Return ([String]$Strings.sendFail + ' (' + [String]$Outcome.Code + ')')
}

Export-ModuleMember -Function *-Iso*
