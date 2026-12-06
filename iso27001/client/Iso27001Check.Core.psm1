#Requires -Version 5.1

# ISO 27001 basic endpoint check - core logic (collect, evaluate, score, send).
# Read-only: nothing in this module changes a system setting.
# This file is intentionally ASCII-only so Windows PowerShell 5.1 reads it the same
# with or without a BOM. All user-facing (Korean) text lives in the JSON files.

$script:ClientVersion = '1.1.0'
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
    Return @{
        MinLength = [Int]$Password.MinimumPasswordLength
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
        Grade: risk = any high-severity failure or score below 60; warn = any other failure; good = none.
        The server recomputes this with the same rule; keep both in sync.
    #>
    Param ([Parameter(Mandatory = $true)] $Results, [Parameter(Mandatory = $true)] $Catalog)

    $Severity = @{}
    ForEach ($Item in (@($Catalog.checks) + @($Catalog.questions))) { $Severity[[String]$Item.id] = [String]$Item.severity }
    $Weights = @{ high = 3; medium = 2; low = 1 }
    $Earned = 0; $Possible = 0; $Pass = 0; $Fail = 0; $Unknown = 0; $HighFail = $false
    ForEach ($Result in $Results) {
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
    $Items = @{}
    ForEach ($Item in (@($Catalog.checks) + @($Catalog.questions))) { $Items[[String]$Item.id] = $Item }
    $NewLine = "`r`n"
    $Builder = New-Object Text.StringBuilder
    $Sections = @(
        @('fail', $Strings.sectionFail, $Strings.statusFail),
        @('unknown', $Strings.sectionUnknown, $Strings.statusUnknown),
        @('pass', $Strings.sectionPass, $Strings.statusPass)
    )
    ForEach ($Section in $Sections) {
        [Void]$Builder.Append([String]$Section[1] + $NewLine)
        $Matching = @($Results | Where-Object { [String]$_.status -eq $Section[0] })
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
