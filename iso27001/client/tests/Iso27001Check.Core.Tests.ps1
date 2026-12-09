#Requires -Version 5.1

# Run on Windows:  Invoke-Pester .\iso27001\client\tests
# Written in the Pester 3.4 syntax that ships with Windows PowerShell 5.1 (also valid in Pester 4).
# These tests cover the pure evaluation, scoring and payload logic; they do not read system settings.

$ClientRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $ClientRoot 'Iso27001Check.Core.psm1') -Force

$Catalog = Get-IsoCatalog -BaseDirectory $ClientRoot
$Now = [DateTime]'2026-12-06T10:00:00'

Function New-GoodFacts {
    Return @{
        AvProducts = @(@{ Name = 'Defender'; Enabled = $true; UpToDate = $true })
        Defender = @{ RealTime = $true; SignatureAgeDays = 1 }
        FirewallProfiles = @(@{ Name = 'Domain'; Enabled = $true }, @{ Name = 'Private'; Enabled = $true }, @{ Name = 'Public'; Enabled = $true })
        FirewallProducts = @()
        LastUpdateDate = [DateTime]'2026-11-20'
        AutoUpdateDisabled = $false
        Os = @{ Caption = 'Microsoft Windows 11 Pro'; Version = '10.0.26100'; Build = 26100; ProductType = 1 }
        BitLockerProtection = 1
        ScreenSaver = @{ Active = $true; Secure = $true; Timeout = 600 }
        InactivityLimit = 0
        SleepTimeoutAc = 0
        PasswordPolicy = @{ MinLength = 8; LockoutThreshold = 10 }
        IsAdminMember = $false
        GuestEnabled = $false
        AutoLogon = $false
        UacEnabled = $true
        RdpEnabled = $false
        Smb1Enabled = $false
        AutoPlayDisabled = $true
        SecureBoot = $true
    }
}

Function Get-Status {
    Param ($Results, [String] $Id)
    Return [String](@($Results | Where-Object { $_.id -eq $Id })[0].status)
}

Describe 'Test-IsoFacts' {
    It 'returns one result for every automatic check in the catalog' {
        $Results = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
        $Expected = @($Catalog.checks | ForEach-Object { $_.id } | Sort-Object)
        (@($Results | ForEach-Object { $_.id } | Sort-Object) -join ',') | Should Be ($Expected -join ',')
    }

    It 'passes everything on a well-kept PC' {
        $Results = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
        @($Results | Where-Object { $_.status -ne 'pass' }).Count | Should Be 0
    }

    It 'reports unknown, never pass or fail, when nothing could be collected' {
        $Results = @(Test-IsoFacts -Facts @{} -Params $Catalog.params -Now $Now)
        @($Results | Where-Object { $_.status -ne 'unknown' }).Count | Should Be 0
    }

    It 'fails antivirus checks when no product is enabled' {
        $Facts = New-GoodFacts
        $Facts.AvProducts = @(@{ Name = 'X'; Enabled = $false; UpToDate = $true })
        $Facts.Defender = @{ RealTime = $false; SignatureAgeDays = 0 }
        $Results = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        Get-Status $Results 'AV-01' | Should Be 'fail'
        Get-Status $Results 'AV-02' | Should Be 'fail'
    }

    It 'accepts a third-party antivirus while Defender is passive' {
        $Facts = New-GoodFacts
        $Facts.AvProducts = @(@{ Name = 'Vendor AV'; Enabled = $true; UpToDate = $true })
        $Facts.Defender = @{ RealTime = $false; SignatureAgeDays = 90 }
        $Results = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        Get-Status $Results 'AV-01' | Should Be 'pass'
        Get-Status $Results 'AV-02' | Should Be 'pass'
    }

    It 'fails stale antivirus definitions' {
        $Facts = New-GoodFacts
        $Facts.AvProducts = $null
        $Facts.Defender = @{ RealTime = $true; SignatureAgeDays = 30 }
        $Results = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        Get-Status $Results 'AV-01' | Should Be 'pass'
        Get-Status $Results 'AV-02' | Should Be 'fail'
    }

    It 'fails the firewall check when one profile is off and no other firewall is active' {
        $Facts = New-GoodFacts
        $Facts.FirewallProfiles = @(@{ Name = 'Private'; Enabled = $true }, @{ Name = 'Public'; Enabled = $false })
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'FW-01' | Should Be 'fail'
        $Facts.FirewallProducts = @(@{ Name = 'Vendor FW'; Enabled = $true; UpToDate = $true })
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'FW-01' | Should Be 'pass'
    }

    It 'applies the update age and OS build thresholds' {
        $Facts = New-GoodFacts
        $Facts.LastUpdateDate = [DateTime]'2026-09-01'
        $Facts.Os.Build = 19045
        $Results = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        Get-Status $Results 'UPD-01' | Should Be 'fail'
        Get-Status $Results 'OS-01' | Should Be 'fail'
    }

    It 'leaves server editions to the administrator' {
        $Facts = New-GoodFacts
        $Facts.Os.ProductType = 3
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'OS-01' | Should Be 'unknown'
    }

    It 'evaluates drive encryption states' {
        $Facts = New-GoodFacts
        ForEach ($Case in @(@(1, 'pass'), @(3, 'pass'), @(2, 'fail'), @(5, 'fail'), @(0, 'unknown'), @($null, 'unknown'))) {
            $Facts.BitLockerProtection = $Case[0]
            Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'ENC-01' | Should Be $Case[1]
        }
    }

    It 'accepts any one automatic lock mechanism and rejects none' {
        $Facts = New-GoodFacts
        $Facts.ScreenSaver = @{ Active = $true; Secure = $false; Timeout = 600 }
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'LOCK-01' | Should Be 'fail'
        $Facts.SleepTimeoutAc = 600
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'LOCK-01' | Should Be 'pass'
        $Facts.SleepTimeoutAc = 3600
        $Facts.InactivityLimit = 900
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'LOCK-01' | Should Be 'pass'
        $Facts.InactivityLimit = 0
        $Facts.ScreenSaver = @{ Active = $true; Secure = $true; Timeout = 1800 }
        Get-Status @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now) 'LOCK-01' | Should Be 'fail'
    }

    It 'evaluates password policy and risky settings' {
        $Facts = New-GoodFacts
        $Facts.PasswordPolicy = @{ MinLength = 0; LockoutThreshold = 0 }
        $Facts.IsAdminMember = $true
        $Facts.GuestEnabled = $true
        $Facts.AutoLogon = $true
        $Facts.UacEnabled = $false
        $Facts.RdpEnabled = $true
        $Facts.Smb1Enabled = $true
        $Facts.AutoPlayDisabled = $false
        $Facts.SecureBoot = $false
        $Results = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        ForEach ($Id in @('PWD-01', 'PWD-02', 'ACC-01', 'ACC-02', 'ACC-03', 'UAC-01', 'RDP-01', 'SMB-01', 'USB-01', 'BOOT-01')) {
            Get-Status $Results $Id | Should Be 'fail'
        }
    }
}

Describe 'Helpers' {
    It 'decodes Security Center product states' {
        (ConvertFrom-IsoSecurityCenterState -ProductState 397568).Enabled | Should Be $true    # 0x061100
        (ConvertFrom-IsoSecurityCenterState -ProductState 397568).UpToDate | Should Be $true
        (ConvertFrom-IsoSecurityCenterState -ProductState 393472).Enabled | Should Be $false   # 0x060100
        (ConvertFrom-IsoSecurityCenterState -ProductState 397584).UpToDate | Should Be $false  # 0x061110
    }

    It 'reads the AC value from powercfg output regardless of the display language' {
        $Lines = @(
            'Power Setting GUID: 29f6c1db-86da-48c5-9fdb-f2b67b1f44da  (Sleep after)',
            '  Minimum Possible Setting: 0x00000000',
            '  Maximum Possible Setting: 0xffffffff',
            '  Possible Settings increment: 0x00000001',
            '  Current AC Power Setting Index: 0x00000384',
            '  Current DC Power Setting Index: 0x0000012c'
        )
        ConvertFrom-IsoPowerCfgOutput -Lines $Lines | Should Be 900
        ConvertFrom-IsoPowerCfgOutput -Lines @('no values here') | Should Be $null
    }

    It 'maps questionnaire answers so that yes is the secure answer' {
        (ConvertTo-IsoAnswerResult -Id 'Q-01' -Answer 'yes').status | Should Be 'pass'
        (ConvertTo-IsoAnswerResult -Id 'Q-01' -Answer 'no').status | Should Be 'fail'
        (ConvertTo-IsoAnswerResult -Id 'Q-01' -Answer 'unknown').status | Should Be 'unknown'
    }
}

Describe 'Get-IsoScore' {
    # Keep these cases identical to ScoringTests in server/tests/test_server.py.
    It 'grades a clean result as good' {
        $Score = Get-IsoScore -Results @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now) -Catalog $Catalog
        $Score.Score | Should Be 100
        $Score.Grade | Should Be 'good'
    }

    It 'grades any high-severity failure as risk' {
        $Results = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
        ($Results | Where-Object { $_.id -eq 'AV-01' }).status = 'fail'
        (Get-IsoScore -Results $Results -Catalog $Catalog).Grade | Should Be 'risk'
    }

    It 'grades a low-severity failure as warn and excludes unknown results' {
        $Results = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
        ($Results | Where-Object { $_.id -eq 'USB-01' }).status = 'fail'
        ($Results | Where-Object { $_.id -eq 'ENC-01' }).status = 'unknown'
        $Score = Get-IsoScore -Results $Results -Catalog $Catalog
        $Score.Grade | Should Be 'warn'
        $Score.Unknown | Should Be 1
        $Score.Fail | Should Be 1
    }

    It 'weights high 3, medium 2, low 1' {
        $Results = @((New-IsoResult -Id 'AV-01' -Status 'pass'), (New-IsoResult -Id 'AV-02' -Status 'fail'))
        (Get-IsoScore -Results $Results -Catalog $Catalog).Score | Should Be 60
    }

    It 'grades a result with nothing evaluable as warn' {
        (Get-IsoScore -Results @((New-IsoResult -Id 'AV-01' -Status 'unknown')) -Catalog $Catalog).Grade | Should Be 'warn'
    }
}

Describe 'Payload and delivery' {
    $Results = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
    $Device = [ordered]@{ deviceId = 'abcdef0123456789'; hostname = 'PC-01'; osCaption = 'Windows'; osVersion = '10.0'; osBuild = 26100; manufacturer = ''; model = '' }

    It 'builds the document the server expects and keeps Korean text intact' {
        $Korean = [String][Char]0xD64D + [Char]0xAE38 + [Char]0xB3D9
        $Inventory = [ordered]@{
            cpuName = 'Test CPU'; memoryBytes = [Int64]17179869184
            disks = @([ordered]@{ name = 'C:'; sizeBytes = [Int64]512000000000; freeBytes = [Int64]1000 })
            networkAdapters = @(); gpus = @('Test GPU')
        }
        $Payload = New-IsoPayload -Results $Results -Device $Device -Catalog $Catalog -EmployeeId ' E1024 ' -Name " $Korean " `
            -Department 'Sales' -Inventory $Inventory
        $Json = ConvertTo-IsoJson -Payload $Payload
        $Back = $Json | ConvertFrom-Json
        $Back.person.employeeId | Should Be 'E1024'
        $Back.inventory.memoryBytes | Should Be 17179869184
        $Back.inventory.disks[0].name | Should Be 'C:'
        # lists must stay JSON arrays even with one or no element
        $Json.Contains('"disks":[{') | Should Be $true
        $Json.Contains('"networkAdapters":[]') | Should Be $true
        $Json.Contains('"gpus":["Test GPU"]') | Should Be $true
        $Back.schemaVersion | Should Be 1
        $Back.submissionId | Should Match '^[0-9a-f-]{36}$'
        $Back.device.deviceId | Should Be 'abcdef0123456789'
        $Back.person.name | Should Be $Korean
        @($Back.results).Count | Should Be $Results.Count
        $Back.results[0].status | Should Be 'pass'
    }

    It 'refuses to send without configuration or over plain HTTP' {
        (Send-IsoJson -Json '{}' -Config @{ serverUrl = ''; token = '' }).Code | Should Be 'NotConfigured'
        (Send-IsoJson -Json '{}' -Config @{ serverUrl = 'http://example.invalid'; token = 't'; allowInsecureHttp = $false }).Code | Should Be 'InsecureUrl'
    }

    It 'queues an undelivered result on disk' {
        $Directory = Join-Path ([IO.Path]::GetTempPath()) ('isocheck-test-' + [Guid]::NewGuid().ToString('N'))
        Try {
            $Path = Save-IsoPending -Json '{"a":1}' -Directory $Directory
            Test-Path -LiteralPath $Path | Should Be $true
            [IO.File]::ReadAllText($Path) | Should Be '{"a":1}'
        } Finally {
            Remove-Item -LiteralPath $Directory -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'formats a plain-language result for the user' {
        $Strings = Get-IsoStrings -BaseDirectory $ClientRoot
        $Failed = @(Test-IsoFacts -Facts (New-GoodFacts) -Params $Catalog.params -Now $Now)
        ($Failed | Where-Object { $_.id -eq 'FW-01' }).status = 'fail'
        $Text = Format-IsoResultText -Results $Failed -Catalog $Catalog -Strings $Strings
        $Item = $Catalog.checks | Where-Object { $_.id -eq 'FW-01' }
        $Text.Contains([String]$Item.title) | Should Be $true
        $Text.Contains([String]$Item.fix) | Should Be $true
    }
}

# ------------------------------------------------------------------------------------------
# Vulnerability checklist (catalog 'baseline': PC-xx / H-xx)
# ------------------------------------------------------------------------------------------
Function New-GoodBaselineFacts {
    $Facts = New-GoodFacts
    $Facts.PasswordPolicy = @{ MinLength = 8; LockoutThreshold = 10; MaxAgeDays = 42 }
    $Facts.RecoveryConsoleAutoLogon = $false
    $Facts.Shares = @{ Names = @(); Source = 'live' }
    $Facts.RunningServices = @{ Names = @('Dhcp', 'Dnscache', 'Spooler') }
    $Facts.InstalledPrograms = @{ Names = @('Microsoft Office', 'Command Line Tools', 'Hancom Office') }
    $Facts.Volumes = @{ Items = @(@{ Name = 'C:'; FileSystem = 'NTFS' }, @{ Name = 'D:'; FileSystem = 'NTFS' }) }
    $Facts.BootEntryCount = 1
    $Facts.OtherWindowsVolumes = @{ Names = @() }
    $Facts.IeCachePersistent = 0
    $Facts.ActiveXFiles = @{ Names = @() }
    $Facts.RemoteAssistanceEnabled = $false
    $Facts.AppInit = @{ Load = 0; Dlls = @() }
    $Facts.ExeAssociation = @{ Extension = 'exefile'; Command = '"%1" %*'; UserExtension = ''; UserCommand = '' }
    $Facts.Services = @{ Items = @(@{ Name = 'Spooler'; Path = 'C:\Windows\System32\spoolsv.exe' },
            @{ Name = 'Vendor'; Path = '"C:\Program Files\Vendor\svc.exe" -k' }) }
    $Facts.IfeoDebuggers = @{ Names = @() }
    $Facts.Winlogon = @{ Shell = 'explorer.exe'; Userinit = 'C:\Windows\system32\userinit.exe,'; UserShell = '' }
    $Facts.StartupEntries = @{ Items = @(@{ Name = 'SecurityHealth'; Command = '%windir%\system32\SecurityHealthSystray.exe' },
            @{ Name = 'Vendor'; Command = '"C:\Program Files\PowerShell Tools\agent.exe" /start' }) }
    $Facts.UnsignedProcesses = @{ Checked = 12; Paths = @() }
    Return $Facts
}

Function Get-BaselineResults {
    Param ([Hashtable] $Facts)
    $Iso = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
    Return @(Test-IsoBaselineFacts -Facts $Facts -Catalog $Catalog -IsoResults $Iso)
}

Describe 'Test-IsoBaselineFacts' {
    It 'returns one result for every checklist item that is not a question' {
        $Results = Get-BaselineResults (New-GoodBaselineFacts)
        $Expected = @($Catalog.baseline.items | Where-Object { $_.type -ne 'question' } | ForEach-Object { $_.id } | Sort-Object)
        (@($Results | ForEach-Object { $_.id } | Sort-Object) -join ',') | Should Be ($Expected -join ',')
    }

    It 'passes every automatic item on a well-kept PC and leaves manual items for review' {
        $Results = Get-BaselineResults (New-GoodBaselineFacts)
        $Manual = @($Catalog.baseline.items | Where-Object { $_.type -eq 'manual' } | ForEach-Object { $_.id })
        ForEach ($Result in $Results) {
            $Wanted = 'pass'
            If ($Manual -contains $Result.id) { $Wanted = 'unknown' }
            "$($Result.id)=$($Result.status)" | Should Be "$($Result.id)=$Wanted"
        }
    }

    It 'reports unknown, never pass or fail, when nothing could be collected' {
        $Results = @(Test-IsoBaselineFacts -Facts @{} -Catalog $Catalog -IsoResults @())
        $Results.Count | Should BeGreaterThan 20
        @($Results | Where-Object { $_.status -ne 'unknown' }).Count | Should Be 0
    }

    It 'takes derived items from the ISO checks they name' {
        $Facts = New-GoodBaselineFacts
        $Facts.AutoUpdateDisabled = $true                 # UPD-02 fails -> PC-06 fails
        $Facts.AutoPlayDisabled = $false                  # USB-01 fails -> PC-13 fails
        $Facts.Os.ProductType = 3                         # OS-01 unknown -> PC-07 unknown
        $Results = Get-BaselineResults $Facts
        Get-Status $Results 'PC-06' | Should Be 'fail'
        Get-Status $Results 'PC-13' | Should Be 'fail'
        Get-Status $Results 'PC-07' | Should Be 'unknown'
        Get-Status $Results 'PC-11' | Should Be 'pass'
    }

    It 'fails account, service and media settings that break the criteria' {
        $Facts = New-GoodBaselineFacts
        $Facts.PasswordPolicy = @{ MinLength = 0; LockoutThreshold = 0; MaxAgeDays = -1 }
        $Facts.RecoveryConsoleAutoLogon = $true
        $Facts.Shares = @{ Names = @('C$', 'ADMIN$', 'scan'); Source = 'live' }
        $Facts.RunningServices = @{ Names = @('Dhcp', 'remoteregistry') }
        $Facts.InstalledPrograms = @{ Names = @('KakaoTalk', 'qBittorrent 4.6') }
        $Facts.Volumes = @{ Items = @(@{ Name = 'C:'; FileSystem = 'NTFS' }, @{ Name = 'E:'; FileSystem = 'FAT32' }) }
        $Facts.BootEntryCount = 2
        $Facts.IeCachePersistent = -1
        $Facts.ScreenSaver = @{ Active = $true; Secure = $true; Timeout = 900 }
        $Facts.ActiveXFiles = @{ Names = @('old.ocx') }
        $Facts.RemoteAssistanceEnabled = $true
        $Results = Get-BaselineResults $Facts
        ForEach ($Id in @('PC-01', 'PC-02', 'PC-15', 'PC-03', 'PC-04', 'PC-05', 'PC-16', 'PC-17', 'PC-18', 'PC-12', 'PC-14', 'PC-19', 'H-07')) {
            "$Id=$(Get-Status $Results $Id)" | Should Be "$Id=fail"
        }
        (@($Results | Where-Object { $_.id -eq 'PC-03' })[0].value).Contains('scan') | Should Be $true
        (@($Results | Where-Object { $_.id -eq 'PC-01' })[0].value) | Should Be 'maximumPasswordAgeDays=unlimited'
    }

    It 'applies the password age and screen saver limits at the boundary' {
        $Facts = New-GoodBaselineFacts
        $Facts.PasswordPolicy.MaxAgeDays = 90
        $Facts.ScreenSaver = @{ Active = $true; Secure = $true; Timeout = 600 }
        $Results = Get-BaselineResults $Facts
        Get-Status $Results 'PC-01' | Should Be 'pass'
        Get-Status $Results 'PC-12' | Should Be 'pass'
        $Facts.PasswordPolicy.MaxAgeDays = 91
        $Facts.ScreenSaver.Secure = $false
        $Results = Get-BaselineResults $Facts
        Get-Status $Results 'PC-01' | Should Be 'fail'
        Get-Status $Results 'PC-12' | Should Be 'fail'
    }

    It 'decides multi-boot only from the boot configuration, or from a second Windows installation' {
        $Facts = New-GoodBaselineFacts
        $Facts.BootEntryCount = $null
        Get-Status (Get-BaselineResults $Facts) 'PC-17' | Should Be 'unknown'
        $Facts.OtherWindowsVolumes = @{ Names = @('D:') }
        Get-Status (Get-BaselineResults $Facts) 'PC-17' | Should Be 'fail'
    }

    It 'flags tampered startup, logon and execution settings' {
        $Facts = New-GoodBaselineFacts
        $Facts.AppInit = @{ Load = 1; Dlls = @('C:\x.dll') }
        $Facts.Services = @{ Items = @(@{ Name = 'Updater'; Path = 'C:\Users\kim\AppData\Local\Temp\u.exe' }) }
        $Facts.ExeAssociation = @{ Extension = 'exefile'; Command = '"%1" %*'; UserExtension = ''; UserCommand = '"C:\x\run.exe" "%1" %*' }
        $Facts.IfeoDebuggers = @{ Names = @('sethc.exe=cmd.exe') }
        $Facts.Winlogon = @{ Shell = 'explorer.exe, C:\x\bad.exe'; Userinit = 'C:\Windows\system32\userinit.exe,'; UserShell = '' }
        $Facts.StartupEntries = @{ Items = @(@{ Name = 'Good'; Command = '"C:\Program Files\App\app.exe"' },
                @{ Name = 'Loader'; Command = 'wscript.exe "C:\ProgramData\x.vbs"' },
                @{ Name = 'Dropper'; Command = 'C:\Users\kim\AppData\Local\Temp\d.exe' }) }
        $Results = Get-BaselineResults $Facts
        ForEach ($Id in @('H-01', 'H-02', 'H-03', 'H-05', 'H-06', 'H-08')) {
            "$Id=$(Get-Status $Results $Id)" | Should Be "$Id=fail"
        }
        $Startup = [String](@($Results | Where-Object { $_.id -eq 'H-08' })[0].value)
        $Startup.Contains('Loader') | Should Be $true
        $Startup.Contains('Dropper') | Should Be $true
        $Startup.Contains('Good') | Should Be $false
    }

    It 'leaves unsigned processes for review unless they run from a temporary folder' {
        $Facts = New-GoodBaselineFacts
        $Facts.UnsignedProcesses = @{ Checked = 12; Paths = @('C:\Tools\tool.exe') }
        $Results = Get-BaselineResults $Facts
        Get-Status $Results 'H-09' | Should Be 'unknown'
        (@($Results | Where-Object { $_.id -eq 'H-09' })[0].value) | Should Be 'checked=12; unsigned=tool.exe'
        $Facts.UnsignedProcesses = @{ Checked = 12; Paths = @('C:\Users\kim\AppData\Local\Temp\x.exe') }
        Get-Status (Get-BaselineResults $Facts) 'H-09' | Should Be 'fail'
        $Facts.UnsignedProcesses = @{ Checked = 0; Paths = @() }
        Get-Status (Get-BaselineResults $Facts) 'H-09' | Should Be 'unknown'
    }
}

Describe 'Checklist helpers and score' {
    It 'counts boot menu entries from bcdedit output' {
        $One = @('Windows Boot Manager', '--------------------', 'identifier              {bootmgr}',
            'default                 {current}', 'displayorder            {current}', 'timeout                 30')
        ConvertFrom-IsoBcdOutput -Lines $One | Should Be 1
        $Two = @('identifier              {bootmgr}', 'displayorder            {current}',
            '                        {7619dcc9-fafe-11d9-b411-000476eba25f}', 'toolsdisplayorder       {memdiag}')
        ConvertFrom-IsoBcdOutput -Lines $Two | Should Be 2
        ConvertFrom-IsoBcdOutput -Lines @('The boot configuration data store could not be opened.', 'Access is denied.') | Should Be $null
        ConvertFrom-IsoBcdOutput -Lines @() | Should Be $null
    }

    It 'matches program names by listed text only' {
        @(Find-IsoMatches -Names @('KakaoTalk', 'Online Tools', 'NATEON Messenger') -Patterns @('kakaotalk', 'NateOn')).Count | Should Be 2
        @(Find-IsoMatches -Names @('Microsoft Office') -Patterns @('KakaoTalk', '')).Count | Should Be 0
    }

    It 'shortens long evidence lists' {
        Join-IsoNames @() | Should Be 'none'
        Join-IsoNames @('a', 'b') | Should Be 'a, b'
        Join-IsoNames @('a', 'b', 'c') -Limit 2 | Should Be 'a, b (+1 more)'
    }

    It 'adds the answered checklist item to the questions' {
        $Questions = @(Get-IsoQuestions -Catalog $Catalog)
        $Questions.Count | Should Be (@($Catalog.questions).Count + 1)
        $Last = $Questions[$Questions.Count - 1]
        $Last.id | Should Be 'PC-08'
        ([String]$Last.title).Length | Should BeGreaterThan 10
    }

    # Keep these cases identical to BaselineTests in server/tests/test_server.py.
    It 'scores the checklist with weights 10, 8 and 6 and excludes unknown results' {
        $Failed = @('PC-02', 'PC-03', 'PC-18', 'PC-12', 'PC-14')
        $Results = @($Catalog.baseline.items | ForEach-Object {
                $Status = 'pass'
                If ($Failed -contains $_.id) { $Status = 'fail' }
                New-IsoResult -Id $_.id -Status $Status
            })
        $Score = Get-IsoBaselineScore -Results $Results -Catalog $Catalog
        $Score.Score | Should Be 83            # 222 of 268 points, as in the source checklist
        $Score.Fail | Should Be 5
        ($Results | Where-Object { $_.id -eq 'PC-02' }).status = 'unknown'
        $Score = Get-IsoBaselineScore -Results $Results -Catalog $Catalog
        $Score.Score | Should Be 86            # 222 of 258
        $Score.Unknown | Should Be 1
        (Get-IsoBaselineScore -Results @() -Catalog $Catalog).Score | Should Be $null
    }

    It 'keeps checklist results out of the ISO score and derived items out of the shown result' {
        $Facts = New-GoodBaselineFacts
        $Facts.Volumes = @{ Items = @(@{ Name = 'E:'; FileSystem = 'FAT32' }) }
        $Facts.Defender = @{ RealTime = $false; SignatureAgeDays = 0 }
        $Facts.AvProducts = @(@{ Name = 'X'; Enabled = $false; UpToDate = $true })
        $Iso = @(Test-IsoFacts -Facts $Facts -Params $Catalog.params -Now $Now)
        $All = $Iso + @(Test-IsoBaselineFacts -Facts $Facts -Catalog $Catalog -IsoResults $Iso)
        (Get-IsoScore -Results $All -Catalog $Catalog).Fail | Should Be (Get-IsoScore -Results $Iso -Catalog $Catalog).Fail
        $Shown = @(Select-IsoShownResults -Results $All -Catalog $Catalog | ForEach-Object { $_.id })
        ($Shown -contains 'PC-16') | Should Be $true
        ($Shown -contains 'AV-01') | Should Be $true
        ($Shown -contains 'PC-10') | Should Be $false
        $Text = Format-IsoResultText -Results $All -Catalog $Catalog -Strings (Get-IsoStrings -BaseDirectory $ClientRoot)
        $Item = $Catalog.baseline.items | Where-Object { $_.id -eq 'PC-16' }
        $Text.Contains([String]$Item.fix) | Should Be $true
    }
}
