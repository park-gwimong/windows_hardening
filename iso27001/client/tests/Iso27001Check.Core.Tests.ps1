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
