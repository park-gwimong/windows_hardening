#Requires -Version 5.1
<#
.SYNOPSIS
    ISO 27001 basic PC security check for non-technical staff. Read-only; sends the result to the collection server.
.DESCRIPTION
    Default  : a WPF window (employee number, name, a few yes/no questions, then the result with plain-language guidance).
    -Console : the same flow as text prompts, for PCs where the window cannot be shown.
    -Silent  : no questions and no window; automatic checks only. For scheduled or remote deployment by IT staff.
    -SelfTest: for automated testing. Opens the window, answers every question "yes", runs the check, sends the
               result and closes without waiting for a person. Exit code 0 means the whole window flow worked.
    Runs as the signed-in user. Administrator rights are not required and no setting is changed.
    Along with the check result, the PC's specification and state (CPU, memory, disks, serial number, network
    addresses, last boot) are sent for asset management.
.EXAMPLE
    .\Iso27001Check.ps1
.EXAMPLE
    .\Iso27001Check.ps1 -Silent -EmployeeId 'E1024' -Name 'Hong Gildong' -Department 'Sales'
#>
[CmdletBinding()]
Param (
    [Switch] $Console,
    [Switch] $Silent,
    [Switch] $SelfTest,
    [String] $EmployeeId = '',
    [String] $Name = '',
    [String] $Department = '',
    [String] $ConfigPath = ''
)

# This file is intentionally ASCII-only; user-facing text comes from strings.ko.json and checks.json.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Iso27001Check.Core.psm1') -Force

If ($ConfigPath) {
    # .NET file APIs resolve relative paths against the process directory, not the PowerShell location.
    $ConfigPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath)
} Else {
    $ConfigPath = Join-Path $PSScriptRoot 'client-config.json'
}
$script:Catalog = Get-IsoCatalog -BaseDirectory $PSScriptRoot
$script:Strings = Get-IsoStrings -BaseDirectory $PSScriptRoot
$script:Config = Get-IsoClientConfig -Path $ConfigPath
$script:Ui = @{}
$script:State = @{ Run = $null; Queued = $false; Outcome = $null; Errors = @() }

Function Test-IsoEmployeeId {
    # Returns the message to show, or an empty string when the employee number is acceptable.
    Param ([String] $Value)
    If (-not $Value.Trim()) { Return [String]$script:Strings.needEmployeeId }
    If ($Value.Trim() -notmatch '^[A-Za-z0-9_-]{1,32}$') { Return [String]$script:Strings.employeeIdInvalid }
    Return ''
}

Function Invoke-IsoRun {
    Param (
        [Hashtable] $Answers = @{}, [String] $PersonId = '', [String] $PersonName = '', [String] $PersonDepartment = '',
        [ScriptBlock] $Progress
    )

    $Facts = Get-IsoFacts -Progress $Progress
    $Results = @(Test-IsoFacts -Facts $Facts -Params $script:Catalog.params)
    $Results += @(Test-IsoBaselineFacts -Facts $Facts -Catalog $script:Catalog -IsoResults $Results)
    ForEach ($Question in @(Get-IsoQuestions -Catalog $script:Catalog)) {
        $Id = [String]$Question.id
        If ($Answers.ContainsKey($Id)) { $Results += ConvertTo-IsoAnswerResult -Id $Id -Answer $Answers[$Id] }
    }
    $Score = Get-IsoScore -Results $Results -Catalog $script:Catalog
    $Baseline = Get-IsoBaselineScore -Results $Results -Catalog $script:Catalog
    $Device = Get-IsoDeviceInfo -Facts $Facts
    $Inventory = Get-IsoInventory
    $Payload = New-IsoPayload -Results $Results -Device $Device -Catalog $script:Catalog -EmployeeId $PersonId `
        -Name $PersonName -Department $PersonDepartment -Inventory $Inventory
    Return @{ Results = $Results; Score = $Score; Baseline = $Baseline; Payload = $Payload }
}

Function Get-IsoBaselineLine {
    # One line with the security level against the vulnerability checklist; empty when it could not be scored.
    Param ($Run)
    If ($null -eq $Run.Baseline -or $null -eq $Run.Baseline.Score) { Return '' }
    Return "$($script:Strings.baselineScoreLabel): $($Run.Baseline.Score)"
}

Function Get-IsoSummaryText {
    Param ($Run)
    $Grade = Get-IsoGradeText -Grade $Run.Score.Grade -Strings $script:Strings
    $Header = "$($script:Strings.resultHeading): $($Grade.Label)  ($($script:Strings.scoreLabel) $($Run.Score.Score))`r`n$($Grade.Body)`r`n"
    $BaselineLine = Get-IsoBaselineLine -Run $Run
    If ($BaselineLine) { $Header += $BaselineLine + "`r`n" }
    $Header += "`r`n"
    Return ($Header + (Format-IsoResultText -Results $Run.Results -Catalog $script:Catalog -Strings $script:Strings))
}

# ------------------------------------------------------------------------------------------
# Silent mode
# ------------------------------------------------------------------------------------------
If ($Silent) {
    $Problem = Test-IsoEmployeeId -Value $EmployeeId
    If ($Problem) {
        Write-Output 'A valid -EmployeeId is required (letters, digits, - and _, up to 32 characters).'
        Exit 1
    }
    $Run = Invoke-IsoRun -PersonId $EmployeeId -PersonName $Name -PersonDepartment $Department
    $Outcome = Submit-IsoPayload -Payload $Run.Payload -Config $script:Config
    Write-Output ("grade={0} score={1} pass={2} fail={3} unknown={4} baseline={5} send={6}" -f $Run.Score.Grade, $Run.Score.Score,
        $Run.Score.Pass, $Run.Score.Fail, $Run.Score.Unknown, $Run.Baseline.Score, $Outcome.Code)
    If ($Outcome.Ok) { Exit 0 }
    If ($Outcome.Message) { Write-Output ('send error: ' + [String]$Outcome.Message) }
    Exit 2
}

# ------------------------------------------------------------------------------------------
# Console mode
# ------------------------------------------------------------------------------------------
If ($Console) {
    Write-Host ''
    Write-Host ([String]$script:Strings.welcomeHeading)
    Write-Host ([String]$script:Strings.welcomeBody)
    Write-Host ''
    While (Test-IsoEmployeeId -Value $EmployeeId) {
        If ($EmployeeId) { Write-Host (Test-IsoEmployeeId -Value $EmployeeId) }
        $EmployeeId = [String](Read-Host ([String]$script:Strings.employeeIdLabel))
    }
    While (-not $Name.Trim()) { $Name = [String](Read-Host ([String]$script:Strings.nameLabel)) }
    If (-not $Department.Trim()) { $Department = [String](Read-Host ([String]$script:Strings.departmentLabel)) }
    Write-Host ''
    Write-Host ([String]$script:Strings.questionsHeading)
    $Answers = @{}
    ForEach ($Question in @(Get-IsoQuestions -Catalog $script:Catalog)) {
        Write-Host ''
        Write-Host ([String]$Question.title)
        $Choice = ''
        While (@('1', '2', '3') -notcontains $Choice) { $Choice = ([String](Read-Host ([String]$script:Strings.consoleAnswerPrompt))).Trim() }
        $Answers[[String]$Question.id] = @{ '1' = 'yes'; '2' = 'no'; '3' = 'unknown' }[$Choice]
    }
    Write-Host ''
    Write-Host ([String]$script:Strings.runningHeading)
    $Run = Invoke-IsoRun -Answers $Answers -PersonId $EmployeeId -PersonName $Name -PersonDepartment $Department
    Write-Host ''
    Write-Host (Get-IsoSummaryText -Run $Run)
    Write-Host ([String]$script:Strings.sending)
    $Outcome = Submit-IsoPayload -Payload $Run.Payload -Config $script:Config
    Write-Host (Get-IsoSendMessage -Outcome $Outcome -Strings $script:Strings)
    If ($Outcome.Ok) { Exit 0 } Else { Exit 2 }
}

# ------------------------------------------------------------------------------------------
# Window mode (WPF)
# ------------------------------------------------------------------------------------------
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

$script:Colors = @{ Ink = '#1C2430'; Muted = '#5F6B7A'; Good = '#1B7A43'; Warn = '#B26A00'; Risk = '#B3261E' }

Function Get-IsoBrush {
    Param ([String] $Color)
    Return (New-Object Windows.Media.BrushConverter).ConvertFromString($Color)
}

Function New-IsoText {
    Param ([String] $Text, [String] $Color = '', [Switch] $Bold, [Double] $Top = 0, [Double] $Size = 0)
    $Block = New-Object Windows.Controls.TextBlock
    $Block.Text = $Text
    $Block.TextWrapping = [Windows.TextWrapping]::Wrap
    $Block.Margin = New-Object Windows.Thickness(0, $Top, 0, 0)
    If ($Color) { $Block.Foreground = Get-IsoBrush $Color }
    If ($Bold) { $Block.FontWeight = [Windows.FontWeights]::SemiBold }
    If ($Size -gt 0) { $Block.FontSize = $Size }
    Return $Block
}

Function Update-IsoWindow {
    # Lets the window repaint while the check runs on the same thread.
    $script:Ui.Window.Dispatcher.Invoke([Action] { }, [Windows.Threading.DispatcherPriority]::Background)
}

Function Show-IsoPage {
    Param ([String] $PageName)
    ForEach ($Page in @('PageStart', 'PageRunning', 'PageResult')) {
        If ($Page -eq $PageName) {
            $script:Ui[$Page].Visibility = [Windows.Visibility]::Visible
        } Else {
            $script:Ui[$Page].Visibility = [Windows.Visibility]::Collapsed
        }
    }
    Update-IsoWindow
}

Function Show-IsoStartError {
    Param ([String] $Text)
    $script:Ui.StartError.Text = $Text
    $script:Ui.StartError.Visibility = [Windows.Visibility]::Visible
    If ($SelfTest) { $script:State.Errors += $Text }
}

Function Show-IsoMessage {
    Param ([String] $Text)
    If ($SelfTest) {
        # Nobody is there to dismiss a message box; record it for the exit report instead.
        $script:State.Errors += $Text
        Return
    }
    [Void][Windows.MessageBox]::Show($script:Ui.Window, $Text, [String]$script:Strings.appTitle)
}

Function Invoke-IsoGuiAction {
    # Every handler goes through here so an unexpected error is shown instead of silently lost.
    Param ([ScriptBlock] $Action)
    Try {
        & $Action
    } Catch {
        Show-IsoMessage ([String]$script:Strings.fatalError + "`r`n`r`n" + [String]$_.Exception.Message)
    }
}

Function Add-IsoQuestion {
    Param ($Question, [Int] $Number)
    [Void]$script:Ui.QuestionList.Children.Add((New-IsoText -Text ("$Number. " + [String]$Question.title) -Top 16))
    $Row = New-Object Windows.Controls.StackPanel
    $Row.Orientation = [Windows.Controls.Orientation]::Horizontal
    $Row.Margin = New-Object Windows.Thickness(18, 7, 0, 0)
    $Set = @{}
    ForEach ($Choice in @(@('yes', $script:Strings.answerYes), @('no', $script:Strings.answerNo), @('unknown', $script:Strings.answerUnknown))) {
        $Radio = New-Object Windows.Controls.RadioButton
        $Radio.Content = [String]$Choice[1]
        $Radio.GroupName = [String]$Question.id
        [Void]$Row.Children.Add($Radio)
        $Set[$Choice[0]] = $Radio
    }
    [Void]$script:Ui.QuestionList.Children.Add($Row)
    $script:Ui.Radios[[String]$Question.id] = $Set
}

Function Add-IsoResultSection {
    Param ([String] $Heading, [String] $Status, [String] $Color)
    $Items = Get-IsoCatalogItems -Catalog $script:Catalog
    $Matching = @(Select-IsoShownResults -Results $script:State.Run.Results -Catalog $script:Catalog |
        Where-Object { [String]$_.status -eq $Status })
    $List = $script:Ui.ResultList
    [Void]$List.Children.Add((New-IsoText -Text ("$Heading ($($Matching.Count))") -Bold -Top 10 -Size 16))
    If ($Matching.Count -eq 0) {
        [Void]$List.Children.Add((New-IsoText -Text ([String]$script:Strings.noneText) -Color $script:Colors.Muted -Top 6))
        Return
    }
    ForEach ($Result in $Matching) {
        $Item = $Items[[String]$Result.id]
        $Title = [String]$Result.id
        If ($null -ne $Item) { $Title = [String]$Item.title }
        If ($Status -ne 'fail' -or $null -eq $Item) {
            [Void]$List.Children.Add((New-IsoText -Text ('- ' + $Title) -Color $Color -Top 6))
            Continue
        }
        # A failed item gets a card with the reason and what to do about it.
        $Card = New-Object Windows.Controls.Border
        $Card.Background = [Windows.Media.Brushes]::White
        $Card.BorderBrush = Get-IsoBrush $Color
        $Card.BorderThickness = New-Object Windows.Thickness(4, 0, 0, 0)
        $Card.CornerRadius = New-Object Windows.CornerRadius(4)
        $Card.Padding = New-Object Windows.Thickness(16, 12, 16, 14)
        $Card.Margin = New-Object Windows.Thickness(0, 8, 0, 0)
        $Body = New-Object Windows.Controls.StackPanel
        [Void]$Body.Children.Add((New-IsoText -Text $Title -Bold -Size 15))
        [Void]$Body.Children.Add((New-IsoText -Text ([String]$script:Strings.whyLabel + ': ' + [String]$Item.why) -Color $script:Colors.Muted -Top 6))
        [Void]$Body.Children.Add((New-IsoText -Text ([String]$script:Strings.fixLabel + ': ' + [String]$Item.fix) -Top 6))
        $Card.Child = $Body
        [Void]$List.Children.Add($Card)
    }
}

Function Show-IsoResultPage {
    $Run = $script:State.Run
    $Grade = Get-IsoGradeText -Grade $Run.Score.Grade -Strings $script:Strings
    $Color = $script:Colors.Warn
    If ($Run.Score.Grade -eq 'good') { $Color = $script:Colors.Good }
    If ($Run.Score.Grade -eq 'risk') { $Color = $script:Colors.Risk }
    $script:Ui.GradeLabel.Foreground = Get-IsoBrush $Color
    $script:Ui.GradeLabel.Text = "$($script:Strings.resultHeading): $($Grade.Label)   ($($script:Strings.scoreLabel) $($Run.Score.Score))"
    $script:Ui.GradeBody.Text = $Grade.Body
    $BaselineLine = Get-IsoBaselineLine -Run $Run
    If ($BaselineLine) { $script:Ui.GradeBody.Text = $Grade.Body + "`r`n" + $BaselineLine }
    $script:Ui.ResultList.Children.Clear()
    Add-IsoResultSection -Heading ([String]$script:Strings.sectionFail) -Status 'fail' -Color $script:Colors.Risk
    Add-IsoResultSection -Heading ([String]$script:Strings.sectionUnknown) -Status 'unknown' -Color $script:Colors.Muted
    Add-IsoResultSection -Heading ([String]$script:Strings.sectionPass) -Status 'pass' -Color $script:Colors.Good
    Show-IsoPage 'PageResult'
}

Function Invoke-IsoGuiSend {
    # Sends (or re-sends) the current result and updates the status line.
    $script:Ui.StatusLabel.Foreground = Get-IsoBrush $script:Colors.Ink
    $script:Ui.StatusLabel.Text = [String]$script:Strings.sending
    $script:Ui.RetryButton.Visibility = [Windows.Visibility]::Collapsed
    Update-IsoWindow
    $AlreadyQueued = [Bool]$script:State.Queued
    $Outcome = Submit-IsoPayload -Payload $script:State.Run.Payload -Config $script:Config -NoQueue:$AlreadyQueued
    If ($Outcome.PendingPath) { $script:State.Queued = $true }
    $script:State.Outcome = $Outcome
    $script:Ui.StatusLabel.Text = Get-IsoSendMessage -Outcome $Outcome -Strings $script:Strings
    If ($Outcome.Ok) {
        $script:Ui.StatusLabel.Foreground = Get-IsoBrush $script:Colors.Good
    } Else {
        $script:Ui.StatusLabel.Foreground = Get-IsoBrush $script:Colors.Risk
        If ($Outcome.Code -ne 'NotConfigured') { $script:Ui.RetryButton.Visibility = [Windows.Visibility]::Visible }
    }
}

Function Start-IsoGuiCheck {
    $script:Ui.StartError.Visibility = [Windows.Visibility]::Collapsed
    $Problem = Test-IsoEmployeeId -Value $script:Ui.EmployeeIdBox.Text
    If ($Problem) { Show-IsoStartError $Problem; [Void]$script:Ui.EmployeeIdBox.Focus(); Return }
    $PersonName = $script:Ui.NameBox.Text.Trim()
    If (-not $PersonName) { Show-IsoStartError ([String]$script:Strings.needName); [Void]$script:Ui.NameBox.Focus(); Return }
    $Answers = @{}
    ForEach ($Id in @($script:Ui.Radios.Keys)) {
        ForEach ($Key in @('yes', 'no', 'unknown')) {
            If ($script:Ui.Radios[$Id][$Key].IsChecked -eq $true) { $Answers[$Id] = $Key }
        }
    }
    If ($Answers.Count -lt @(Get-IsoQuestions -Catalog $script:Catalog).Count) { Show-IsoStartError ([String]$script:Strings.needAnswers); Return }

    Show-IsoPage 'PageRunning'
    $Progress = {
        Param ($Step, $Total)
        $script:Ui.Progress.Maximum = $Total
        $script:Ui.Progress.Value = [Math]::Min($Step, $Total)
        Update-IsoWindow
    }
    $script:State.Run = Invoke-IsoRun -Answers $Answers -PersonId $script:Ui.EmployeeIdBox.Text -PersonName $PersonName `
        -PersonDepartment $script:Ui.DepartmentBox.Text -Progress $Progress
    Show-IsoResultPage
    Invoke-IsoGuiSend
}

Function Show-IsoWindow {
    $Xaml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'MainWindow.xaml'), [Text.Encoding]::UTF8)
    $Window = [Windows.Markup.XamlReader]::Parse($Xaml)
    $script:Ui.Window = $Window
    ForEach ($ControlName in @('PageStart', 'PageRunning', 'PageResult', 'WelcomeHeading', 'WelcomeBody', 'PersonHeading',
            'EmployeeIdLabel', 'EmployeeIdBox', 'NameLabel', 'NameBox', 'DepartmentLabel', 'DepartmentBox',
            'QuestionsHeading', 'QuestionList', 'StartError', 'StartButton', 'RunningHeading', 'RunningBody', 'Progress',
            'GradeLabel', 'GradeBody', 'ResultList', 'StatusLabel', 'RetryButton', 'SaveButton', 'CloseButton')) {
        $Control = $Window.FindName($ControlName)
        If ($null -eq $Control) { Throw "MainWindow.xaml is missing the element '$ControlName'." }
        $script:Ui[$ControlName] = $Control
    }

    $Window.Title = [String]$script:Strings.appTitle
    $script:Ui.WelcomeHeading.Text = [String]$script:Strings.welcomeHeading
    $script:Ui.WelcomeBody.Text = [String]$script:Strings.welcomeBody
    $script:Ui.PersonHeading.Text = [String]$script:Strings.personHeading
    $script:Ui.EmployeeIdLabel.Text = [String]$script:Strings.employeeIdLabel
    $script:Ui.NameLabel.Text = [String]$script:Strings.nameLabel
    $script:Ui.DepartmentLabel.Text = [String]$script:Strings.departmentLabel
    $script:Ui.QuestionsHeading.Text = [String]$script:Strings.questionsHeading
    $script:Ui.StartButton.Content = [String]$script:Strings.startButton
    $script:Ui.RunningHeading.Text = [String]$script:Strings.runningHeading
    $script:Ui.RunningBody.Text = [String]$script:Strings.runningBody
    $script:Ui.RetryButton.Content = [String]$script:Strings.retryButton
    $script:Ui.SaveButton.Content = [String]$script:Strings.saveButton
    $script:Ui.CloseButton.Content = [String]$script:Strings.closeButton
    $script:Ui.EmployeeIdBox.Text = $EmployeeId
    $script:Ui.NameBox.Text = $Name
    $script:Ui.DepartmentBox.Text = $Department

    $script:Ui.Radios = @{}
    $Number = 0
    ForEach ($Question in @(Get-IsoQuestions -Catalog $script:Catalog)) {
        $Number++
        Add-IsoQuestion -Question $Question -Number $Number
    }

    $script:Ui.StartButton.Add_Click({ Invoke-IsoGuiAction { Start-IsoGuiCheck } })
    $script:Ui.RetryButton.Add_Click({ Invoke-IsoGuiAction { Invoke-IsoGuiSend } })
    $script:Ui.CloseButton.Add_Click({ $script:Ui.Window.Close() })
    $script:Ui.SaveButton.Add_Click({
        Invoke-IsoGuiAction {
            $Dialog = New-Object Microsoft.Win32.SaveFileDialog
            $Dialog.Filter = 'Text (*.txt)|*.txt'
            $Dialog.FileName = 'pc-security-check-' + (Get-Date -Format 'yyyyMMdd') + '.txt'
            If ($Dialog.ShowDialog($script:Ui.Window) -eq $true) {
                # BOM so Notepad on every Windows version shows the Korean text correctly.
                [IO.File]::WriteAllText($Dialog.FileName, (Get-IsoSummaryText -Run $script:State.Run), (New-Object Text.UTF8Encoding($true)))
                Show-IsoMessage ([String]$script:Strings.savedTo + $Dialog.FileName)
            }
        }
    })

    If ($SelfTest) {
        $Window.Add_ContentRendered({
            Invoke-IsoGuiAction {
                If (-not $script:Ui.EmployeeIdBox.Text) { $script:Ui.EmployeeIdBox.Text = 'SELFTEST-1' }
                If (-not $script:Ui.NameBox.Text) { $script:Ui.NameBox.Text = 'SelfTest' }
                ForEach ($Id in @($script:Ui.Radios.Keys)) { $script:Ui.Radios[$Id]['yes'].IsChecked = $true }
                Start-IsoGuiCheck
            }
            $script:Ui.Window.Close()
        })
    }
    [Void]$script:Ui.EmployeeIdBox.Focus()
    [Void]$Window.ShowDialog()
}

If ($SelfTest) {
    Try { Show-IsoWindow } Catch { $script:State.Errors += [String]$_.Exception.Message }
    $Run = $script:State.Run
    $Outcome = $script:State.Outcome
    $Shown = 0
    If ($script:Ui.ContainsKey('ResultList')) { $Shown = $script:Ui.ResultList.Children.Count }
    $Ok = ($null -ne $Run -and $null -ne $Outcome -and $Outcome.Ok -and $script:State.Errors.Count -eq 0 -and $Shown -gt 0)
    If ($null -ne $Run) {
        Write-Output ("selftest grade={0} score={1} pass={2} fail={3} unknown={4} baseline={5} shownElements={6}" -f $Run.Score.Grade,
            $Run.Score.Score, $Run.Score.Pass, $Run.Score.Fail, $Run.Score.Unknown, $Run.Baseline.Score, $Shown)
        ForEach ($Result in $Run.Results) { Write-Output ("  {0,-8} {1,-8} {2}" -f $Result.id, $Result.status, $Result.value) }
        Write-Output ('selftest inventory: ' + (ConvertTo-Json -InputObject $Run.Payload.inventory -Depth 4 -Compress))
    }
    If ($null -ne $Outcome) { Write-Output ("selftest send={0} {1}" -f $Outcome.Code, $Outcome.Message) }
    ForEach ($Message in $script:State.Errors) { Write-Output ('selftest error: ' + $Message) }
    If ($Ok) { Write-Output 'selftest OK'; Exit 0 }
    Write-Output 'selftest FAILED'
    Exit 3
}

Try {
    Show-IsoWindow
} Catch {
    [Void][Windows.MessageBox]::Show([String]$script:Strings.fatalError + "`r`n`r`n" + [String]$_.Exception.Message, [String]$script:Strings.appTitle)
    Exit 1
}
