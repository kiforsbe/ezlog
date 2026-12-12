# Run from Windows PowerShell 5.1 in an interactive Windows session.
[CmdletBinding()]
param(
    [string] $DotNet = 'dotnet.exe',
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [switch] $Live,
    [switch] $SaveArchive
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$repo = Split-Path -Parent $PSScriptRoot
$app = Join-Path $repo "src/Ezlog.App/bin/$Configuration/net10.0-windows10.0.26100.0/win-x64/Ezlog.App.exe"
if (!(Test-Path -LiteralPath $app -PathType Leaf)) {
    throw "Build the $Configuration configuration before running the native UI smoke test."
}

function Wait-For($description, [scriptblock] $find) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $process.Refresh()
        if ($process.HasExited) { throw "ezlog exited with code $($process.ExitCode) while waiting for $description." }
        try {
            $item = & $find
            if ($null -ne $item) { return $item }
        }
        catch [System.Windows.Automation.ElementNotAvailableException] {
            # A native list can recycle the element during a layout pass.
        }
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt 15)
    throw "Timed out waiting for $description."
}

function Find-Control([string] $name, [switch] $Regex) {
    if (!$Regex) {
        $condition = [System.Windows.Automation.PropertyCondition]::new(
            [System.Windows.Automation.AutomationElement]::NameProperty, $name)
        return $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
    }

    foreach ($item in $window.FindAll([System.Windows.Automation.TreeScope]::Descendants,
        [System.Windows.Automation.Condition]::TrueCondition)) {
        if ($item.Current.Name -match $name) { return $item }
    }
}

function Find-ControlById([string] $id) {
    $condition = [System.Windows.Automation.PropertyCondition]::new(
        [System.Windows.Automation.AutomationElement]::AutomationIdProperty, $id)
    return $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
}

function Select-Control($element) {
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    for ($i = 0; $null -ne $element -and $i -lt 6; $i++) {
        $pattern = $null
        if ($element.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref] $pattern)) {
            $pattern.Select()
            return
        }
        if ($element.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref] $pattern)) {
            $pattern.Invoke()
            return
        }
        $element = $walker.GetParent($element)
    }
    throw 'The target exposes neither Select nor Invoke through UI Automation.'
}

function Set-EventFilter([string] $filter, [string[]] $choices = @(), [switch] $All) {
    $action = if ($All) { 'Select all' } else { 'Clear all' }
    Select-Control (Wait-For "$action in $filter" {
        $actionButton = Find-Control $action
        if ($actionButton) { return $actionButton }
        $picker = Find-Control $filter
        if ($picker -and $picker.Current.IsEnabled) {
            $expand = $picker.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
            if ($expand.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Collapsed) {
                $picker.SetFocus()
                $expand.Expand()
            }
        }
    })
    foreach ($choice in $choices) {
        $check = Wait-For "the $choice checkbox" {
            $condition = [System.Windows.Automation.AndCondition]::new(
                [System.Windows.Automation.PropertyCondition]::new(
                    [System.Windows.Automation.AutomationElement]::NameProperty, $choice),
                [System.Windows.Automation.PropertyCondition]::new(
                    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                    [System.Windows.Automation.ControlType]::CheckBox))
            $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
        }
        $check.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
    }
    Select-Control (Wait-For "Done in $filter" { Find-Control 'Done' })
    $null = Wait-For "the $filter flyout to close" { if (!(Find-Control 'Done')) { $true } }
}

function Test-DiagnosticArchive([string] $expectedKind, [int] $expectedCount, [string] $channel, [int] $expectedId) {
    $null = Wait-For 'the archive export dialog' {
        $preview = Find-Control 'Export diagnostic prompt'
        if ($preview) { return $preview }
        $export = Find-Control 'Export analysis prompt'
        if ($export) { Select-Control $export }
    }
    Select-Control (Wait-For 'choose archive filename' { Find-Control '^Choose file' -Regex })
    $fileDialog = Wait-For 'Windows Save As dialog' { Find-Control 'Save As' }
    $nameBox = Wait-For 'archive filename edit field' {
        $hostCondition = [System.Windows.Automation.PropertyCondition]::new(
            [System.Windows.Automation.AutomationElement]::AutomationIdProperty, 'FileNameControlHost')
        $nameHost = $fileDialog.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $hostCondition)
        $nameCondition = [System.Windows.Automation.PropertyCondition]::new(
            [System.Windows.Automation.AutomationElement]::AutomationIdProperty, '1001')
        if ($nameHost) { $nameHost.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $nameCondition) }
    }
    $archivePath = Join-Path ([System.IO.Path]::GetTempPath()) ('ezlog-verified-' + [guid]::NewGuid().ToString('N') + '.zip')
    try {
        if (!('EzlogPickerSmoke' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EzlogPickerSmoke {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageTimeout(IntPtr window, uint message, IntPtr wParam, string lParam,
        uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
}
'@
        }
        $result = [IntPtr]::Zero
        $handle = [IntPtr] $nameBox.Current.NativeWindowHandle
        if ($handle -eq [IntPtr]::Zero -or
                [EzlogPickerSmoke]::SendMessageTimeout($handle, 0x000C, [IntPtr]::Zero, $archivePath, 2, 2000, [ref] $result) -eq [IntPtr]::Zero -or
                $result -eq [IntPtr]::Zero) {
            throw 'The Windows save dialog filename could not be set.'
        }
        $dialogHandle = [IntPtr] $fileDialog.Current.NativeWindowHandle
        if ($dialogHandle -eq [IntPtr]::Zero -or
                ![EzlogPickerSmoke]::PostMessage($dialogHandle, 0x0111, [IntPtr] 1, [IntPtr]::Zero)) {
            throw 'The Windows save dialog could not submit the archive path.'
        }
        $null = Wait-For 'archive written by the app' { if (Test-Path -LiteralPath $archivePath) { Get-Item -LiteralPath $archivePath } }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
        try {
            $reader = [System.IO.StreamReader]::new($zip.GetEntry('manifest.json').Open())
            try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($manifest.selected.Count -ne $expectedCount -or ($manifest.selected | Where-Object kind -ne $expectedKind)) {
                throw "Expected the ZIP to contain $expectedCount selected $expectedKind incidents."
            }
            $promptEntry = $zip.GetEntry('prompt.md')
            $reference = $manifest.selected[0].evidence[0]
            $source = $manifest.logs | Where-Object channel -eq $channel | Select-Object -First 1
            $reader = [System.IO.StreamReader]::new($zip.GetEntry($source.path).Open())
            try { $records = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            $reader = [System.IO.StreamReader]::new($promptEntry.Open())
            try { $prompt = $reader.ReadToEnd() } finally { $reader.Dispose() }
            if (!$prompt.Contains('manifest.json') -or !($records | Where-Object { $_.reference -eq $reference -and $_.id -eq $expectedId })) {
                throw 'The extracted prompt or cited original Windows record is missing.'
            }
        }
        finally { $zip.Dispose() }
        Select-Control (Wait-For 'the saved archive confirmation' { Find-ControlById 'CloseButton' })
        $null = Wait-For 'the saved archive confirmation to close' { if (!(Find-Control 'Diagnostic export saved')) { $true } }
        Write-Output "Native ZIP verification passed for $expectedCount selected $expectedKind incident(s) and the cited Windows record."
    }
    finally { if (Test-Path -LiteralPath $archivePath) { Remove-Item -LiteralPath $archivePath } }
}

$hostPath = (Get-Command $DotNet -CommandType Application).Source
$env:DOTNET_ROOT = Split-Path -Parent $hostPath
$env:DOTNET_ROOT_X64 = $env:DOTNET_ROOT
$launch = @{
    FilePath = $app
    WorkingDirectory = Split-Path -Parent $app
    PassThru = $true
    WindowStyle = 'Hidden'
}
if (!$Live) { $launch.ArgumentList = '--demo' }
$process = Start-Process @launch
try {
    $window = Wait-For 'the ezlog window' {
        if ($process.MainWindowHandle -ne 0) {
            [System.Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
        }
    }

    if ($Live) {
        $null = Wait-For 'the real event history result' {
            Find-Control '^(\d+ events?|No recorded events in this view)$' -Regex
        }
        Write-Output 'Native live-history smoke passed.'
        return
    }

    $diskTitle = 'Windows retried an operation on Disk 2'
    $diskRow = '^.+, ' + [regex]::Escape($diskTitle) + ', An operation on Disk 2[^\r\n]*, Warning$'
    Set-EventFilter 'Event severity' @('Information')
    $null = Wait-For 'the graphics report with the repeat note below its headline' {
        Find-Control '(?s)^.+, Windows captured a graphics diagnostic .*Same report logged once before, Information$' -Regex
    }
    if (Find-Control $diskTitle) { throw 'A warning was visible while filtering to Information.' }
    Set-EventFilter 'Event severity' @('Information','Warning')
    Set-EventFilter 'Event topics' @('Storage','Display')
    $null = Wait-For 'the disk group matching Storage and Warning' { Find-Control "Expand 3 events: $diskTitle" }
    $null = Wait-For 'the report matching Display and Information' { Find-Control 'Same report logged once before' }
    if (Find-Control 'Photo Editor closed unexpectedly') { throw 'A crash was visible under the combined filters.' }
    Select-Control (Wait-For 'Statistics with the active filters' { Find-Control 'Statistics' })
    $null = Wait-For 'the filtered storage count' { Find-Control '^Storage activity, 3 events' -Regex }
    $null = Wait-For 'the filtered display count with separate report entries' { Find-Control '^Display, 3 events' -Regex }
    if (Find-Control 'Memory,.*events' -Regex) { throw 'Statistics included a topic outside the selection.' }
    Select-Control (Wait-For 'Timeline with the retained filters' { Find-Control 'Timeline' })
    Set-EventFilter 'Event topics' -All
    Set-EventFilter 'Event severity' -All
    $expand = Wait-For 'the collapsed disk retry group' { Find-Control "Expand 3 events: $diskTitle" }
    $null = Wait-For 'the affected disk and explanation in the timeline row' {
        Find-Control 'Disk 2.*first attempt' -Regex
    }
    Select-Control $expand
    $null = Wait-For 'the expanded disk retry group' { Find-Control "Collapse 3 events: $diskTitle" }
    Select-Control (Wait-For 'an individual disk retry' {
        Find-Control $diskRow -Regex
    })
    $null = Wait-For 'the identified disk in event details' { Find-Control $diskTitle }
    $null = Wait-For 'warning severity in disk event details' { Find-Control 'Warning' }
    $null = Wait-For 'the plain-language explanation in the event details' {
        Find-Control '^An operation on Disk 2 did not complete on the first attempt' -Regex
    }
    $null = Wait-For 'the individual disk event source' { Find-Control 'disk.*153' -Regex }
    $null = Wait-For 'one-click analysis from Timeline' { Find-Control '^Analyze with (ChatGPT|OpenAI)$' -Regex }
    Select-Control (Wait-For 'Settings navigation' { Find-Control 'Settings' })
    $null = Wait-For 'the OpenAI Settings page' { Find-Control 'OpenAI analysis' }
    $null = Wait-For 'the reasoning effort selector' { Find-Control 'Reasoning effort' }
    $null = Wait-For 'the save settings action' { Find-Control 'Save analysis settings' }
    Select-Control (Wait-For 'the enabled title-bar Back button' {
        $back = Find-ControlById 'PART_BackButton'
        if ($back -and $back.Current.IsEnabled) { $back }
    })
    $null = Wait-For 'the selected disk event restored after Back' { Find-Control 'disk.*153' -Regex }
    $null = Wait-For 'the incident export preview' {
        $preview = Find-Control '^1 selected incident \u00B7 \d+ evidence records?$' -Regex
        if ($preview) { return $preview }
        $export = Find-Control 'Export analysis prompt'
        if ($export -and !(Find-Control 'Export diagnostic prompt')) { Select-Control $export }
    }
    Select-Control (Find-Control 'Cancel')
    Select-Control (Find-Control "Collapse 3 events: $diskTitle")
    $null = Wait-For 'the disk retry group collapsed again' { Find-Control "Expand 3 events: $diskTitle" }
    if (Find-Control $diskRow -Regex) {
        throw 'Individual disk retries should be hidden when the group is collapsed.'
    }

    $null = Wait-For 'a synthetic crash on Timeline' { Find-Control 'Photo Editor closed unexpectedly' }
    $picker = Wait-For 'the date range picker' { Find-Control 'Date range' }
    $picker.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
    Select-Control (Wait-For 'the seven-day range' { Find-Control 'Last 7 days' })
    Select-Control (Wait-For 'Statistics navigation' { Find-Control 'Statistics' })
    Select-Control (Wait-For 'the apps disclosure' { Find-Control '^Expand App(s| crashes)$' -Regex })
    Select-Control (Wait-For 'the Photo Editor contributor' { Find-Control '^Photo Editor(,.*)?$' -Regex })
    $null = Wait-For 'the seven-crash synthesis' { Find-Control '^7 (crashes|events|occurrences).*' -Regex }
    $null = Wait-For 'one-click analysis from Statistics' { Find-Control '^Analyze with (ChatGPT|OpenAI)$' -Regex }
    Select-Control (Wait-For 'analysis options' { Find-Control 'Analysis options' })
    Select-Control (Wait-For 'preview shared evidence' { Find-Control 'Preview shared evidence' })
    $null = Wait-For 'the review for the selected series' { Find-Control '^7 selected incidents \u00B7 \d+ evidence records? to share$' -Regex }
    Select-Control (Wait-For 'close sharing review' { Find-ControlById 'CloseButton' })
    $null = Wait-For 'sharing review to close' { if (!(Find-Control 'Review shared evidence')) { $true } }
    $null = Wait-For 'the series export preview' {
        $preview = Find-Control '^7 selected incidents \u00B7 \d+ evidence records?$' -Regex
        if ($preview) { return $preview }
        $export = Find-Control 'Export analysis prompt'
        if ($export -and !(Find-Control 'Export diagnostic prompt')) { Select-Control $export }
    }
    Select-Control (Find-Control 'Cancel')
    $null = Wait-For 'the nearby graphics recovery' { Find-Control 'Graphics driver recovery' -Regex }
    if ($SaveArchive) { Test-DiagnosticArchive 'App crash' 7 'Application' 1000 }
    Select-Control (Wait-For 'the Timeline drill-down action' { Find-Control 'Open in Timeline' })
    $null = Wait-For 'the Photo Editor filter on Timeline' { Find-Control 'Photo Editor.*\u00D7' -Regex }
    $null = Wait-For 'the seven filtered events' { Find-Control '7 events' }
    Select-Control (Wait-For 'a filtered Photo Editor incident' {
        Find-Control '^.+, Photo Editor closed unexpectedly, Faulting module: render.dll' -Regex
    })
    $null = Wait-For 'the original application error' { Find-Control 'Application Error.*1000' -Regex }
    $null = Wait-For 'the exception displayed outside the original record' {
        Find-Control 'Exception code: 0xC0000005' -Regex
    }
    $null = Wait-For 'automatically detected symptoms in Timeline' { Find-Control 'Symptoms Windows recorded' }
    $null = Wait-For 'the recorded failure section in Timeline' { Find-Control 'What Windows established' }
    $null = Wait-For 'the crash mechanism in Timeline' { Find-Control 'Invalid memory access' }
    Select-Control (Wait-For 'Back from the Timeline drill-down' { Find-ControlById 'PART_BackButton' })
    $null = Wait-For 'the retained synthesis selection' { Find-Control '^7 (events|crashes) across ' -Regex }
    $null = Wait-For 'the recorded crash mechanism in Statistics' { Find-Control 'Invalid memory access' }
    $null = Wait-For 'the recurring fault in Statistics' { Find-Control 'Recurring fault in render.dll' }
    $null = Wait-For 'evidence strength in the ranked causes' { Find-Control 'Limited evidence' }
    $null = Wait-For 'the cause section in Statistics' { Find-Control 'Possible root causes' }
    $null = Wait-For 'explicit uncertainty for timing-only evidence' {
        Find-Control 'Root cause uncertain. These are the best leads in the available records.'
    }

    Select-Control (Wait-For 'storage statistics' { Find-Control '^Storage activity, 3 events' -Regex })
    $burst = Wait-For 'the three matching events grouped in Statistics' { Find-Control '3 events in 1 short burst' }
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    do {
        $pattern = $null
        if ($burst.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref] $pattern)) {
            $pattern.Expand()
            break
        }
        $burst = $walker.GetParent($burst)
    } while ($null -ne $burst)
    $diskBurst = '^' + [regex]::Escape($diskTitle) + ', Warning, 3 events \u00B7 '
    Select-Control (Wait-For 'the link to the exact disk retries' { Find-Control $diskBurst -Regex })
    $null = Wait-For 'the exact three events in Timeline' { Find-Control '3 events' }
    $null = Wait-For 'the disk group in the filtered Timeline' { Find-Control "Expand 3 events: $diskTitle" }

    if ($SaveArchive) {
        Select-Control (Wait-For 'clear the Timeline filter' { Find-Control ('^' + [regex]::Escape($diskTitle) + ' .*\u00D7') -Regex })
        Select-Control (Wait-For 'a graphics recovery incident' { Find-Control '^.+, Windows recovered the graphics driver,' -Regex })
        Test-DiagnosticArchive 'Graphics driver recovery' 1 'System' 4101
    }
    Write-Output 'Native UI smoke passed: at-a-glance Timeline, event details, grouped Statistics and filtered drill-down.'
}
finally {
    $process.Refresh()
    if (!$process.HasExited) {
        $null = $process.CloseMainWindow()
        if (!$process.WaitForExit(3000)) { Stop-Process -Id $process.Id }
    }
    $process.Dispose()
}
