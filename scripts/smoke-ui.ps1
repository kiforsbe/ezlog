# Run from Windows PowerShell 5.1 in an interactive Windows session.
[CmdletBinding()]
param(
    [string] $DotNet = 'dotnet.exe',
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [switch] $Live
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

    $diskTitle = "Disk operation retried $([char]0xB7) Disk 2"
    $diskRow = '^.+, ' + [regex]::Escape($diskTitle) + ', An operation on Disk 2'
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
    $null = Wait-For 'the plain-language explanation in the event details' {
        Find-Control '^An operation on Disk 2 did not complete on the first attempt' -Regex
    }
    $null = Wait-For 'the individual disk event source' { Find-Control 'disk.*153' -Regex }
    Select-Control (Wait-For 'incident prompt export' { Find-Control 'Export analysis prompt' })
    $null = Wait-For 'the incident export preview' { Find-Control '^1 selected incident \u00B7 \d+ evidence records?$' -Regex }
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
    Select-Control (Wait-For 'series prompt export' { Find-Control 'Export analysis prompt' })
    $null = Wait-For 'the series export preview' { Find-Control '^7 selected incidents \u00B7 \d+ evidence records?$' -Regex }
    Select-Control (Find-Control 'Cancel')
    $null = Wait-For 'the nearby graphics recovery' { Find-Control 'Graphics driver recovery' -Regex }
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
    $null = Wait-For 'the most-supported cause in Timeline' { Find-Control 'Invalid memory access' }
    Select-Control (Wait-For 'Statistics navigation on return' { Find-Control 'Statistics' })
    $null = Wait-For 'the retained synthesis selection' { Find-Control '^7 (events|crashes) across ' -Regex }
    $null = Wait-For 'the recorded crash mechanism in Statistics' { Find-Control 'Invalid memory access' }
    $null = Wait-For 'the recurring fault in Statistics' { Find-Control 'Recurring fault in render.dll' }

    Select-Control (Wait-For 'storage statistics' { Find-Control '^Storage warnings, 3 events' -Regex })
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
    $diskBurst = '^' + [regex]::Escape($diskTitle) + ' \u00D73 \u00B7 '
    Select-Control (Wait-For 'the link to the exact disk retries' { Find-Control $diskBurst -Regex })
    $null = Wait-For 'the exact three events in Timeline' { Find-Control '3 events' }
    $null = Wait-For 'the disk group in the filtered Timeline' { Find-Control "Expand 3 events: $diskTitle" }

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
