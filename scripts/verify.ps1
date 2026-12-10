[CmdletBinding()]
param(
    [string] $DotNet = 'dotnet',
    [switch] $CheckPackages
)

$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

function Invoke-DotNet {
    & $DotNet @args
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet $($args -join ' ') exited with $LASTEXITCODE."
    }
}

Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    Invoke-DotNet restore Ezlog.slnx --locked-mode
    Invoke-DotNet build Ezlog.slnx -c Release --no-restore
    Invoke-DotNet run --project tests/Ezlog.Core.Tests -c Release --no-build
    Invoke-DotNet run --project tests/Ezlog.Windows.Tests -c Release --no-build

    if ($CheckPackages) {
        foreach ($check in '--outdated', '--deprecated', '--vulnerable') {
            Invoke-DotNet list Ezlog.slnx package $check --include-transitive --format json
        }
    }
}
finally {
    Pop-Location
}
