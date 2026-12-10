[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Debug',
    [string] $DotNet = $env:EZLOG_DOTNET,
    [switch] $WriteDebugEnvironment,
    [switch] $Run,
    [switch] $Demo
)

$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repo = Split-Path -Parent $PSScriptRoot

Push-Location $repo
try {
    if (!$DotNet) {
        $dotnetOnPath = Get-Command dotnet.exe -CommandType Application -ErrorAction SilentlyContinue
        if ($dotnetOnPath) {
            try {
                $null = & $dotnetOnPath.Source --version 2>$null
                if ($LASTEXITCODE -eq 0) { $DotNet = $dotnetOnPath.Source }
            }
            catch {
                # Windows PowerShell can throw when this host cannot resolve global.json.
            }
        }
    }

    if (!$DotNet) {
        $sdkVersion = (Get-Content -LiteralPath 'global.json' -Raw | ConvertFrom-Json).sdk.version
        $localToolchain = Join-Path $env:USERPROFILE ".codex/toolchains/dotnet-$sdkVersion/dotnet.exe"
        if (Test-Path -LiteralPath $localToolchain -PathType Leaf) { $DotNet = $localToolchain }
    }

    if (!$DotNet) {
        throw 'Install the SDK from global.json, or set EZLOG_DOTNET to the full path of a compatible dotnet.exe.'
    }

    $hostPath = (Get-Command $DotNet -CommandType Application).Source
    $runtimeRoot = Split-Path -Parent $hostPath
    $env:DOTNET_ROOT = $runtimeRoot
    $env:DOTNET_ROOT_X64 = $runtimeRoot
    $project = 'src/Ezlog.App/Ezlog.App.csproj'

    & $hostPath build $project -c $Configuration -p:RestoreLockedMode=true
    if ($LASTEXITCODE -ne 0) { throw "ezlog build exited with $LASTEXITCODE." }

    if ($WriteDebugEnvironment) {
        $environmentPath = Join-Path $repo '.vscode/ezlog-debug.env'
        [IO.File]::WriteAllLines($environmentPath, @("DOTNET_ROOT=$runtimeRoot", "DOTNET_ROOT_X64=$runtimeRoot"),
            [Text.UTF8Encoding]::new($false))
    }

    if ($Run) {
        $appArguments = if ($Demo) { @('--', '--demo') } else { @() }
        & $hostPath run --project $project -c $Configuration --no-build @appArguments
        if ($LASTEXITCODE -ne 0) { throw "ezlog exited with $LASTEXITCODE." }
    }
}
finally {
    Pop-Location
}
