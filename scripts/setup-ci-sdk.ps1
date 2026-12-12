# Download the pinned SDK from Microsoft's release metadata when the runner lacks it.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$required = (Get-Content -LiteralPath (Join-Path $root 'global.json') -Raw | ConvertFrom-Json).sdk.version
if (Get-Command dotnet.exe -CommandType Application -ErrorAction SilentlyContinue) {
    $installed = & dotnet.exe --list-sdks
    if ($LASTEXITCODE -eq 0 -and $installed -match ('^' + [regex]::Escape($required) + ' ')) {
        return
    }
}

$version = [version]$required
$channel = "$($version.Major).$($version.Minor)"
$releases = Invoke-RestMethod "https://builds.dotnet.microsoft.com/dotnet/release-metadata/$channel/releases.json"
$sdk = $releases.releases.sdks | Where-Object version -EQ $required | Select-Object -First 1
$file = $sdk.files | Where-Object { $_.rid -eq 'win-x64' -and $_.name -eq 'dotnet-sdk-win-x64.zip' } |
    Select-Object -First 1
if (!$file -or $file.hash -notmatch '^[a-fA-F0-9]{128}$' -or
    $file.url -notlike 'https://builds.dotnet.microsoft.com/dotnet/Sdk/*') {
    throw "Microsoft's release metadata has no verified Windows x64 archive for .NET SDK $required."
}

$archive = Join-Path $env:RUNNER_TEMP "dotnet-sdk-$required.zip"
$destination = Join-Path $env:RUNNER_TEMP "dotnet-$required"
Invoke-WebRequest -Uri $file.url -OutFile $archive
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA512).Hash -ne $file.hash) {
    throw "The .NET SDK $required archive failed SHA-512 verification."
}
Expand-Archive -LiteralPath $archive -DestinationPath $destination
Add-Content -LiteralPath $env:GITHUB_PATH -Value $destination -Encoding utf8
Add-Content -LiteralPath $env:GITHUB_ENV -Value @("DOTNET_ROOT=$destination", "DOTNET_ROOT_X64=$destination") -Encoding utf8
