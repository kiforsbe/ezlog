#requires -Version 7.4

[CmdletBinding()]
param(
    [string] $DotNet = $env:EZLOG_DOTNET,
    [string] $CertificateThumbprint,
    [string] $TimestampUri
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root 'external/winbuildtools'
if (!(Test-Path -LiteralPath (Join-Path $tools 'msi/package.ps1') -PathType Leaf)) {
    throw 'Initialize the pinned build tools with git submodule update --init --recursive.'
}

. (Join-Path $tools 'common/Tools.ps1')
. (Join-Path $tools 'common/Artifacts.ps1')
. (Join-Path $tools 'msi/Identity.ps1')
. (Join-Path $tools 'signing/Signing.ps1')
. (Join-Path $PSScriptRoot 'packaging/LicenseMaterials.ps1')

if ($CertificateThumbprint -or $TimestampUri) {
    $certificate = Get-WbtSigningCertificate -CertificateThumbprint $CertificateThumbprint
    $certificate.Dispose()
    $null = Get-WbtSdkTool signtool.exe
}

if (!$DotNet) { $DotNet = 'dotnet.exe' }
$version = ([xml](Get-Content -LiteralPath (Join-Path $root 'Version.props') -Raw)).Project.PropertyGroup.VersionPrefix
Assert-MsiVersion $version
$commit = git -C $root rev-parse HEAD
if ($LASTEXITCODE) { throw 'Cannot determine the ezlog source commit.' }
$changes = @(git -C $root status --porcelain)
if ($LASTEXITCODE) { throw 'Cannot inspect ezlog source state.' }

$buildRoot = Join-Path $root "artifacts/packages/$version/x64/$([guid]::NewGuid().ToString('N'))"
$build = Join-Path $buildRoot 'build'
$payload = Join-Path $buildRoot 'publish'
$log = Join-Path $buildRoot 'build.log'

Push-Location $root
try {
    Invoke-WbtTool $DotNet @('publish', 'src/Ezlog.App', '-c', 'Release', '--self-contained',
        '--artifacts-path', $build, '-o', $payload, '-p:RestoreLockedMode=true',
        '-p:DebugType=None', '-p:DebugSymbols=false') -LogPath $log
    Export-EzlogLicenseMaterials -Root $root -AssetsPath (Join-Path $build 'obj/Ezlog.App/project.assets.json') -Payload $payload

    $config = Get-Content -LiteralPath 'deployment/msi.json' -Raw | ConvertFrom-Json -AsHashtable
    $namespace = [guid]$config.identityNamespace
    $null = $config.Remove('identityNamespace')
    $config.architecture = 'x64'
    $config.product.upgradeCode = Get-MsiGuid $namespace 'x64/upgrade'
    $config.product.productCode = Get-MsiGuid $namespace "x64/product/$version"
    $config.components = @{}
    foreach ($file in Get-WbtPayloadFiles $payload) {
        $relative = $file.Relative.Replace('\', '/')
        $config.components[$relative] = Get-MsiGuid $namespace "x64/component/$relative"
    }
    $configPath = Join-Path $buildRoot 'msi.json'
    $config | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $configPath -Encoding utf8NoBOM

    $installer = & (Join-Path $tools 'msi/package.ps1') -Config $configPath -PayloadDirectory $payload `
        -Version $version -Architecture x64 -OutputDirectory (Join-Path $buildRoot 'installer')
    if ($CertificateThumbprint) {
        $null = Invoke-WbtSignature -Artifact $installer.Artifact -CertificateThumbprint $CertificateThumbprint -TimestampUri $TimestampUri
    }

    $manifestPath = Join-Path (Split-Path -Parent $installer.Artifact) 'release-artifacts.json'
    $result = Write-WbtArtifactManifest -Artifact $installer.Artifact -OutputPath $manifestPath `
        -Version $version -SourceCommit $commit -SourceDirty:([bool]$changes.Count)
    [pscustomobject]@{
        Artifact = $result.Artifact
        Manifest = $result.Manifest
        InspectionReport = $installer.InspectionReport
        SHA256 = $result.SHA256
    }
}
finally {
    Pop-Location
}
