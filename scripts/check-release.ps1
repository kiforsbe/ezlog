[CmdletBinding()]
param([Parameter(Mandatory)][string] $Tag)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = ([xml](Get-Content -LiteralPath (Join-Path $root 'Version.props') -Raw)).Project.PropertyGroup.VersionPrefix
if ($version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw 'Version.props must define VersionPrefix as major.minor.patch.'
}
if ($Tag -cne "v$version") {
    throw "Tag '$Tag' must match the project version 'v$version'."
}

$changelog = Get-Content -LiteralPath (Join-Path $root 'CHANGELOG.md') -Raw
$heading = '(?m)^## \[' + [regex]::Escape($version) + '\](?:[^\S\r\n]|\r?$)'
if ($changelog -notmatch $heading) {
    throw "CHANGELOG.md has no release heading for $version."
}

Write-Output "Release metadata matches $Tag."
