function Export-EzlogLicenseMaterials {
    param([string] $Root, [string] $AssetsPath, [string] $Payload)

    $assets = Get-Content -LiteralPath $AssetsPath -Raw | ConvertFrom-Json -AsHashtable
    $deps = Get-Content -LiteralPath (Join-Path $Payload 'Ezlog.App.deps.json') -Raw | ConvertFrom-Json -AsHashtable
    $licenseRoot = Join-Path $Payload 'Licenses'

    # Runtime packs are listed in the published manifest. The WebView2 projection
    # is part of the WebView2 package. Base and Runtime contribute native assets via build targets.
    $packageKeys = @($deps.libraries.Keys | Where-Object { $deps.libraries[$_].type -in 'package', 'runtimepack' } |
        ForEach-Object { $_ -replace '^runtimepack\.', '' } |
        Where-Object { $_ -notlike 'Microsoft.Web.WebView2.Core.Projection/*' })
    $packageKeys += $assets.libraries.Keys | Where-Object { $_ -match '^Microsoft\.WindowsAppSDK\.(Base|Runtime)/' }

    foreach ($package in $packageKeys | Sort-Object -Unique) {
        $name, $version = $package -split '/', 2
        $target = Join-Path $licenseRoot "$name-$version"
        $null = New-Item -ItemType Directory -Force $target
        if ($name -eq 'Microsoft.Windows.SDK.NET.Ref') {
            Copy-Item -LiteralPath (Join-Path $Root 'deployment/licenses/Windows-SDK-LICENSE.rtf') -Destination $target
            continue
        }

        $packagePath = $assets.libraries[$package].path ?? $package.ToLowerInvariant()
        $source = $assets.packageFolders.Keys | ForEach-Object { Join-Path $_ $packagePath } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1
        if (!$source) { throw "Cannot find licensing materials for $package." }

        $notices = @(Get-ChildItem -LiteralPath $source -File -Recurse |
            Where-Object Name -Match '^(license|licence|notice|third.party.notices)(\.|$)')
        if (!$notices.Count) { throw "No license or notice files found in $package." }
        foreach ($notice in $notices) {
            $destination = Join-Path $target ([IO.Path]::GetRelativePath($source, $notice.FullName))
            $null = New-Item -ItemType Directory -Force (Split-Path -Parent $destination)
            Copy-Item -LiteralPath $notice.FullName -Destination $destination
        }

        if ($name -eq 'System.Diagnostics.EventLog') {
            Copy-Item -LiteralPath (Join-Path $Root 'deployment/licenses/dotnet-LICENSE.txt') -Destination (Join-Path $target 'LICENSE.txt')
        }
    }

    Copy-Item -LiteralPath (Join-Path $Root 'LICENSE') -Destination (Join-Path $Payload 'ezlog-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $Root 'THIRD_PARTY_NOTICES.md') -Destination (Join-Path $Payload 'ezlog-THIRD-PARTY-NOTICES.md')
}
