# Release preparation

## Build the Windows x64 MSI

Use a Windows x64 machine with PowerShell 7.4 or newer and the [.NET SDK from global.json](../global.json). Run these commands in the repository root.

```powershell
git submodule update --init --recursive
./scripts/verify.ps1 -CheckPackages
./scripts/check-release.ps1 -Tag v0.1.1
./scripts/package.ps1
```

Set `EZLOG_DOTNET` or pass `-DotNet` to the PowerShell scripts when the SDK is installed separately. The packaging script publishes into a fresh directory under `artifacts/packages/`. It builds a self-contained .NET and Windows App SDK payload, copies the applicable notices, and inspects the MSI tables and embedded payload. The MSI, inspection result and `release-artifacts.json` are in that build's `installer` folder. The release manifest records the SHA-256, source commit, working tree status and measured signature state.

The MSI installs on Windows 11 x64 build 26100 or later. It offers **Just me** by default and **All users** as an alternative, adds a Start menu shortcut, and preserves per-user app settings on uninstall. Exit ezlog before upgrade, repair or uninstall. Formatted in-app reports use the PC's WebView2 Evergreen Runtime.

MSIs are unsigned by default. Windows reputation or device policy may restrict unsigned packages. For an explicitly selected signing certificate already in the current user's Personal store, use `-CertificateThumbprint`; use `-TimestampUri` when needed. Signing requires SignTool from an installed Windows SDK. The script calculates the recorded hash after signing. It creates local output only.

## Before the first public release

1. Review the Git history and author metadata for information you intend to make public. Earlier notes include aggregate observations from the development PC. Use the README's demo image for public screenshots.
2. On representative clean Windows x64 accounts, install per user and per machine, start from the shortcut, try demo Timeline and Statistics, verify report viewing with WebView2, and cover repair, upgrade and uninstall. Use the same install scope when testing an in-place upgrade.
3. Review the actual MSI payload against the third-party terms in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Confirm compatibility with ezlog's source license and plan access to the matching corresponding source before sharing binaries. The initial local package is a test artifact.
4. Set the release date in [CHANGELOG.md](../CHANGELOG.md), leave an Unreleased section for later changes and verify that the version, changelog heading and proposed tag agree. Build from the clean release commit and verify the checksum and, if signed, the signature on the final MSI.
5. For a future GitHub launch, enable private vulnerability reporting as described in [SECURITY.md](../SECURITY.md). Use the matching changelog section for release notes and pair the verified installer with the corresponding source. GitHub CI verifies builds and packaging.
