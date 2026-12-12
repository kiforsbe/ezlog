# Dependency review

Reviewed 9 December 2026 for the local Windows x64 development build.

| Component | Selected version | Package license and use |
| --- | --- | --- |
| .NET SDK and runtime | 10.0.405 / 10.0.16 | .NET 10 LTS servicing release. The app uses the installed .NET runtime. [Release notes](https://github.com/dotnet/core/blob/main/release-notes/10.0/10.0.16/10.0.16.md) |
| Windows App SDK WinUI and Runtime, plus Base, Foundation and InteractiveExperiences | 2.7.2 | Each package carries the Microsoft Windows App SDK license. Its distributable-code section includes the files NuGet places with the application, subject to the distribution conditions. Preserve applicable package notices. [Windows App SDK 2.7.2](https://github.com/microsoft/WindowsAppSDK/releases/tag/v2.7.2) |
| Windows SDK BuildTools and BuildTools.MSIX | 10.0.28000.3231 / 1.7.261201100 | Microsoft Windows SDK terms. Build tools stay in the build environment. SDK terms restrict redistribution to designated redistributable components and lists. [BuildTools](https://www.nuget.org/packages/Microsoft.Windows.SDK.BuildTools/10.0.28000.3231) · [MSIX tools](https://www.nuget.org/packages/Microsoft.Windows.SDK.BuildTools.MSIX/1.7.261201100) |
| Windows SDK .NET references | 10.0.26100.87 | Newest listed stable package on the 26100 API contract targeted by the desktop projects. The package points to the Windows SDK terms. [Reference pack](https://www.nuget.org/packages/Microsoft.Windows.SDK.NET.Ref/10.0.26100.87) |
| Microsoft.Web.WebView2 | 1.0.4370.26 | WinUI transitive dependency, pinned above the SDK's minimum. The packaged license permits binary redistribution with the copyright, terms and disclaimer. ezlog uses the installed Evergreen runtime to render and print diagnostic reports. [WebView2 SDK package](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4370.26) |
| System.Diagnostics.EventLog | 11.0.1 | MIT, with bundled third-party notices. This version supplies a native `net10.0` asset, keeping the Windows reader independent of the full .NET Desktop shared framework. [EventLog package](https://www.nuget.org/packages/System.Diagnostics.EventLog/11.0.1) |

Version selections use the live NuGet registry and upstream releases. The exact direct and transitive graph is in the project lock files. Restore audits direct and transitive advisories and fails on advisory retrieval failures and reported vulnerabilities. For a dependency review, use `scripts/verify.ps1 -CheckPackages` and inspect package licenses and notices alongside the actual published payload before redistribution.
