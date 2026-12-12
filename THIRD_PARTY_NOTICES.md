# Third-party notices

The [ezlog source license](LICENSE) applies to ezlog. Third-party components retain their own terms.

| Component | Terms and distribution |
| --- | --- |
| [Windows App SDK](https://github.com/microsoft/WindowsAppSDK/releases/tag/v2.7.2) | The Base, Foundation, InteractiveExperiences, Runtime and WinUI packages carry Microsoft Windows App SDK terms. The installer includes app-local runtime files and preserves their license and notice files. |
| [Windows SDK .NET projection](https://www.nuget.org/packages/Microsoft.Windows.SDK.NET.Ref/10.0.26100.87) | Microsoft Windows SDK terms. [The license from the package's license URL](deployment/licenses/Windows-SDK-LICENSE.rtf) is included in the MSI. The Windows SDK BuildTools and MSIX BuildTools are used to build the app and are excluded from the payload. |
| [WebView2 SDK](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4370.26) | The SDK's Microsoft license and notice accompany its runtime-facing files. The app uses the WebView2 Evergreen Runtime installed on the PC. |
| [.NET Runtime](https://github.com/dotnet/runtime) and [System.Diagnostics.EventLog](https://www.nuget.org/packages/System.Diagnostics.EventLog/11.0.1) | MIT, with third-party notices. The MSI includes the runtime and carries the relevant licenses under `Licenses/`. |
| [winbuildtools](https://github.com/kiforsbe/winbuildtools/releases/tag/v0.5.0) | MIT-licensed build tooling from Agenda and ProcSight's shared toolchain. The pinned checkout retains its [license](external/winbuildtools/LICENSE) and [provenance](external/winbuildtools/NOTICE.md). Tooling is excluded from the MSI. |

See the [dependency review](docs/dependencies.md) and [release guide](docs/RELEASING.md) for the version inventory and binary distribution review.
