# Developer guide

Use Windows 11 x64 build 26100 or later, PowerShell and the .NET 10 SDK selected by [global.json](global.json). Build and verify from the repository root.

```powershell
./scripts/build.ps1 -Run -Demo
./scripts/verify.ps1
```

Remove `-Demo` to launch against local Windows history. Set `EZLOG_DOTNET` to the full path of a compatible SDK's `dotnet.exe` if it is outside PATH. For verification, pass the path using `./scripts/verify.ps1 -DotNet $env:EZLOG_DOTNET`.

## VS Code

Install the Microsoft C# extension and open the repository folder. In **Run and Debug**, choose **ezlog (Debug)** for local events, **ezlog demo (Debug)** for fictional events, or **ezlog (Release)** for the optimized build. Press F5 to build and start. **Tasks: Run Task** also offers **ezlog: run** and **ezlog: run demo**.

## Verification

- `./scripts/verify.ps1` runs locked NuGet restore, the Release build and the Core and Windows executable test suites. The Windows suite includes read-only checks against the host's available event logs and device subscriptions.
- `./scripts/verify.ps1 -CheckPackages` also reports available package updates, deprecations and advisories for direct and transitive NuGet packages.
- For optional desktop verification after a Release build, run `powershell.exe -NoProfile -File scripts/smoke-ui.ps1` in an interactive session. It drives the app's UI in demo mode by default. `-SaveArchive` exercises the native save dialog and inspects a demo export. `-Live` uses local Windows events.

See the [architecture](ARCHITECTURE.md), [dependency review](docs/dependencies.md) and [release guide](docs/RELEASING.md).
