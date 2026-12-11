# ezlog

ezlog is a local WinUI 3 app for finding out what happened on your Windows PC. Start with the time you noticed something, then look for app crashes, USB changes, drive problems, network interruptions, restarts or updates.

**Timeline** groups Windows records into readable incidents. Consecutive matching events up to a minute apart share an expandable row, with each event's details still available. Each entry keeps the original evidence available and offers a preview before copying a redacted summary. USB monitoring begins when ezlog opens. Earlier device activity depends on the records Windows retained.

**Statistics** breaks totals down by app, device or recorded outcome. Select a contributor to see when incidents happened, which other events occurred nearby and which recoveries Windows recorded. **Open in Timeline** carries the selection and date range back to the original incidents.

Timeline details and Statistics identify symptoms from the available Windows records and rank possible causes by the strength of the evidence. Graphics investigations can check the original capture time for supporting System events and show the PC's currently installed display drivers. See the [diagnostic evidence and research](docs/diagnostic-research.md) for what Windows can tell ezlog about each type of problem.

## Build and run

The local development preview targets Windows 11 25H2 x64 and later. Install the .NET 10 SDK version listed in `global.json`, then run from the repository root in PowerShell.

```powershell
./scripts/verify.ps1
dotnet run --project src/Ezlog.App -c Release --no-build
```

Add `-- --demo` to the launch command to explore the interface with fictional events. The demo reads no local Windows logs. Use `./scripts/verify.ps1 -CheckPackages` when reviewing packages.

### VS Code

Open the repository folder with the Microsoft C# extension installed. In **Run and Debug**, select **ezlog (Debug)** for local events, **ezlog demo (Debug)** for sample data, or **ezlog (Release)** for the optimized build. Press F5 to build and start the selected profile. Use **Tasks: Run Task** and select **ezlog: run** or **ezlog: run demo** to launch without the debugger.

The tasks use the SDK selected by `global.json`. Set `EZLOG_DOTNET` to the full path of a compatible `dotnet.exe` before opening VS Code if your SDK is installed separately.

For the native desktop smoke test, run `powershell.exe -NoProfile -File scripts/smoke-ui.ps1` after building in an interactive Windows session. Add `-SaveArchive` to save and inspect demo exports through the native picker, or use `-Live` to smoke-test the normal read-only history view.

See the [architecture](ARCHITECTURE.md), [project design](docs/superpowers/specs/2026-12-09-ezlog-design.md) and [dependency review](docs/dependencies.md) for project boundaries and source references.

## Deeper analysis and export

Select an incident in **Timeline** or a series in **Statistics**, then choose **Analyze with ChatGPT**. On first use, connect a ChatGPT account, select one of its models and review the evidence sharing settings. Later selections use the same settings in one click. **Analysis options** lets you review the exact evidence and manage the connection. A separate **OpenAI API key** connection uses your OpenAI API account and may incur API charges. The API key is held for the current session.

**Export analysis prompt** saves a local ZIP with `prompt.md`, a manifest and the supporting Windows logs for the selected incident or series. Extract the ZIP and use the prompt and indexed files with another engine. Exported messages and XML may contain private information. Referenced graphics dumps are available as an explicit local export option when Windows permits access. The ChatGPT payload uses redacted diagnostic fields and may sample large series. [ChatGPT analysis and export plan](docs/superpowers/plans/2026-12-10-chatgpt-diagnostic-analysis.md)
