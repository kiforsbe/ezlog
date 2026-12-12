# ezlog

ezlog is a WinUI 3 app that helps you find out what happened on your Windows PC. Start with the time you noticed a problem and find readable explanations of app crashes, USB changes, drive problems, network interruptions, restarts and updates.

<p align="center">
  <img src="docs/images/ezlog-timeline.png" alt="ezlog Timeline with grouped disk retries, a USB connection, a graphics recovery and the details of a selected Photo Editor crash" />
</p>

The screenshot shows ezlog running with its built-in demo events.

## What you can do

- **Timeline** lets you search and filter by date, topic and severity. Expand bursts of matching events to see each occurrence. Select an incident to see what happened, the symptoms Windows recorded, possible causes ranked by evidence strength, and the original records.
- **Statistics** breaks activity down by app, device or outcome. Select a series to see when it recurs, what happened nearby and whether Windows recorded a recovery. Open the corresponding incidents in Timeline.
- **Diagnostic report** shows progress and results when you request optional OpenAI analysis. The report uses researched sources to explain findings and lets you select or copy text, export HTML, or print.

The built-in diagnosis works locally with the Windows evidence your account can read. USB monitoring starts when ezlog opens. Earlier device activity depends on the history Windows retained. See [diagnostic coverage](docs/diagnostic-research.md).

## Install or try it from source

On Windows 11 x64 build 26100 or later, build a local MSI using the [release guide](docs/RELEASING.md). To try ezlog without installing, use PowerShell and the [.NET SDK pinned in global.json](global.json). The formatted in-app report uses the Microsoft Edge WebView2 Evergreen Runtime.

```powershell
./scripts/build.ps1 -Run -Demo
```

Omit `-Demo` to see your own Windows events. See the [developer guide](DEVELOPERS.md) for VS Code profiles, builds and verification.

## Optional analysis and sharing

Choose **Analyze with ChatGPT** on an incident or a series. Settings offers ChatGPT browser sign-in where supported, or a separate OpenAI API key connection that may incur API charges. **Preview shared evidence** shows the redacted diagnostic data selected for sending. Normal Timeline, Statistics and built-in diagnosis work without an OpenAI account.

**Export analysis prompt** creates a local ZIP with a prompt and supporting Windows records for another engine. Exported messages, XML and optional graphics dumps can contain private information. Review the [privacy and sharing guide](docs/PRIVACY.md) before sharing.

## Project information

- [Support and troubleshooting](SUPPORT.md)
- [Contributing](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md)
- [Security reporting](SECURITY.md)
- [Architecture](ARCHITECTURE.md) and [changelog](CHANGELOG.md)

ezlog source is licensed under the [GNU Affero General Public License, version 3](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for the separately licensed dependencies.
