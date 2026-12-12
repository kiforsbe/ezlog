# Architecture

ezlog turns Windows event records into a readable timeline and helps explain what happened. It runs as a standard-user WinUI 3 app. The Timeline, Statistics, and built-in diagnosis use local Windows evidence. An optional OpenAI request can research and explain a selected incident or series.

## Table of contents

- [Solution layout](#solution-layout)
- [Local data flow](#local-data-flow)
- [Windows collection and coverage](#windows-collection-and-coverage)
- [Records, incidents, and Timeline](#records-incidents-and-timeline)
- [Statistics and navigation](#statistics-and-navigation)
- [Automatic root-cause analysis](#automatic-root-cause-analysis)
- [OpenAI reports and export](#openai-reports-and-export)
- [State and data boundaries](#state-and-data-boundaries)
- [Build, verification, and installer](#build-verification-and-installer)
- [Adding an event type](#adding-an-event-type)

## Solution layout

| Project | Owns | Depends on |
| --- | --- | --- |
| [Ezlog.App](src/Ezlog.App) | WinUI window, navigation, selections, collection coordination, report rendering, and native copy, save, and print actions. | Core, Windows, WinUI, WebView2 |
| [Ezlog.Windows](src/Ezlog.Windows) | Windows Event Log and device access, local evidence lookup, protected ChatGPT credentials, and diagnostic preferences. | Core and Windows APIs |
| [Ezlog.Core](src/Ezlog.Core) | Record and incident models, descriptions, grouping, Statistics, evidence ranking, diagnostic payloads, and OpenAI response parsing. | .NET |
| [Tests](tests) | Executable harnesses for Core behavior and Windows integration. | The relevant application libraries |

The dependency direction lets the Core harness verify an incident or a diagnosis with fabricated records. Windows-specific collection can be exercised separately from the WinUI window.

## Local data flow

```mermaid
flowchart LR
    Logs[Retained Windows logs] --> Collector[Windows collector]
    Live[Live Windows and USB notifications] --> Collector
    Collector --> Snapshot[Session records and coverage]
    Demo[Demo fixtures] --> Snapshot
    Snapshot --> Model[Incident mapping]
    Model --> Timeline[Timeline]
    Model --> Stats[Statistics]
    Timeline --> Selection[Selected incident or series]
    Stats --> Selection
    Selection --> Inspect[Automatic Windows evidence checks]
    Inspect --> Diagnosis[Symptoms and ranked causes]
    Diagnosis --> Cloud[Optional OpenAI request]
    Diagnosis --> Archive[Optional local evidence ZIP]
    Cloud --> Report[Diagnostic report]
```

Timeline and Statistics share the incident snapshot. A selection can trigger narrower Windows queries that would be too expensive or too broad to run for every row. The additional information is then used in the local details, in a requested OpenAI analysis, or in a diagnostic bundle.

## Windows collection and coverage

- [WindowsLogQuery](src/Ezlog.Windows/WindowsLogQuery.cs) defines the monitored channels and provider queries. [WindowsEventSource](src/Ezlog.Windows/WindowsEventSource.cs) reads retained events in the selected date range and maintains live subscriptions. It merges historical results newest first across channels and caps each history read. It reports channel availability, its oldest available record, and known gaps or failures.
- [WindowsEventProjection](src/Ezlog.Windows/WindowsEventProjection.cs) turns native events into owned records. The projection preserves provider, channel, event ID, schema version, recorded time, and available original Windows data after releasing the native handle. The recorded time and a diagnostic attachment's capture time are separate fields.
- [UsbDeviceObserver](src/Ezlog.Windows/UsbDeviceObserver.cs) observes device arrival and removal during the session. Windows may also retain earlier device configuration or driver events, with coverage varying by channel.
- [MainWindow.Collection](src/Ezlog.App/MainWindow.Collection.cs) starts live subscriptions before loading history, merges overlapping records by key, and bounds the pending queue and session cache. It requests a Windows history reread after recoverable gaps. The status footer exposes incomplete history or interrupted observation. Collection and incident rebuilding run in the background, and changes reach WinUI through its dispatcher.
- [DemoEvents](src/Ezlog.App/DemoEvents.cs) feeds fabricated records into the same incident and presentation code. Demo mode skips the live collectors and selection-triggered Windows inspections.

## Records, incidents, and Timeline

| Representation | Meaning |
| --- | --- |
| [`EventRecord`](src/Ezlog.Core/Models.cs) | A timestamped Windows record or live observation. Its key combines channel, log generation, record ID, and timestamp. |
| [`Incident`](src/Ezlog.Core/Models.cs) | A user-facing occurrence with a topic, event type, optional subject identity, description, and its original records. An incident may combine corroborating records. |
| [`TimelineBurst`](src/Ezlog.Core/TimelineBurst.cs) | An expandable display group that keeps each matching incident selectable. Its members share a subject and event identity, occur consecutively, and span at most 30 seconds. |

[EventCatalog](src/Ezlog.Core/EventCatalog.cs) interprets matching provider, channel, event ID and schema versions. [IncidentBuilder](src/Ezlog.Core/IncidentBuilder.cs) connects related records when a rule can establish a shared identity, such as a crash report ID or a deployment activity ID. [IncidentDescription](src/Ezlog.Core/IncidentDescription.cs) produces the displayed headline and details. A friendly display name can change without altering the underlying incident identity.

Windows Error Reporting can log the same report again long after its original capture. Timeline retains the later entries and labels prior occurrences separately. Short bursts reduce visual repetition while preserving their members, timestamps, and original records.

## Statistics and navigation

[IncidentStatistics](src/Ezlog.Core/IncidentStatistics.cs) groups the selected scope by topic, subject, and outcome. A report can contain time buckets, recurring signatures, affected days, nearby event counts, matched recoveries, comparisons between periods, and activity around a marked moment. Each drill-down retains the exact incident keys it represents.

Nearby events use a five-minute window. The report retains the signed offset from each selected incident, with coverage data where available. Recovery rules require a compatible identity and transition, such as a completed operation for the same package or the return of the same device. Open or unmatched episodes remain visible as unknown outcomes and are excluded from completed-duration summaries.

[MainWindow.Filters](src/Ezlog.App/MainWindow.Filters.cs) applies date, topic, and severity scope. [MainWindow.Navigation](src/Ezlog.App/MainWindow.Navigation.cs) tracks the page, search, filters, and selected incident or series for title-bar Back and mouse Back and Forward. Statistics can pass a contributor or exact incident keys into Timeline for inspection.

## Automatic root-cause analysis

1. **Start with the selected records.** [IncidentAnalysis](src/Ezlog.Core/IncidentAnalysis.cs) applies rules for the incident type and looks for relevant patterns and context already in the snapshot.
2. **Collect targeted evidence.** [WindowsDiagnosticInspection](src/Ezlog.Windows/WindowsDiagnosticInspection.cs) looks up bounded windows around selected events, related deployment activities, and graphics capture-time evidence when applicable. [MainWindow.AutomaticDiagnosis](src/Ezlog.App/MainWindow.AutomaticDiagnosis.cs) coordinates this same inspection for Timeline details, Statistics, and diagnostic bundles. It cancels obsolete presentation work and briefly reuses results for the same records.
3. **Rebuild evidence and rank explanations.** The Core rules incorporate the additional records and preserve the original selection key. [DiagnosticAssessment](src/Ezlog.Core/DiagnosticAssessment.cs) orders symptoms by severity, frequency and recency, then presents more directly supported explanations first. Direct or corroborated evidence can be strong, recurrence can provide moderate support, and timing alone provides limited support. A rule can cap the support it assigns when the evidence is incomplete.
4. **Show findings and gaps separately.** Recorded failures, recurring patterns, possible causes, and unavailable evidence have distinct sections. The reader can open supporting events or original records. Strong, moderate, and limited describe how directly the records support an explanation.

For example, an AppX failure can report that package resources were in use. Matching activity records may identify which apps Windows asked to close. When Windows recorded no path or blocking process, the details preserve that gap. A graphics timeout may instead have a much older capture timestamp than the reporting event. The collector looks for corroboration around the capture and displays current driver inventory as a separate observation. See the [event coverage and source references](docs/diagnostic-research.md).

## OpenAI reports and export

| Step | Implementation |
| --- | --- |
| Prepare evidence | [DiagnosticBundle](src/Ezlog.Core/DiagnosticBundle.cs) combines the selected incidents, context, local checks and source coverage. [DiagnosticCloudEvidence](src/Ezlog.Core/DiagnosticCloudEvidence.cs) creates the bounded, redacted projection used for the sharing preview and OpenAI request. |
| Authenticate and request | [ChatGptConnection](src/Ezlog.Windows/ChatGptConnection.cs) manages supported ChatGPT browser sign-in. [MainWindow.ExternalAnalysis](src/Ezlog.App/MainWindow.ExternalAnalysis.cs) handles sharing approval, progress and cancellation. [DiagnosticResponsesClient](src/Ezlog.Core/DiagnosticResponsesClient.cs) requests web research and parses the Markdown narrative and structured source annotations. |
| Render and link | [AnalysisReport](src/Ezlog.App/AnalysisReport.cs) consumes the Markdown and resolves valid references to local evidence and source citations. [ReportMarkdown](src/Ezlog.App/ReportMarkdown.cs) renders supported Markdown to HTML. The WebView disables scripting and shows a selectable text fallback when HTML viewing is unavailable. Approved citation clicks open the browser and evidence clicks open ezlog's local record details. |
| Copy, export and print | [MainWindow.AnalysisReport](src/Ezlog.App/MainWindow.AnalysisReport.cs) owns the report tab and works with [AnalysisReportPrinter](src/Ezlog.App/AnalysisReportPrinter.cs) for printing. The report can be copied or saved as HTML. |
| Build a ZIP for another engine | DiagnosticBundle writes the prompt, manifest and available supporting Windows records. [WindowsDiagnosticOriginals](src/Ezlog.Windows/WindowsDiagnosticOriginals.cs) resolves optional original artifacts for an explicit local export. |

## State and data boundaries

| Data | Lifetime and destination |
| --- | --- |
| Loaded records, live USB observations, user markers and diagnosis cache | In the current app session. Windows is the source of retained event history. |
| Analysis model and reasoning preferences | Stored for the current Windows user. |
| ChatGPT credentials and OpenAI API key | Saved ChatGPT credentials are protected for the current Windows user. The API key is held for the current app session. |
| OpenAI request | After the user requests analysis and approves sharing for the selected connection, the cloud projection is sent to OpenAI. |
| HTML report, clipboard copy, and diagnostic ZIP | Created by the corresponding user action. A local ZIP can include original Windows messages, XML and explicitly selected readable dumps. |

See the [privacy guide](docs/PRIVACY.md) for what a user should expect when copying, exporting, or using a connected service.

## Build, verification, and installer

[Version.props](Version.props), [global.json](global.json), [Directory.Packages.props](Directory.Packages.props), and the package lock files define the version, SDK, and dependency graph. [verify.ps1](scripts/verify.ps1) runs locked restore, the Release build, the Core harness and the Windows boundary checks. The [developer guide](DEVELOPERS.md) describes the optional native UI smoke test and VS Code profiles.

[package.ps1](scripts/package.ps1) publishes a fresh x64 payload with app-local .NET and Windows App SDK. [deployment/msi.json](deployment/msi.json) supplies product identity, required files, Windows build floor and shortcut settings. Shared [winbuildtools](external/winbuildtools) authors and inspects the installer, and the final manifest records the checksum, source commit, and signature state. See the [release guide](docs/RELEASING.md) for the changelog check and release validation.

## Adding an event type

1. Identify the channel, provider, event ID, and schema version. Add a Windows query or projection field only if the existing path does not supply the evidence.
2. Add the event's description and classification in Core. Keep the affected app or device identity separate from its display name. Associate companion records only when the event fields support the match.
3. Add a diagnostic rule where the evidence supports an explanation. Represent missing coverage or absent identifying evidence explicitly. Add cloud fields only to the allowlisted projection, with privacy and size limits in mind.
4. Verify the interpretation, any matching or recovery rule, and navigation to its evidence with synthetic records. Use the existing Windows harness for checks that require a native API or channel.
