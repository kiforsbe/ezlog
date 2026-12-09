# First local ezlog preview implementation plan

> **For agentic workers:** Use superpowers:executing-plans or superpowers:subagent-driven-development to implement the tasks. Use the checkboxes to track verified steps.

**Goal** — Run a local WinUI 3 app that lets a person find a crash by time, identify a live USB change, inspect the evidence, and copy a redacted summary.

**Architecture** — A Windows reader produces local evidence records. A platform-independent library interprets and groups those records and projects approved fields for sharing. A WinUI 3 shell owns selection, timelines and the observation session.

**Tech stack** — C#, Windows App SDK, Windows Event Log and Configuration Manager notifications.

**Spec** — [ezlog project proposal](../specs/2026-12-09-ezlog-design.md).

## Global constraints

- Keep all work in the local repository. Windows 11 25H2 x64 is the proposed minimum, with testing on patched 25H2 and 26H2.
- Run unpackaged as a standard user. Read existing event channels and observe native USB notifications only while the app runs. Keep the bounded USB session in memory.
- Keep Windows handles and XAML types out of the interpretation library. Use UTC for storage and comparisons. Show local time and offset in the evidence pane.
- Resolve and audit the complete dependency graph against live authoritative sources before committing versions. Review stable compatibility, deprecation, advisories, licenses and redistribution. Verify locked restore and record any exceptions.

## Review focus

- A WER record with the same time and a different or absent report ID remains independent of the crash unless another validated identity match exists. Task 1.
- A record with incomplete structured fields remains inspectable and receives a generic explanation. Task 1.
- A channel may be restricted or reset while the app runs. Existing valid evidence stays visible and coverage reflects the gap. Task 2.
- A composite USB device can expose several interfaces and lose its metadata on removal. Test grouping and cached identity. Task 3.
- An incoming incident must preserve the identity of the selected incident, and a shared summary must omit private source fields. Tasks 1 and 4.

## Task 1 — Interpret application records and prepare shareable text

Files include `Ezlog.slnx`, `src/Ezlog.Core/EventRecord.cs`, `src/Ezlog.Core/ApplicationIncidentBuilder.cs`, `src/Ezlog.Core/IncidentSummary.cs`, `tests/Ezlog.Core.Tests/ApplicationIncidentTests.cs` and `tests/Ezlog.Core.Tests/IncidentSummaryTests.cs`.

- [ ] Create the solution and the core and test projects. Lock and audit the initial dependencies, then run locked restore.
- [ ] Write failing tests for a crash with a matching WER report, two crashes of one executable with distinct report IDs, an unrelated WER event at the same timestamp, a recorded hang and a crash missing its app name. Assert one incident for the corroborated pair and a readable fallback for missing fields.
- [ ] Define `EventRecord` with channel, provider, ID, version, record ID, UTC timestamp and structured fields. Define `ApplicationIncidentBuilder.Build(IReadOnlyList<EventRecord> records)` returning `IReadOnlyList<Incident>`. Keep incident identity anchored on the primary record. Consume known provider/channel/version combinations and attach WER by normalized, nonempty corroborating report ID.
- [ ] Define `IncidentSummary.Create(Incident incident)` returning a string. Test with private paths, SSIDs, usernames, and serials in raw fields. Assert that only approved projected values appear and that a valid source ID and timestamp survive.
- [ ] Run `dotnet test tests/Ezlog.Core.Tests/Ezlog.Core.Tests.csproj`. Commit after the application incident and summary checks pass.

## Task 2 — Read and follow Windows application events

Files include `src/Ezlog.Windows/Ezlog.Windows.csproj`, `src/Ezlog.Windows/ApplicationEventSource.cs` and `tests/Ezlog.Windows.Tests/ApplicationEventSourceTests.cs`.

- [ ] Review the Windows Event Log API binding and any corresponding dependency before pinning it. Run the package graph checks again.
- [ ] Write boundary tests for a read/watch overlap, an unavailable channel, a channel generation reset and cancellation. Assert that duplicate records collapse within one generation, valid events remain visible, and the source reports partial coverage.
- [ ] Expose cancellable, bounded historical pages and live observation from `ApplicationEventSource`. Query Application by provider, ID and time. Subscribe and buffer during the initial read, merge by channel, generation and record ID, and dispose native records after extracting owned data. Resume or rescan a bounded window after a stale bookmark.
- [ ] Run the boundary tests and compare a read-only query under a standard account with the same Event Viewer filter. Record counts and schema versions only. Commit after both checks.

## Task 3 — Observe USB device changes while the app runs

Files include `src/Ezlog.Windows/UsbDeviceObserver.cs` and `tests/Ezlog.Windows.Tests/UsbDeviceObserverTests.cs`.

- [ ] Add failing tests for one composite device reporting multiple interfaces, two identical physical devices with different container IDs, removal after metadata disappears, and an unnamed interface. Assert one observation per confirmed physical transition and an explicit fallback for unknown identity.
- [ ] Expose `UsbDeviceObserver.ObserveAsync(CancellationToken cancellationToken)` as an async stream of timestamped USB observations. Register using Configuration Manager notifications and move metadata work outside the callback. Baseline already-present interfaces without treating them as arrivals. Use device container identity when supported and retain the resolved name until removal. Keep evidence for its contributing interfaces.
- [ ] Run the tests and verify unplug/replug with USB storage, a composite peripheral and two similar devices on hardware. Check that the observer unregisters on exit and the displayed watch start matches the session. Commit the observer and verification notes.

## Task 4 — Deliver the WinUI 3 timeline and evidence pane

Files include `src/Ezlog.App/Ezlog.App.csproj`, `src/Ezlog.App/App.xaml`, `src/Ezlog.App/MainWindow.xaml`, `src/Ezlog.App/TimelineViewModel.cs` and `README.md`.

- [ ] Select the compatible Windows App SDK and tooling, audit the complete resolved graph, and verify locked restore and Release builds on Windows.
- [ ] Build the last-24-hours timeline with Last 15 minutes, Last 7 days and custom range. Include application and device filters, app/device/ID search, an evidence pane, coverage feedback and the share preview. Use a virtualized `ListView`, typed bindings and dispatcher updates following the ProcSight reference. Keep ingestion and interpretation off the UI thread.
- [ ] Verify keyboard and Narrator navigation, Windows theming and narrow-window details. With an incident selected, add a newer incident and verify the selection and scroll anchor stay stable. Exercise filters while a page is loading and close while read and watch operations are active.
- [ ] Run `dotnet restore Ezlog.slnx --locked-mode`, `dotnet build Ezlog.slnx -c Release --no-restore` and `dotnet test Ezlog.slnx -c Release --no-build`. On hardware, find a controlled crash from its approximate time, identify a USB change immediately after it occurs, review original evidence and preview a redacted copy. Commit the local preview and write down which Windows configurations were exercised.

The next preview adds the validated storage, Wi-Fi, Ethernet, restart and update mappings from the proposal. Each mapping needs its own real event or sanitized fixture, a precise explanation of what Windows observed, and a check for false grouping.
