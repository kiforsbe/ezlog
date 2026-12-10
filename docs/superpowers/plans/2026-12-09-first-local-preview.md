# First local ezlog preview implementation plan

> **For agentic workers:** Use superpowers:executing-plans or superpowers:subagent-driven-development to implement the tasks. Use the checkboxes to track verified steps.

**Goal** — Build a local WinUI 3 event viewer with a readable Timeline and a Statistics page that explains recurrence, patterns and nearby activity. Deliver the crash and live USB workflow first, then validate and expand event coverage and synthesis.

**Architecture** — A Windows reader produces local evidence records. A platform-independent library interprets and groups those records and projects approved fields for sharing. A WinUI 3 shell owns selection, timelines and the observation session.

**Tech stack** — C#, Windows App SDK, Windows Event Log and Configuration Manager notifications.

**Spec** — [ezlog project proposal](../specs/2026-12-09-ezlog-design.md).

## Local preview status

- The solution follows ProcSight's separation of the WinUI app, Windows adapters and testable core. `scripts/verify.ps1` runs the locked Release build and the two executable test harnesses.
- The native demo smoke covers expandable app counts, the Photo Editor synthesis, nearby graphics recovery, the exact seven matching Timeline incidents and their original evidence. The live-history smoke opens the app against the local Windows logs. Source checks cover subscription and cancellation for Windows Event Log and USB.
- VS Code has Debug, demo and Release profiles, with separate build and run tasks. Both run tasks were exercised through window open and close. The F5 debugger session remains unverified.
- Remaining checks include controlled crash and physical USB tests, Narrator and narrow-window use, and compatibility on the planned second Windows build. The preview has no installer. Verify installation and removal on a clean VM before distributing one.
- Record each verified milestone as a local commit. Creating a remote repository requires an explicit request.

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
- Several nearby records can match one incident, and one record can fall near multiple incidents. Show a count of distinct incidents with evidence and preserve each supported match. Task 6.
- Some sources have partial history or unmatched starts and ends. Preserve a clear coverage label and keep unknown durations out of measured totals. Tasks 5 and 6.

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
- [ ] Build a native `NavigationView` with `PaneDisplayMode="Top"` for the two destinations, Timeline and Statistics. Build the last-24-hours Timeline with Last 15 minutes, Last 7 days and custom range. Include topic filters, app/device/ID search, nearby events, source coverage and the redacted share preview. The evidence pane shows the plain-language observation, original provider/channel/ID/message/XML or USB metadata, and the affected entity’s recurrence once Task 6 is available. Use a virtualized `ListView`, typed XAML bindings and dispatcher updates following ProcSight. Keep ingestion and interpretation off the UI thread.
- [ ] Verify keyboard and Narrator navigation, Windows theming and narrow-window details. With an incident selected, add a newer incident and verify the selection and scroll anchor stay stable. Exercise filters while a page is loading and close while read and watch operations are active.
- [ ] Run `dotnet restore Ezlog.slnx --locked-mode`, `dotnet build Ezlog.slnx -c Release --no-restore` and `dotnet test Ezlog.slnx -c Release --no-build`. On hardware, find a controlled crash from its approximate time, identify a USB change immediately after it occurs, review original evidence and preview a redacted copy. Commit the local preview and write down which Windows configurations were exercised.

## Task 5 — Validate and expand the event catalog

Add these mappings to the Windows source catalog and core interpretation rules. Pair each rule with a real observation or sanitized fixture, readable wording and a provider/ID/version collision check. Keep Windows severity and source identifiers in the evidence pane. Record availability and oldest readable history by source.

| Topic | What the timeline should preserve |
| --- | --- |
| Apps and memory | Crashes and hangs as distinct outcomes. A matching WER record enriches the incident. Low-memory events show the top commit consumers at the recorded time when available. [Microsoft low-memory guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-memory-leaks) |
| USB and Bluetooth | Arrival, removal and repeat connection activity by stable device identity where available. Label historical PnP clues and live observations distinctly. Validate Bluetooth adapter and accessory evidence before combining them. [Windows device notifications](https://learn.microsoft.com/en-us/windows/win32/devio/registering-for-device-notification) |
| Storage | Separate retries, resets, unexpected removal and filesystem errors. Use the reported disk or volume, with drive letters only when the mapping is supported. [Microsoft disk troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors) |
| Wi-Fi, Ethernet and reachability | Separate local link loss, Wi-Fi join failures and Windows internet-reachability changes. Retain the adapter, reported reason and matching recovery when available. [Microsoft WLAN guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/wireless-network-connectivity-issues-troubleshooting) · [Microsoft NCSI guidance](https://learn.microsoft.com/en-us/windows-server/networking/ncsi/ncsi-troubleshooting-guide) |
| Restart, sleep and display | Separate planned restarts, unexpected restarts, verified bugchecks, sleep/wake pairs and recorded graphics recovery. Show the wake source or bugcheck only when recorded. [Microsoft restart guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart) · [Microsoft power diagnostics](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options?view=windows-11) · [Microsoft graphics recovery](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/timeout-detection-and-recovery) |
| Updates and installs | Show KB or MSI package and recorded outcome where available. Group duplicate records and retain useful error codes. [Microsoft Windows Update and reboot events](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs) · [Windows Installer event logging](https://learn.microsoft.com/en-us/windows/win32/msi/event-logging) |
| Print, protection and hardware | Show failed print jobs by queue, Defender detection and action outcomes, enforced policy blocks, and corrected versus uncorrected WHEA reports. Validate each source before offering category summaries. [Microsoft print protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rprn/b4a22048-7837-460e-b1bd-8d34f4270f29) · [Microsoft Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) · [Microsoft App Control events](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations) · [Microsoft WHEA categories](https://learn.microsoft.com/en-us/windows-hardware/drivers/whea/hardware-errors-and-error-sources) |

- [ ] Validate application, USB, storage, Wi-Fi, Ethernet, restart and Windows Update on the proposed platform matrix or with a documented sanitized fixture where safe live reproduction is impractical. Add other mappings as their scenarios are validated.
- [ ] Exercise disabled and restricted channels, expired history, log reset and device disappearance. Verify that only supported claims remain in the UI and that a real Wi-Fi interruption can be distinguished from upstream internet loss.

## Task 6 — Compute statistics with evidence for each result

Add `src/Ezlog.Core/IncidentStatistics.cs` and `tests/Ezlog.Core.Tests/IncidentStatisticsTests.cs`. Compute summaries from the same deduplicated incidents as Timeline. Give every bucket or pair its source incident keys and effective date window so the UI can return to the exact evidence.

| What the user can ask | What to synthesize | Required evidence |
| --- | --- | --- |
| **Which apps or devices account for this total?** | Contributor counts and last seen by app, device, adapter, volume, KB or outcome. Show “Photo Editor 7, Music Player 3, PDF Reader 2” within 12 app crashes. | Stable entity keys where available. Keep an Unknown contributor bucket. Count deduplicated incidents, not underlying records. |
| **When did it happen?** | First and latest recorded occurrence in the selected range, number of affected days, counts by local day or hour, and the largest short burst. Useful for crashes, USB flapping, Wi-Fi drops, and repeated drive retries. | A timestamp per incident. Use selectable bins with visible time boundaries and handle daylight saving transitions. Label the current partial day. |
| **Is it getting worse?** | Show absolute counts for two equally long periods, plus affected days. For example, “7 crashes this week, 2 the previous week.” Show source coverage for both windows. | Compare only matching source coverage and event meaning. A count is a count of observations. Avoid rates per app launch, operating hour or transfer unless a measured denominator exists. [Windows Event Log queries](https://learn.microsoft.com/windows/win32/wes/consuming-events) · [Windows event log configuration](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) |
| **How long until it recovered?** | Show the number of completed interruptions, median and longest observed duration, and the number with unknown recovery. For example, “4 matched Wi-Fi interruptions, median 18 seconds, longest 2 minutes.” Also apply to supported sleep/wake, device return and update-attempt sequences. | Match start and end on the same adapter, device, session or operation with a valid transition. Separate open and incomplete sequences and exclude their durations from completed totals. [Microsoft WLAN guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/wireless-network-connectivity-issues-troubleshooting) · [Microsoft SleepStudy](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-sleepstudy) |
| **What kept happening around it?** | Default to five minutes before and five minutes after each selected incident. Show “graphics recovery near 3 of 7 crashes,” with before/after counts and exact offsets on drill-down. List curated related signals such as graphics recovery, low memory, sleep/wake, storage resets and network changes. | Count each selected incident once per nearby type. Exclude its own supporting records and separate temporal matches from proven joins. Report how many incidents had readable coverage across the full window. Treat a short sequence of repeated warnings around one crash as one matching crash. |
| **Did it start after an update or restart?** | Show a marked update or restart on the chart and compare the selected incident counts before and after it in equal covered windows. Include a link to the update or restart evidence. | Use verified timestamps and exact update or device identities where supported. Identify this as a timing comparison. Route affected and unaffected periods to Timeline. |
| **Are these failures all alike?** | Break down crashes by app version, faulting module and exception code, network by recorded disconnect reason, drives by observed failure type, and updates by outcome and error code. Show the leading signature and first/latest observed occurrences. | Use validated structured fields and keep unknown values. A reported module is a clue. Keep versions and codes available in details when a plain-language label would lose precision. |
| **Do the retries eventually succeed?** | Show “failed, then installed” for updates, “disconnected, then reconnected” for networking, or “detected, then quarantined” for Defender. List repeated attempts separately from successful outcomes. | Join by validated KB/package, session/interface or detection identity and order. Bucket missing or ambiguous outcomes as unknown. |

- [ ] Test these calculations with a known dataset. Cover duplicate supporting records, missing identifiers, local midnight and DST, closed and open intervals, source gaps, equal-length comparisons, and several nearby records around a single crash. Assert that chart totals, contributor totals, and filtered Timeline results agree for the same scope.
- [ ] Add synthetic data matching the Photo Editor mockup. Assert that seven crashes across four days yield day counts of `0, 1, 0, 0, 2, 1, 3`, graphics recovery matches three distinct crashes, and low memory matches two. Include a warning before one crash and after another. Assert the displayed signed offsets and evidence keys.

## Task 7 — Present the statistics and link back to the evidence

Add `src/Ezlog.App/StatisticsPage.xaml` and `src/Ezlog.App/StatisticsViewModel.cs`.

- [ ] Show category totals, a short contributor preview and last seen. Use a chevron to expand a group in place. Selecting a group or child opens its synthesis without leaving Statistics.
- [ ] Keep the synthesis compact. Show count, affected days and latest time first, then a day or hour chart and ranked nearby events. Add comparison, durations, outcome and signature sections only when the selected category has the necessary data. Show frequency and coverage in text alongside the chart and expose the underlying values to Narrator.
- [ ] Use one **Open in Timeline** button in the detail pane. Carry the selected category/entity and date range. A day/bar drills down to its interval. A nearby row opens matching incidents and supporting records with before/after timing. Returning to Statistics preserves the range, expanded groups and selection. There are no repeated action links on category or entity rows.
- [ ] In Timeline, select any event and show recurrence for the same entity and event type alongside its original details. Add **Mark this moment** as a local session marker that can anchor a nearby-events view. Add symptom shortcuts after the catalog has enough validated mappings to support them.
- [ ] Verify keyboard, Narrator and narrow-window behavior for expansion, details and drill-down. Ask someone to identify the app behind most crashes, find the busiest day, inspect a nearby event and open the exact incidents in Timeline.
- [ ] Before calling the local preview ready, run a locked Release build and the relevant tests. Verify install and removal on a clean Windows 11 VM before distributing an installer.
