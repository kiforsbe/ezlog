# Changelog

All notable changes to ezlog are documented here. The current project version is **0.1.2**. Record future changes under **Unreleased**.

## [Unreleased]

## [0.1.2] — 2026-12-14

### Improved

- Show Windows Update names, automatically look up descriptions for the exact update revision, and link to Microsoft.
- Identify apps in termination reports when matching Windows evidence names them, and explain when a protected report requires administrator access.
- Put saved diagnostic report processing in an optional Windows reporting topic, hidden by default. Link to the original graphics capture when available and keep reprocessing out of Display counts.
- Identify scripts, DLLs, COM applications and other hosted workloads in crash and hang headlines when matching process evidence is available.

## [0.1.1] — 2026-12-12

### Fixed

- Keep Timeline updating during bursts of incoming events and restore the date filter when navigating Back or Forward.
- Keep nearby-event statistics responsive in dense windows, exclude matches across a restart, and cancel calculations for superseded selections.
- Preserve section headings in diagnostic reports, including headings followed immediately by a subsection.
- Keep ChatGPT sign-in waiting for a matching callback after an unrelated callback is rejected.
- Load the storage probe's Windows PowerShell modules from the system module directory.

## [0.1.0] — First release candidate

### Added

- Search app crashes, USB changes, drive problems, network interruptions, restarts and updates in Timeline.
- Filter by topic and severity and expand short bursts to see every occurrence.
- Explore recurrence by app, device or outcome in Statistics and return to the matching events.
- See automatically collected symptoms, possible causes ranked by evidence strength, and original Windows records.
- Request optional OpenAI analysis with web research and copy, export or print the report.
- Export a local diagnostic bundle for use with another engine.
- Explore ezlog with fictional events in demo mode.
- Build a Windows x64 MSI with a Start menu shortcut and a choice of per-user or per-machine installation.

### Known limitations

- USB monitoring begins when ezlog opens, and older event coverage depends on the history Windows retained.
- Exit ezlog before upgrading, repairing or uninstalling it with the MSI.
