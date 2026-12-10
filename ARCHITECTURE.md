# Architecture

The local application follows ProcSight's separation between WinUI, Windows-native collection and testable interpretation. The solution uses centralized versions, deterministic builds, NuGet lock files, a standard-user manifest and a single verification entry point.

| Project | Responsibility |
| --- | --- |
| `Ezlog.App` | Owns the window and session, display time ranges, the native Timeline and Statistics pages, selections, drill-down and copy preview. Collection and synthesis finish off the UI thread and update the window via its dispatcher. |
| `Ezlog.Windows` | Reads selected Windows Event Log channels and observes matching live records. Manages PnP subscriptions for in-session USB activity. Projects native state into owned records and reports source limitations. |
| `Ezlog.Core` | Maps events to ordinary language, retains evidence, groups corroborating records, computes statistics over scoped incidents, and builds the safe share projection. Contains no WinUI or Windows collector dependency. |
| `tests` | Small executable test harnesses for the pure incident/statistics rules and the Windows boundary. `scripts/verify.ps1` runs both. |

```mermaid
flowchart LR
    A[Windows Event Log] --> C[Windows reader]
    B[USB notifications] --> D[USB observer]
    C --> E[Session records and coverage]
    D --> E
    E --> F[Core incident mapping]
    F --> G[Timeline and original evidence]
    F --> H[Statistics and incident keys]
    H --> G
    G --> I[Allowlisted copy preview]
```

An event can belong to a coherent incident when identifiers and schema support it. Nearby events in statistics retain their individual timestamps and source IDs. They remain timing observations. Reading is local and read-only. The short-lived USB session and user markers are held in memory. Raw evidence stays in the app unless the user chooses to copy the redacted projection.
