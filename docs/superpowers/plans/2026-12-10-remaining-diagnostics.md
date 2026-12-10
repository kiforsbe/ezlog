# Remaining Windows diagnostics implementation plan

Implement the remaining evidence rules in [the diagnostic research](../../diagnostic-research.md). Keep event interpretation and cause ranking in Core. Keep native logs, local system queries and optional debugger access in Windows. Render the findings through the existing Timeline and Statistics panels. Continue using the locked dependencies and local Git milestones.

- [x] Interpret .NET Runtime 1026 and AppX Deployment 401/404. Correlate runtime records by faulting process ID, executable, and short time window. Correlate package failures by activity, package identity, and error code. Show exceptions and specific deployment reasons as symptoms and findings.
- [x] Read accessible Windows Error Reporting metadata by confirmed report ID, extract relevant servicing evidence from the local CBS log, and check accessible graphics dumps and PCIe evidence. Distinguish reliable capture times, driver and process context, and incomplete evidence.
- [x] Use association and authentication failure stages, network interface identities, DNS and DHCP outcomes, and same-device PnP retry or recovery to explain interruptions.
- [x] Add independent evidence for unexpected restarts, storage retries and filesystem errors, sleep capabilities, and the result and coverage of Windows memory tests.
- [x] Add spooler error details and job correlation, Defender actions paired to detections, and App Control signature evidence paired to the policy decision.
- [x] Verify matches and exclusions with regression cases, compare collection with the installed Windows logs, exercise the native WinUI view, and audit the research against the implemented evidence before closing the goal.

The build, Core and Windows verification suites, and native demo and live-history smoke tests passed. Live checks confirmed 11 AppX event pairs and three CBS matches. The standard account had no accessible matching WER metadata or graphics dump. The corresponding rules were exercised with fixtures. The printer Operational channel was disabled on this PC.
