using Ezlog.Core;

var checks = new (string Name, Action Run)[]
{
    ("Application reports require matching IDs and compatible outcomes", ApplicationReports),
    ("Windows problem reports explain known signatures and label unknown ones", ReportDescriptions),
    ("Repeated report entries group only with matching IDs and signatures", RepeatedReports),
    ("Timeline bursts preserve consecutive, same-source events and exact members", TimelineBursts),
    ("Event previews identify the affected item and carry useful facts", EventPreviews),
    ("Host failures identify the actual entry point without reading its arguments as workloads", HostedWorkloadChecks.Run),
    ("Statistics groups repeated events and retains exact nearby matches", GroupedStatistics),
    ("Nearby statistics keep exact results within one boot without allocating every pair", NearbyStatisticsChecks.Run),
    ("Diagnostic reports preserve consecutive Markdown headings", AnalysisReportChecks.Run),
    ("Cause analysis ranks recorded reasons and retains evidence for timing clues", CauseAnalysis),
    ("Graphics causes rank capture-time evidence ahead of possible explanations", GraphicsDiagnosisChecks.Run),
    ("Windows connectivity and device events preserve the original diagnostic evidence", NetworkDeviceChecks.Run),
    ("Managed crashes and deployment failures require exact companion evidence", AppDeploymentChecks.Run),
    ("Network stages and device recovery require matching identities", NetworkDeviceEvidenceChecks.Run),
    ("Print and protection use independent job, detection and activity identities", PrintProtectionChecks.Run),
    ("Sleep, memory tests and device storage facts preserve independent evidence", PowerMemoryStorageChecks.Run),
    ("Memory growth needs several samples from one process instance", MemoryGrowthChecks.Run),
    ("Diagnostic export preserves scoped records, source limits and evidence references", DiagnosticBundleChecks.Run),
    ("Cloud diagnostic evidence redacts private data and preserves cited provenance", DiagnosticCloudEvidenceChecks.Run),
    ("OpenAI diagnostics require completed evidence-backed responses", DiagnosticResponsesChecks.Run),
    ("Evidence keys deduplicate only repeats from the same log generation", EvidenceKeys),
    ("Provider, channel and version identify the event schema", SchemaIdentity),
    ("Grouping honors stable device identity and scoped search", DeviceIdentity),
    ("Shared text excludes raw data and local names", SharePrivacy),
    ("Statistics buckets and nearby matches point to exact incidents", PhotoEditorStatistics),
    ("Local day buckets handle daylight-saving transitions", DaylightSaving),
    ("Recovery durations require matching proven transitions", RecoveryDurations),
    ("Recovery durations exclude pairs that cross known collection or boot gaps", RecoveryCoverage),
    ("Embedded sleep times and ambiguous device starts are handled separately", SleepAndAmbiguity),
    ("Restarts and updates correlate only with independent identity evidence", BootAndUpdates),
    ("MSI outcomes follow their numeric installation status", MsiOutcomes),
    ("Coverage governs period comparisons and nearby denominators", ComparableCoverage),
    ("Preview data maps to the planned Photo Editor drill-down", DemoChecks.Run)
};
var failures = 0;
foreach (var check in checks)
{
    try
    {
        check.Run();
        Console.WriteLine($"PASS {check.Name}");
    }
    catch (Exception error)
    {
        failures++;
        Console.Error.WriteLine($"FAIL {check.Name}: {error.Message}");
    }
}

Console.WriteLine($"{checks.Length - failures}/{checks.Length} checks passed");
return failures == 0 ? 0 : 1;

static void ApplicationReports()
{
    const string reportId = "B50A1CAD-A27A-44B7-9BC4-5C452EC642C0";
    var crash = AppCrash(1, At(5), "Photo Editor", $"{{{reportId}}}");
    var report = Record("Application", "Windows Error Reporting", 1001, 2, At(5).AddMinutes(1),
        ("ReportId", reportId.ToLowerInvariant()), ("EventName", "APPCRASH"));
    var replay = report with { RecordId = 8, Timestamp = At(5).AddMinutes(3) };
    var other = report with { RecordId = 3, Fields = Fields(("ReportId", Guid.NewGuid().ToString()),
        ("EventName", "APPCRASH")) };
    var unrelatedType = report with { RecordId = 4, Fields = Fields(("ReportId", reportId),
        ("EventName", "AppHangB1")) };
    var laterCrash = AppCrash(5, At(5, 10), "Photo Editor", Guid.NewGuid().ToString());
    var blank = AppCrash(6, At(6), "", "");
    var hang = Record("Application", "Application Hang", 1002, 7, At(6), ("AppName", "Photo Editor"));
    var results = IncidentBuilder.Build([report, unrelatedType, crash, other, laterCrash, blank, hang, replay]);
    var incident = results.Single(item => item.Key == crash.Key);
    Expect(incident.Records.Select(item => item.RecordId).SequenceEqual([1L, 2L]), "Only corroborating report joins crash");
    Expect(results.Count == 7 && results.Single(item => item.Key == replay.Key).EarlierReportCount == 1,
        "A replay stays visible at its own time and does not become evidence of a new crash");
    Expect(results.Single(item => item.Key == laterCrash.Key).EntityKey == incident.EntityKey, "Repeated app grouped");
    Expect(results.Single(item => item.Key == blank.Key).EntityName is null, "Unknown app remains unknown");
    Expect(results.Single(item => item.Key == hang.Key).Kind == "App hang", "Hang separate from crash");
}

static void ReportDescriptions()
{
    var reports = new[]
    {
        Report(1, At(2), "LiveKernelEvent", ("P1", "141")),
        Report(2, At(2), "LiveKernelEvent", ("P1", "193")),
        Report(3, At(2), "StoreAgentInstallFailure1", ("P1", "Update;SearchForAllUpdates"), ("P2", "80073d02")),
        Report(4, At(2), "WindowsServicingFailureInfo", ("P2", "Error: 0x800F0915")),
        Report(5, At(2), "APPCRASH", ("P1", @"C:\Users\Private\editor.exe"), ("P4", "engine.dll"), ("P7", "c0000005")),
        Report(6, At(2), "MoAppHang", ("P1", "Contoso.Sync_1.2.3.4_neutral__publisher"), ("P2", "praid:Sync")),
        Report(7, At(2), "RADAR_PRE_LEAK_64", ("P1", "editor.exe")),
        Report(8, At(2), "AppTermFailureEvent"),
        Report(9, At(2), "crashpad_log", ("P1", "browser.exe"), ("P3", "OnLogonLaunchError|stable"), ("P4", "0x80070002")),
        Report(10, At(2), "ExampleDiagnostic"),
        Report(11, At(2), "") with { Provider = "Unmapped Provider", Id = 4321, Message = "First useful line\nMore source text" },
        Report(12, At(2), "LiveKernelEvent", ("P1", "999")),
        Report(13, At(2), "")
    };
    var incidents = IncidentBuilder.Build(reports).ToDictionary(item => item.Records[0].RecordId);
    Expect(incidents[1].Title == "Graphics engine timed out (0x141)" && incidents[1].Category == Categories.Display,
        "Use the documented meaning of the 0x141 live dump");
    Expect(incidents[2].Title == "Windows captured a graphics diagnostic (0x193)", "0x193 does not prove a timeout");
    Expect(incidents[3].Title == "Store app update blocked by files in use" &&
        incidents[3].Description.Contains("0x80073D02"), "Explain the deployment status");
    Expect(incidents[4].Title == "Windows repair files could not be found", "Explain the servicing status");
    Expect(incidents[5].Title == "Crash report for editor.exe" && incidents[5].Description.Contains("engine.dll") &&
        incidents[5].Description.Contains("0xC0000005") && !IncidentSummary.Create(incidents[5]).Contains("editor.exe"),
        "App report names the executable and fault clues while sharing stays redacted");
    Expect(incidents[6].Title == "App hang report for Contoso.Sync", "Packaged hang identifies the package");
    Expect(incidents[7].Title == "Possible memory leak in editor.exe", "Classify RADAR as a diagnostic hint");
    Expect(incidents[8].Title == "Windows could not end an unidentified app" && incidents[8].EntityName is null &&
        IncidentDescription.Create(incidents[8]).Preview.Contains("did not identify the app", StringComparison.Ordinal),
        "Explain that Windows could not identify the app in the Timeline and event details");
    var reportId = Guid.Parse("47acd218-b0a2-4c62-9f75-14d089c4c805");
    var termination = Report(14, At(2), "AppTermFailureEvent", ("ReportId", reportId.ToString()), ("P1", "unverified.exe"));
    var namedTermination = termination with
    {
        WerEvidence = new(reportId, "AppTermFailureEvent", At(2), @"C:\Program Files\Example\editor.exe", true)
    };
    var unnamed = IncidentBuilder.Build([termination]).Single();
    var (refreshed, _) = IncidentBuilder.RefreshDiagnosticEvidence([unnamed], [unnamed], [namedTermination]);
    var diagnosed = refreshed.Single();
    Expect(unnamed.EntityName is null && diagnosed.Key == unnamed.Key && diagnosed.EntityName == "editor.exe" &&
        diagnosed.Title == "Windows could not end editor.exe" &&
        IncidentDescription.Create(diagnosed).Details.Contains("Affected app: editor.exe"),
        "Identify the app from an exact matching Windows report, including after automatic diagnosis refresh");
    Expect(incidents[9].Title == "browser.exe failed to start at sign-in" &&
        incidents[9].Description.Contains("0x80070002"), "Translate a reporter's operation without claiming a crash");
    Expect(incidents[10].Title == "Windows Error Reporting · ExampleDiagnostic", "Unknown signature keeps the original type");
    Expect(incidents[11].Title == "Unmapped Provider · event 4321" &&
        incidents[11].Description.Contains("First useful line"), "Unknown record still shows its source and message");
    Expect(incidents[12].Title == "Windows kernel diagnostic (0x999)" && incidents[12].Category == Categories.Hardware,
        "Unknown kernel code stays visible and has no invented diagnosis");
    Expect(incidents[13].Title == "Windows Error Reporting · event 1001", "Missing signature still identifies the source");
}

static void RepeatedReports()
{
    const string id = "46c2f393-e427-4232-873c-4c25b0145ec7";
    var first = Report(1, At(1), "LiveKernelEvent", ("ReportId", id), ("P1", "141"), ("P2", "1"));
    var same = Report(2, At(3), "livekernelevent", ("ReportId", $"{{{id.ToUpperInvariant()}}}"), ("P1", "141"), ("P2", "1"));
    var changed = Report(3, At(3), "LiveKernelEvent", ("ReportId", id), ("P1", "141"), ("P2", "2"));
    var differentId = Report(4, At(3), "LiveKernelEvent", ("ReportId", Guid.NewGuid().ToString()), ("P1", "141"), ("P2", "1"));
    var noId = Report(5, At(3), "LiveKernelEvent", ("P1", "141"), ("P2", "1"));
    var differentGeneration = same with { Generation = "cleared", RecordId = 6 };
    var close = same with { RecordId = 7, Timestamp = same.Timestamp.AddSeconds(12) };
    var results = IncidentBuilder.Build([same, first, changed, differentId, noId, differentGeneration, close]);
    var incident = results.Single(item => item.Key == first.Key);
    Expect(results.Count == 7 && incident.Timestamp == first.Timestamp && !incident.IsRepeatedReport &&
        incident.Title == "Graphics engine timed out (0x141)", "The oldest report keeps its original row and timestamp");
    Expect(results.Single(item => item.Key == same.Key) is { IsRepeatedReport: true, EarlierReportCount: 1 } &&
        results.Single(item => item.Key == close.Key) is { IsRepeatedReport: true, EarlierReportCount: 1 } &&
        results.Where(item => item.Key != same.Key && item.Key != close.Key).All(item => item.EarlierReportCount == 0),
        "Recent sibling entries stay available separately while only the older exact report is counted in the note");
    var repeats = results.Where(item => item.Key == close.Key || item.Key == same.Key || item.Key == first.Key).ToArray();
    Expect(TimelineBurst.Group(repeats, TimeZoneInfo.Utc).Select(group => group.Incidents.Count).SequenceEqual([2, 1]),
        "Only the entries close together form an expandable Timeline burst");
}

static EventRecord Report(long recordId, DateTimeOffset time, string type, params (string, string)[] signature) =>
    Record("Application", "Windows Error Reporting", 1001, recordId, time, [("EventName", type), ..signature]);

static void TimelineBursts()
{
    Incident Hit(string id, DateTimeOffset time, string? entity, string kind = "Disk operation retried",
        string provider = "disk") =>
        new(id, time, Categories.Storage, kind, kind, entity, entity, "Windows retried a disk operation.",
            [Record("System", provider, 153, 1, time)]);

    var midnight = At(3);
    var scope = new[]
    {
        Hit("a", midnight.AddMinutes(6), "disk:0"),
        Hit("b", midnight.AddMinutes(6).AddSeconds(-15), "disk:0"),
        Hit("c", midnight.AddMinutes(6).AddSeconds(-20), "disk:1"),
        Hit("d", midnight.AddMinutes(6).AddSeconds(-25), "disk:0"),
        Hit("e", midnight.AddMinutes(3), "disk:0"),
        Hit("f", midnight.AddMinutes(2).AddSeconds(30), "disk:0", "Storage reset"),
        Hit("g", midnight.AddMinutes(2), "disk:0", provider: "storport"),
        Hit("h", midnight.AddMinutes(1).AddSeconds(30), "disk:0"),
        Hit("i", midnight.AddSeconds(20), null),
        Hit("j", midnight.AddSeconds(10), null),
        Hit("k", midnight.AddSeconds(-10), null)
    };
    var groups = TimelineBurst.Group(scope, TimeZoneInfo.Utc);
    Expect(groups.Select(group => group.Incidents.Count).SequenceEqual([2, 1, 1, 1, 1, 1, 1, 2, 1]),
        "Group only adjacent matches within thirty seconds, a day, a source and an entity");
    Expect(groups.SelectMany(group => group.Incidents).SequenceEqual(scope), "Every exact incident stays selectable in order");
    var prepend = Hit("new", midnight.AddMinutes(6).AddSeconds(15), "disk:0");
    var updated = TimelineBurst.Group([prepend, ..scope], TimeZoneInfo.Utc);
    Expect(updated[0].Key == groups[0].Key && updated[0].Incidents.Count == 3,
        "Receiving a newer adjacent event keeps the expansion key");
    var chain = new[] { prepend, scope[0], scope[1], scope[3] };
    Expect(TimelineBurst.Group(chain, TimeZoneInfo.Utc).Select(group => group.Incidents.Count).SequenceEqual([3, 1]) &&
        TimelineBurst.WithEarlierMatches(chain).SetEquals([prepend.Key]),
        "A chain of small gaps never hides distant events in one burst, and the newest row indicates earlier activity");
    var capture = Report(10, midnight.AddHours(2), "LiveKernelEvent", ("P1", "193"));
    var earlierCapture = capture with { RecordId = 11, GraphicsEvidence = new(midnight.AddDays(-2), [], null) };
    var laterCapture = capture with { GraphicsEvidence = new(midnight.AddDays(-1), [], null) };
    var reportingBurst = TimelineBurst.Group(IncidentBuilder.Build([earlierCapture, laterCapture]), TimeZoneInfo.Utc).Single();
    Expect(reportingBurst.Incidents.Count == 2 && reportingBurst.Incidents.All(item => item.Category == Categories.WindowsReporting),
        "A queue run groups reporting activity while each saved report remains individually inspectable");
}

static void EventPreviews()
{
    var crash = AppCrash(1, At(2), "Photo Editor") with
    {
        Fields = Fields(("AppName", "Photo Editor"), ("ModuleName", "render.dll"), ("ExceptionCode", "c0000005"))
    };
    var disk = Record("System", "disk", 153, 2, At(2), ("DiskNumber", "2"));
    var entries = IncidentBuilder.Build([crash, disk]).ToDictionary(item => item.Kind);
    var app = IncidentDescription.Create(entries["App crash"]);
    Expect(app.Preview.Contains("render.dll") && app.Details.Any(line => line.Contains("0xC0000005")) &&
        !app.Preview.Contains("Windows recorded an application crash"), "The row carries a crash clue");
    var storage = IncidentDescription.Create(entries["Disk operation retried"]);
    Expect(storage.Affected == "Disk 2" && storage.Preview.Contains("Disk 2") &&
        storage.Summary.Contains("first attempt"), "Identify the disk and explain what a retry means");
    Expect(IncidentDescription.Headline(entries["Disk operation retried"]) == "Windows retried an operation on Disk 2",
        "State what happened before recurrence information");
    Expect(IncidentSeverityClassifier.Classify(entries["App crash"]) == IncidentSeverity.Error &&
        IncidentSeverityClassifier.Classify(entries["Disk operation retried"]) == IncidentSeverity.Warning,
        "Distinguish a crash from a successful retry even when Windows did not supply a level");

    var unknown = Record("System", "Example provider", 999, 3, At(2), ("WindowsLevel", "4")) with
    {
        Message = "The device changed its configuration.\nVerbose provider details"
    };
    var routine = Record("ezlog/Device", "Ezlog.USB", 1, 4, At(2), ("WindowsLevel", "4"));
    var additional = IncidentBuilder.Build([unknown, routine]).ToDictionary(item => item.Kind);
    Expect(IncidentDescription.Headline(additional["Windows record"]) == "The device changed its configuration." &&
        IncidentSeverityClassifier.Classify(additional["Windows record"]) == IncidentSeverity.Information,
        "Use the readable event message and reported severity for unknown providers");
    Expect(IncidentSeverityClassifier.Classify(additional["USB connected"]) == IncidentSeverity.Routine,
        "A known routine connection does not need an information icon");
}

static void GroupedStatistics()
{
    var start = At(2, 10);
    var incidents = IncidentBuilder.Build([
        AppCrash(1, start, "Photo Editor"),
        AppCrash(2, start.AddSeconds(15), "Photo Editor"),
        Record("System", "Display", 4101, 3, start.AddSeconds(35)),
        Record("System", "Display", 4101, 4, start.AddSeconds(40))
    ]);
    var report = IncidentStatistics.Build(incidents, new DateRange(At(2), At(3)), Categories.Apps, null, TimeZoneInfo.Utc);
    var nearby = report.Nearby.Single();
    var group = nearby.Groups.Single();
    Expect(report.Count == 2 && report.EventGroups.Single().Incidents.Count == 2 &&
        nearby.Count == 2 && nearby.Matches.Count == 4 && group.PairCount == 4 &&
        group.SelectedCount == 2 && group.NearbyCount == 2 && group.Closest.Offset == TimeSpan.FromSeconds(20),
        "Two grouped crashes and two nearby recoveries retain all four pairs");
    Expect(group.Incidents.Select(item => item.Key).ToHashSet().SetEquals(incidents.Select(item => item.Key)),
        "Grouped analysis links to the exact events it describes");
    var errors = IncidentStatistics.Build(incidents, new DateRange(At(2), At(3)), "", null, TimeZoneInfo.Utc,
        severities: new HashSet<IncidentSeverity> { IncidentSeverity.Error });
    Expect(errors.Count == 2 && errors.Nearby.Single().Matches.Count == 4,
        "Severity narrows the counted events without dropping nearby context of a different severity");
    var warnings = IncidentStatistics.Build(incidents, new DateRange(At(2), At(3)), "", null, TimeZoneInfo.Utc,
        severities: new HashSet<IncidentSeverity> { IncidentSeverity.Warning });
    Expect(warnings.Count == 2 && warnings.IncidentKeys.Count == 2 && warnings.Buckets.Sum(bucket => bucket.Count) == 2,
        "Filtered totals, drill-down keys and chart buckets count the same severity");
    var both = IncidentStatistics.Build(incidents, new DateRange(At(2), At(3)), "", null, TimeZoneInfo.Utc,
        severities: new HashSet<IncidentSeverity> { IncidentSeverity.Error, IncidentSeverity.Warning });
    var none = IncidentStatistics.Build(incidents, new DateRange(At(2), At(3)), "", null, TimeZoneInfo.Utc,
        severities: new HashSet<IncidentSeverity>());
    Expect(both.Count == 4 && none.Count == 0, "Several checked severities are inclusive, and no checks show no events");
}

static void CauseAnalysis()
{
    var crashTime = At(2, 10);
    var crash = AppCrash(1, crashTime, "Photo Editor") with
    {
        Fields = Fields(("AppName", "Photo Editor"), ("ModuleName", "render.dll"), ("ExceptionCode", "c0000005"))
    };
    var recovery = Record("System", "Display", 4101, 2, crashTime.AddSeconds(-20));
    var after = recovery with { RecordId = 3, Timestamp = crashTime.AddSeconds(5) };
    var earlierCrash = crash with { RecordId = 4, Timestamp = crashTime.AddHours(-2) };
    var unrelatedCrash = crash with { RecordId = 5, Timestamp = crashTime.AddHours(-3),
        Fields = Fields(("AppName", "Another App"), ("ModuleName", "render.dll"), ("ExceptionCode", "c0000005")) };
    var replayed = Report(6, crashTime.AddDays(-1), "LiveKernelEvent", ("ReportId", "b50a1cad-a27a-44b7-9bc4-5c452ec642c0"), ("P1", "141"));
    var relog = replayed with { RecordId = 7, Timestamp = crashTime.AddSeconds(-8) };
    var source = IncidentBuilder.Build([crash, recovery, after, earlierCrash, unrelatedCrash, replayed, relog]);
    var selected = source.Single(item => item.Key == crash.Key);
    var findings = IncidentAnalysis.Analyze(source, [selected], new DateRange(At(2), At(3)));
    Expect(findings[0].Basis == CauseBasis.Recorded && findings[0].Title == "Invalid memory access", "A recorded exception ranks first");
    var pattern = findings.Single(item => item.Basis == CauseBasis.Recurring);
    Expect(pattern.IncidentKeys.ToHashSet().SetEquals([crash.Key, earlierCrash.Key]), "Match recurring faults by exact app and signature");
    var timing = findings.Single(item => item.Basis == CauseBasis.Timing);
    Expect(timing.IncidentKeys.ToHashSet().SetEquals([crash.Key, recovery.Key]),
        "Only the preceding diagnostic contributes; later events and replayed reports do not establish sequence");
    Expect(timing.AffectedCount == 1, "Count distinct selected incidents");
    var assessment = DiagnosticAssessment.Build([selected], source, findings);
    Expect(assessment.Symptoms[0].Title == "Photo Editor closed unexpectedly" &&
        assessment.DiagnosticClues.Any(item => item.Title == "Windows recovered the graphics driver"),
        "Show the selected symptom first and identify the specific earlier clue");
    Expect(assessment.RecordedFailures.Single().Title == "Invalid memory access" &&
        assessment.Patterns.Single().Title == "Recurring fault in render.dll",
        "Show the crash mechanism and repeated fault separately from candidate causes");
    Expect(assessment.Causes is [{ Support: FindingSupport.Limited }] &&
        assessment.Causes[0].Finding == timing,
        "A nearby event remains a limited lead even when Windows recorded the failure mechanism");

    var restart = IncidentBuilder.Build([
        Record("System", "Microsoft-Windows-Kernel-Power", 41, 8, At(2), ("BugcheckCode", "0"))
    ]);
    Expect(IncidentAnalysis.Analyze(restart, restart, new DateRange(At(2), At(3))).Count == 0,
        "An unclean restart alone does not identify a power failure");
}

static void EvidenceKeys()
{
    var crash = AppCrash(1, At(1), "Photo Editor") with { Generation = "first" };
    var duplicate = crash with { Message = "a newer rendering of the same event" };
    var reused = crash with { Generation = "second", Timestamp = At(2) };
    var results = IncidentBuilder.Build([crash, duplicate, reused]);
    Expect(results.Count == 2, "Native duplicate suppressed within generation only");
}

static void SchemaIdentity()
{
    var original = AppCrash(1, At(1), "Photo Editor");
    var lookalikes = new[]
    {
        original with { Provider = "Unrelated" },
        original with { Channel = "System" },
        original with { Version = 99, RecordId = 2 }
    };
    Expect(IncidentBuilder.Build(lookalikes).All(item => item.Kind != "App crash"), "ID alone cannot select a schema");
}

static void DeviceIdentity()
{
    var one = Usb(1, At(5), 1, "key1", "Headset");
    var another = Usb(2, At(5), 1, "key2", "Headset");
    var loss = Usb(3, At(6), 2, "key1", "Headset");
    var results = IncidentBuilder.Build([one, another, loss]);
    var range = new DateRange(At(1), At(8));
    var grouped = IncidentStatistics.Build(results, range, Categories.Devices, null, TimeZoneInfo.Utc);
    Expect(grouped.Contributors.Select(item => item.Count).SequenceEqual([2, 1]), "Identical names remain distinct");
    var focused = IncidentStatistics.Build(results, range, Categories.Devices, "key1", TimeZoneInfo.Utc);
    Expect(focused.IncidentKeys.Count == 2 && !focused.IncidentKeys.Contains(another.Key), "Selection returns exact keys");
}

static void SharePrivacy()
{
    var crash = AppCrash(1, At(5), "SECRETUSER") with
    {
        Message = @"C:\Users\SECRETUSER SSID-PRIVATE 203.0.113.1",
        Xml = "<Device>SECRET-SERIAL</Device>"
    };
    var opaque = Record("private-ssid", "private-username", 12, 4, At(5));
    var summary = IncidentSummary.Create(IncidentBuilder.Build([crash]).Single());
    var unknown = IncidentSummary.Create(IncidentBuilder.Build([opaque]).Single());
    Expect(summary.Contains("1000") && summary.Contains("2026-12-05"), "Source event ID and time survive");
    Expect(!summary.Contains("SECRET") && !summary.Contains("PRIVATE") && !summary.Contains("203.0.113.1"), "Personal data omitted");
    Expect(!unknown.Contains("private", StringComparison.OrdinalIgnoreCase), "Arbitrary sources are not shared");
}

static void PhotoEditorStatistics()
{
    var records = new List<EventRecord>
    {
        AppCrash(1, At(4), "Photo Editor"),
        AppCrash(2, At(7), "Photo Editor"),
        AppCrash(3, At(7, 10), "Photo Editor"),
        AppCrash(4, At(8), "Photo Editor"),
        AppCrash(5, At(9), "Photo Editor"),
        AppCrash(6, At(9, 10), "Photo Editor"),
        AppCrash(7, At(9, 20), "Photo Editor"),
        AppCrash(8, At(9), "Other"),
        Record("System", "Display", 4101, 11, At(4).AddMinutes(-4)),
        Record("System", "Display", 4101, 12, At(4).AddMinutes(-2)),
        Record("System", "Display", 4101, 13, At(7, 10).AddMinutes(3)),
        Record("System", "Display", 4101, 14, At(9, 20).AddMinutes(1)),
        Record("System", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, 15, At(4).AddMinutes(1)),
        Record("System", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, 16, At(8).AddMinutes(-1))
    };
    var incidents = IncidentBuilder.Build(records);
    var app = incidents.Single(item => item.Key == records[0].Key);
    var report = IncidentStatistics.Build(incidents, new(At(3), At(10)), Categories.Apps, app.EntityKey, TimeZoneInfo.Utc);
    Expect(report.Count == 7 && report.AffectedDays == 4, "Expected seven crashes over four dates");
    Expect(report.Buckets.Select(bucket => bucket.Count).SequenceEqual([0, 1, 0, 0, 2, 1, 3]), "Expected chart values");
    var graphics = report.Nearby.Single(item => item.Kind == "Graphics driver recovery");
    Expect(graphics.Count == 3 && graphics.Before == 1 && graphics.After == 2, "Distinct nearby incidents with signed sides");
    Expect(graphics.Matches.Count == 4 && graphics.Matches.Any(match => match.Offset.TotalMinutes == -4), "Exact evidence preserved");
    Expect(report.Nearby.Single(item => item.Kind == "Low virtual memory").Count == 2, "Memory proximity count");
}

static void DaylightSaving()
{
    var zone = TimeZoneInfo.FindSystemTimeZoneById("W. Europe Standard Time");
    var start = new DateTimeOffset(2026, 10, 25, 0, 0, 0, TimeSpan.FromHours(2));
    var first = start.AddHours(2.5);
    var second = first.AddHours(1);
    var incidents = IncidentBuilder.Build([AppCrash(1, first, "A"), AppCrash(2, second, "A")]);
    var range = new DateRange(start, start.AddHours(6));
    var report = IncidentStatistics.Build(incidents, range, Categories.Apps, null, zone);
    var hours = report.Buckets.Where(bucket => bucket.Count == 1).ToArray();
    Expect(hours.Length == 2 && hours[0].Label != hours[1].Label, "Repeated local hour remains distinguishable");
}

static void RecoveryDurations()
{
    var incidents = IncidentBuilder.Build([
        Usb(1, At(5), 2, "key1", "Headset"),
        Usb(2, At(5, 1), 2, "key2", "Headset"),
        Usb(3, At(5, 2), 1, "key1", "Headset"),
        Usb(4, At(5, 4), 1, "", "Unknown device")
    ]);
    var report = IncidentStatistics.Build(incidents, new(At(1), At(8)), Categories.Devices, null, TimeZoneInfo.Utc);
    Expect(report.Recovery.Completed.Count == 1 && report.Recovery.Unknown == 1, "Only matching stable device gets recovery");
    Expect(report.Recovery.Median == TimeSpan.FromHours(2), "Observed elapsed time");
}

static void RecoveryCoverage()
{
    var stopped = Usb(1, At(5), 2, "key1", "Headset");
    var returned = Usb(2, At(5, 2), 1, "key1", "Headset");
    var boot = Record("System", "Microsoft-Windows-Kernel-General", 12, 3, At(5, 1));
    var range = new DateRange(At(4), At(6));
    var sameBoot = IncidentBuilder.Build([stopped, returned]);
    var healthy = new SourceCoverage("ezlog/Device", At(4), null);
    var gap = healthy with { Limitation = "Live updates paused." };
    var partial = IncidentStatistics.Build(sameBoot, range, Categories.Devices, null, TimeZoneInfo.Utc,
        coverage: [gap], loadedRange: range);
    Expect(partial.Recovery.Completed.Count == 0 && partial.Recovery.Unknown == 1, "Known source gap breaks the pair");
    var complete = IncidentStatistics.Build(sameBoot, range, Categories.Devices, null, TimeZoneInfo.Utc,
        coverage: [healthy], loadedRange: range);
    Expect(complete.Recovery.Completed.Count == 1, "Continuous coverage supports the pair");
    var crossedBoot = IncidentStatistics.Build(IncidentBuilder.Build([stopped, boot, returned]), range,
        Categories.Devices, null, TimeZoneInfo.Utc, coverage: [healthy], loadedRange: range);
    Expect(crossedBoot.Recovery.Completed.Count == 0 && crossedBoot.Recovery.Unknown == 1, "Reboot breaks the pair");
}

static void SleepAndAmbiguity()
{
    var sleep = Record("System", "Microsoft-Windows-Power-Troubleshooter", 1, 1, At(5, 3),
        ("SleepTime", "2026-12-05T00:00:00Z"), ("WakeTime", "2026-12-05T03:00:00Z"));
    var uncertain = sleep with { RecordId = 2, Fields = Fields(("SleepTime", "2026-12-05T04:00:00Z"),
        ("WakeTime", "2026-12-05T02:00:00Z")) };
    var range = new DateRange(At(4), At(6));
    var incidents = IncidentBuilder.Build([sleep, uncertain, Usb(3, At(5, 0), 2, "key1", "Headset"),
        Usb(4, At(5, 1), 2, "key1", "Headset"), Usb(5, At(5, 2), 1, "key1", "Headset")]);
    var sleeps = IncidentStatistics.Build(incidents, range, Categories.Power, null, TimeZoneInfo.Utc).Recovery;
    Expect(sleeps.Completed.Count == 1 && sleeps.Unknown == 1, "Only a valid embedded sleep pair produces a duration");
    Expect(sleeps.Median == TimeSpan.FromHours(3), "Duration comes from source payload");
    var returns = IncidentStatistics.Build(incidents, range, Categories.Devices, null, TimeZoneInfo.Utc).Recovery;
    Expect(returns.Completed.Count == 0 && returns.Unknown == 2, "Overlapping starts cannot be attributed to one return");
}

static void BootAndUpdates()
{
    var boot = Record("System", "Microsoft-Windows-Kernel-General", 12, 1, At(5));
    var restart = Record("System", "Microsoft-Windows-Kernel-Power", 41, 2, At(5).AddSeconds(5));
    var stop = Record("System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, 3, At(5).AddSeconds(30),
        ("param1", "0x0000003b (0x1234, 0x5678)")) with { Version = 1 };
    var outOfBoot = stop with { RecordId = 4, Timestamp = At(5, 1) };
    const string provider = "Microsoft-Windows-WindowsUpdateClient";
    var outcome = Record("System", provider, 19, 5, At(5, 2), ("updateGuid", "870e093f-f81f-4949-9bbc-a7a863e61f30"),
        ("updateRevisionNumber", "2"), ("updateTitle", "Example update (KB1234567)"));
    var duplicate = outcome with { Channel = provider + "/Operational", RecordId = 6 };
    var subsequent = duplicate with { RecordId = 7, Timestamp = At(5, 3) };
    var results = IncidentBuilder.Build([boot, restart, stop, outOfBoot, outcome, duplicate, subsequent]);
    var grouped = results.Single(item => item.Key == restart.Key);
    Expect(grouped.Records.Count == 3 && grouped.Description.Contains("0x0000003B", StringComparison.OrdinalIgnoreCase),
        "Boot report enriches the proven restart");
    Expect(results.Single(item => item.Key == outOfBoot.Key).Records.Count == 1, "Later stop report stays independent");
    Expect(results.Count(item => item.Kind == "Update installed") == 2 &&
        results.Single(item => item.Key == outcome.Key).Records.Count == 2, "Cross-channel duplicate only");
}

static void MsiOutcomes()
{
    const string product = "{1DF15C11-4177-49AA-9B9D-3D1206593ABD}";
    var failed = Record("Application", "MsiInstaller", 1033, 1, At(5), ("param1", "Example package"),
        ("param3", "1033"), ("param4", "1603"), ("param5", "Example maker"));
    var succeeded = failed with { RecordId = 2, Fields = Fields(("param1", "Example package"), ("param4", "0"),
        ("MsiProductCode", product), ("ExecutionProcessId", "77")) };
    var outcome = Record("Application", "MsiInstaller", 11707, 3, At(5).AddMilliseconds(-100),
        ("MsiProductCode", product.ToLowerInvariant()), ("ExecutionProcessId", "77"));
    var otherProcess = outcome with { RecordId = 4, Fields = Fields(("MsiProductCode", product),
        ("ExecutionProcessId", "88")) };
    var incidents = IncidentBuilder.Build([failed, succeeded, outcome, otherProcess]);
    Expect(incidents.Single(item => item.Key == failed.Key).Kind == "Software install failed", "Installer error determines outcome");
    var joined = incidents.Single(item => item.Key == succeeded.Key);
    Expect(joined.Kind == "Software installed", "Zero equals success");
    Expect(joined.Records.Count == 2 && incidents.Count == 3 && incidents.Any(item => item.Key == otherProcess.Key),
        "Only same product and process outcome is supporting evidence");
}

static void ComparableCoverage()
{
    var incidents = IncidentBuilder.Build([AppCrash(1, At(7), "A"), AppCrash(2, At(4), "A"),
        Record("System", "Display", 4101, 3, At(7).AddMinutes(1))]);
    var range = new DateRange(At(6), At(9));
    var limits = new SourceCoverage[] { new("Application", At(5), null), new("System", At(7), null) };
    var report = IncidentStatistics.Build(incidents, range, Categories.Apps, null, TimeZoneInfo.Utc,
        coverage: limits, loadedRange: new(At(3), At(9)));
    Expect(report.Comparison is null, "Comparison withheld for truncated prior period");
    Expect(report.Nearby.Single().FullyCovered is 0, "Full proximity window unavailable");
    var covered = IncidentStatistics.Build(incidents, range, Categories.Apps, null, TimeZoneInfo.Utc,
        coverage: [new("Application", At(3), null), new("System", At(3), null)], loadedRange: new(At(3), At(9)));
    Expect(covered.Comparison?.PreviousCount == 1, "Comparable prior count available when coverage known");
    Expect(covered.Nearby.Single().FullyCovered is 1, "Both sides of the time window are available");
}

static DateTimeOffset At(int day, int hour = 0) => new(2026, 12, day, hour, 0, 0, TimeSpan.Zero);
static void Expect(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}
static IReadOnlyDictionary<string, string> Fields(params (string Name, string Value)[] fields) =>
    fields.ToDictionary(field => field.Name, field => field.Value, StringComparer.OrdinalIgnoreCase);
static EventRecord Record(string channel, string provider, int id, long recordId, DateTimeOffset timestamp,
    params (string Name, string Value)[] fields) => new(channel, provider, id, 0, recordId, timestamp, Fields(fields));
static EventRecord AppCrash(long recordId, DateTimeOffset timestamp, string app, string report = "") =>
    Record("Application", "Application Error", 1000, recordId, timestamp, ("AppName", app), ("IntegratorReportId", report));
static EventRecord Usb(long recordId, DateTimeOffset timestamp, int id, string key, string name) =>
    Record("ezlog/Device", "Ezlog.USB", id, recordId, timestamp, ("DeviceKey", key), ("DeviceName", name));
