using Ezlog.Core;

internal static class GraphicsDiagnosisChecks
{
    public static void Run()
    {
        var capture = new DateTimeOffset(2026, 8, 4, 16, 45, 0, TimeSpan.Zero);
        var logged = capture.AddSeconds(15);
        var replayTime = capture.AddMonths(4);
        const string reportId = "b50a1cad-a27a-44b7-9bc4-5c452ec642c0";
        const string files = @"\\?\C:\Windows\LiveKernelReports\WATCHDOG\WATCHDOG-20260804-1645.dmp";
        var report = new EventRecord("Application", "Windows Error Reporting", 1001, 0, 1, logged,
            new Dictionary<string, string>
            {
                ["EventName"] = "LiveKernelEvent", ["P1"] = "141", ["ReportId"] = reportId, ["AttachedFiles"] = files
            });
        var error = new EventRecord("System", "nvlddmkm", 13, 0, 2, capture.AddSeconds(-4),
            new Dictionary<string, string> { ["param3"] = "Graphics SM Warp Exception: Misaligned Address" });
        var replayTimeWake = new EventRecord("System", "Microsoft-Windows-Kernel-Power", 107, 0, 3,
            replayTime.AddSeconds(-5), new Dictionary<string, string>());
        var range = new DateRange(logged.AddDays(-7), logged.AddSeconds(1));

        if (GraphicsReportEvidence.ReadCaptureHint(report, TimeZoneInfo.Utc) != capture)
            throw new InvalidOperationException("The capture hint must come from the attached WATCHDOG name.");
        if (GraphicsReportEvidence.ReadCaptureHint(report with
            {
                Fields = new Dictionary<string, string>(report.Fields)
                {
                    ["AttachedFiles"] = files + "\n" + files.Replace("1645", "1646")
                }
            }, TimeZoneInfo.Utc) is not null)
            throw new InvalidOperationException("Conflicting capture times must stay unresolved.");

        report = report with { GraphicsEvidence = new(capture, [error], null) };
        var incidents = IncidentBuilder.Build([report, replayTimeWake]);
        var target = incidents.Single(item => item.Key == report.Key);
        var findings = IncidentAnalysis.Analyze(incidents, [target], range);
        if (findings.FirstOrDefault() is not { Basis: CauseBasis.Corroborated } first || !first.Title.Contains("NVIDIA") ||
            findings[0].EvidenceRecords?.Single().Key != error.Key ||
            findings.Any(item => item.Title.Contains("resume", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Rank the recorded NVIDIA error first and ignore events near the repost.");
        var assessment = DiagnosticAssessment.Build([target], incidents, findings);
        if (assessment.Causes is not [{ Support: FindingSupport.Moderate }] ||
            assessment.Signals.Single().Records.Single().Key != error.Key ||
            assessment.RecordedFailures.Single().Title != "Graphics work did not finish in time")
            throw new InvalidOperationException("A graphics timeout is recorded, while a matched driver error supports a lead without identifying the failing component.");

        var unknown = report with
        {
            Fields = new Dictionary<string, string>(report.Fields) { ["P1"] = "193", ["P2"] = "80e" },
            GraphicsEvidence = new(capture, [], null)
        };
        var incident = IncidentBuilder.Build([unknown]).Single();
        if (IncidentAnalysis.Analyze([incident], [incident], range).Count != 0)
            throw new InvalidOperationException("An undocumented 0x193 reason without companion evidence cannot identify a likely cause.");

        var boot = new EventRecord("System", "Microsoft-Windows-Kernel-General", 12, 0, 4, capture.AddSeconds(1),
            new Dictionary<string, string>());
        var ambiguous = IncidentBuilder.Build([report with { GraphicsEvidence = new(capture, [error, boot], null) }]).Single();
        if (IncidentAnalysis.Analyze([ambiguous], [ambiguous], range).Any(item => item.Role == FindingRole.PossibleCause))
            throw new InvalidOperationException("A boot in the capture minute makes historical associations ambiguous.");

        var app = new EventRecord("Application", "Application Error", 1000, 0, 5, capture.AddSeconds(-1),
            new Dictionary<string, string> { ["ExceptionCode"] = "0x887A0020" });
        var dxgi = IncidentBuilder.Build([unknown with { GraphicsEvidence = new(capture, [app], null) }]).Single();
        if (IncidentAnalysis.Analyze([dxgi], [dxgi], range).SingleOrDefault() is not
            { Basis: CauseBasis.Corroborated, Title: "Possible internal graphics driver error" })
            throw new InvalidOperationException("A DXGI internal-driver error can corroborate an otherwise unexplained graphics capture.");

        var endpoint = new EventRecord("System", "Microsoft-Windows-WHEA-Logger", 17, 1, 6, capture,
            new Dictionary<string, string> { ["ValidBits"] = "0x9", ["PortType"] = "0", ["ClassCode"] = "0x030000" });
        var hardware = IncidentBuilder.Build([unknown with { GraphicsEvidence = new(capture, [endpoint], null) }]).Single();
        if (IncidentAnalysis.Analyze([hardware], [hardware], range).SingleOrDefault() is not
            { Basis: CauseBasis.Timing, Title: "Possible PCIe communication error at a display adapter" })
            throw new InvalidOperationException("A validated PCIe display endpoint supports a hardware timing clue.");
        var bridge = endpoint with { Fields = new Dictionary<string, string>(endpoint.Fields) { ["PortType"] = "4" } };
        var rootPort = IncidentBuilder.Build([unknown with { GraphicsEvidence = new(capture, [bridge], null) }]).Single();
        if (IncidentAnalysis.Analyze([rootPort], [rootPort], range).Count != 0)
            throw new InvalidOperationException("A root port does not identify a display endpoint.");

        var original = new EventRecord(GraphicsReportEvidence.KernelReportChannel, GraphicsReportEvidence.KernelReportProvider,
            1002, 0, 7, capture.AddSeconds(12), new Dictionary<string, string>
            {
                ["ReportId"] = "WATCHDOG-20260804-1645.dmp", ["ComponentName"] = "WATCHDOG", ["Status"] = "0"
            });
        var replay = report with { RecordId = 8, Timestamp = replayTime, GraphicsEvidence = new(capture, [original, error], null) };
        var replayAgain = replay with { RecordId = 9, Timestamp = replayTime.AddHours(4) };
        var activity = IncidentBuilder.Build([report, replay, replayAgain]);
        var replayEntry = activity.Single(item => item.Key == replay.Key);
        var recent = new DateRange(replayTime, replayTime.AddDays(1));
        if (activity.Count != 3 || replayEntry.Category != Categories.WindowsReporting ||
            replayEntry.OriginalGraphicsCaptureKey != original.Key ||
            IncidentSeverityClassifier.Classify(replayEntry) != IncidentSeverity.Information ||
            IncidentStatistics.Build(activity, recent, Categories.Display, null, TimeZoneInfo.Utc).Count != 0 ||
            IncidentStatistics.Build(activity, range, Categories.Display, null, TimeZoneInfo.Utc).Count != 1)
            throw new InvalidOperationException("Queue processing is informational and links to the original capture without increasing Display counts.");

        var unverified = IncidentBuilder.Build([replay with { GraphicsEvidence = new(capture, [error], null) }]).Single();
        if (unverified.Category != Categories.WindowsReporting || unverified.OriginalGraphicsCaptureKey is not null)
            throw new InvalidOperationException("An old capture reference without the original record cannot create a confirmed capture or link.");
    }
}
