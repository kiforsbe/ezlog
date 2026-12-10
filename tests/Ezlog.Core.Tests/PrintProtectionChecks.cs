using Ezlog.Core;

internal static class PrintProtectionChecks
{
    private const string Print = "Microsoft-Windows-PrintService";
    private const string Defender = "Microsoft-Windows-Windows Defender";
    private const string CodeIntegrity = "Microsoft-Windows-CodeIntegrity";
    private const string Exact = "64657561-269c-450f-9f8c-f2f6d5fee8ca";
    private const string Different = "f375f4e3-1bd9-4be7-9e03-ee6770b09879";
    private static readonly DateTimeOffset Start = new(2026, 12, 10, 14, 0, 0, TimeSpan.Zero);

    public static void Run()
    {
        PrintJobs();
        AppControl();
        DefenderActions();
    }

    private static void PrintJobs()
    {
        var processing = Record(Print, 842, 1, ("Printer", "East queue"), ("JobId", "7"), ("Error", "0x0"));
        var completion = Record(Print, 307, 2, ("Param5", "east queue"), ("Param1", "007"), ("Param8", "2"));
        var wrongQueue = Record(Print, 842, 3, ("Printer", "West queue"), ("JobId", "7"), ("Error", "0x0"));
        var wrongJob = Record(Print, 842, 4, ("Printer", "East queue"), ("JobId", "8"), ("Error", "0x0"));
        var adminFailure = Record(Print, 372, 5, ("Param3", "East queue"), ("Param1", "7"), ("Param10", "5"),
            ("Param11", "Access is denied."));
        var filterFailure = Record(Print, 824, 6, ("PrintQueue", "West queue"), ("JobId", "9"),
            ("ErrorInfo", "filter pipeline stopped"));
        var processorFailure = Record(Print, 842, 7, ("Printer", "West queue"), ("JobId", "9"), ("Error", "0x5"));
        var items = IncidentBuilder.Build([processing, completion, wrongQueue, wrongJob, adminFailure, filterFailure, processorFailure]);
        var completed = items.Single(item => item.Key == completion.Key);
        Require(completed.Records.Select(record => record.Key).SequenceEqual([completion.Key, processing.Key]),
            "The print completion should join only the record with the same queue and job.");
        Require(completed.Description.Contains("spooler", StringComparison.OrdinalIgnoreCase) && Findings(completed).Count == 0,
            "Successful processing at the spooler should not produce a fault finding.");
        var failed = items.Single(item => item.Key == adminFailure.Key);
        Require(failed.Records.Count == 1 && failed.Description.Contains("Win32") &&
            failed.Description.Contains("Access is denied") && Findings(failed).Single().Basis == CauseBasis.Recorded,
            "Admin 372 has a print-processor error but its document payload cannot identify a job.");
        var pipeline = items.Single(item => item.Key == filterFailure.Key);
        Require(pipeline.Records.Count == 2 && Findings(pipeline).Any(finding =>
                finding.EvidenceRecords?.SingleOrDefault()?.Key == processorFailure.Key),
            "Exact job evidence should retain the processor's Win32 failure alongside the pipeline failure.");

        var boot = new EventRecord("System", "Microsoft-Windows-Kernel-General", 12, 0, 100,
            Start.AddSeconds(1.5), new Dictionary<string, string>());
        Require(IncidentBuilder.Build([processing, boot, completion]).Count == 3,
            "Print job numbers can be reused after a boot.");
        Require(IncidentBuilder.Build([processing, completion, completion with { RecordId = 10 }]).Count == 3,
            "A processor record must stay separate if it could belong to two completions.");

        var stats = IncidentStatistics.Build(items, new(Start, Start.AddMinutes(1)), Categories.Printing, null,
            TimeZoneInfo.Utc, coverage: [new(Print + "/Admin", Start.AddMinutes(-1), null),
                new(Print + "/Operational", null, "Windows has disabled this channel.")],
            loadedRange: new(Start.AddMinutes(-1), Start.AddMinutes(1)));
        Require(stats.Comparison is null, "Disabled Print Operational history prevents a comparable print series.");
    }

    private static void AppControl()
    {
        var audit = Record(CodeIntegrity, 3076, 1, ("SystemActivityId", Exact), ("File Name", @"\Device\Volume1\tool.exe"));
        var enforced = Record(CodeIntegrity, 3077, 2, ("SystemActivityId", $"{{{Exact.ToUpperInvariant()}}}"),
            ("File Name", @"\Device\Volume1\tool.exe"));
        var signature = Record(CodeIntegrity, 3089, 3, ("SystemActivityId", Exact), ("TotalSignatureCount", "1"),
            ("PublisherName", "Example Publisher"), ("VerificationError", "21"));
        var unrelated = Record(CodeIntegrity, 3089, 4, ("SystemActivityId", Different), ("TotalSignatureCount", "0"));
        var invalid = Record(CodeIntegrity, 3089, 5, ("SystemActivityId", Exact), ("TotalSignatureCount", "2")) with { Version = 9 };
        var items = IncidentBuilder.Build([audit, enforced, signature, unrelated, invalid]);
        foreach (var decision in items.Where(item => item.Key == audit.Key || item.Key == enforced.Key))
        {
            Require(decision.Records.Select(record => record.Key).SequenceEqual([decision.Key, signature.Key]) &&
                decision.Description.Contains("Example Publisher"),
                "Both policy decisions should show only signature evidence with the same ActivityID and a known schema.");
        }
        var audited = items.Single(item => item.Key == audit.Key);
        Require(audited.Description.Contains("would have blocked") && Findings(audited).Count == 0,
            "An audit decision describes a hypothetical block.");
        var blocked = items.Single(item => item.Key == enforced.Key);
        Require(Findings(blocked).Single().EvidenceRecords?.Single().Key == signature.Key,
            "An enforced block should be supported by its matching signature evidence.");
        Require(Findings(items.Single(item => item.Key == unrelated.Key)).Count == 0,
            "An unsigned record alone does not establish a block.");
    }

    private static void DefenderActions()
    {
        var detection = Record(Defender, 1116, 1, ("Detection ID", Exact), ("Threat Name", "Example threat"));
        var failed = Record(Defender, 1119, 2, ("Detection ID", Exact), ("Action Name", "Remove"), ("Error Code", "0x80070005"));
        var quarantine = Record(Defender, 1117, 3, ("Detection ID", $"{{{Exact.ToUpperInvariant()}}}"),
            ("Action Name", "Quarantine"), ("Error Code", "0x00000000"));
        var allow = Record(Defender, 1117, 4, ("Detection ID", Different), ("Threat Name", "Example threat"), ("Action Name", "Allow"));
        var unscoped = Record(Defender, 1117, 5, ("Threat Name", "Example threat"), ("Action Name", "Remove"));
        var conflicting = Record(Defender, 1117, 6, ("Detection ID", Different), ("Action Name", "Block"), ("Error Code", "0x80070005"));
        var localized = Record(Defender, 1117, 7, ("Detection ID", Different), ("Action ID", "2"),
            ("Action Name", "Quarantäne"), ("Error Code", "0"));
        var items = IncidentBuilder.Build([detection, failed, quarantine, allow, unscoped, conflicting, localized]);
        var outcome = items.Single(item => item.Key == quarantine.Key);
        Require(outcome.Records.Select(record => record.Key).SequenceEqual([quarantine.Key, detection.Key, failed.Key]) &&
            outcome.Description.Contains("0x80070005") && Findings(outcome).Any(finding => finding.Title.Contains("quarantined")),
            "Keep the exact Defender detection, failed attempt and successful quarantine together.");
        Require(items.Single(item => item.Key == allow.Key).Description.Contains("allowed", StringComparison.OrdinalIgnoreCase) &&
            Findings(items.Single(item => item.Key == allow.Key)).Count == 0 &&
            Findings(items.Single(item => item.Key == unscoped.Key)).Count == 0 &&
            Findings(items.Single(item => item.Key == conflicting.Key)).Count == 0,
            "Allow, unidentified actions, and a conflicting HRESULT must not produce remediation findings.");
        Require(Findings(items.Single(item => item.Key == localized.Key)).Single().Title.Contains("quarantined"),
            "A specific numeric Defender action is available when the display name is localized.");

        var laterFailure = failed with { RecordId = 8, Timestamp = Start.AddSeconds(8) };
        var latest = IncidentBuilder.Build([detection, quarantine, laterFailure]).Single();
        Require(Findings(latest).Any(finding => finding.Title.Contains("quarantined") &&
                finding.EvidenceRecords?.SingleOrDefault()?.Key == quarantine.Key),
            "A later failed action cannot erase a successful quarantine recorded for the same detection.");
    }

    private static EventRecord Record(string provider, int id, long index, params (string Key, string Value)[] fields) =>
        new(provider + (id == 372 ? "/Admin" : "/Operational"), provider, id, 0, index, Start.AddSeconds(index),
            fields.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase));

    private static IReadOnlyList<CauseFinding> Findings(Incident item) =>
        IncidentAnalysis.Analyze([item], [item], new(Start, Start.AddHours(1)));

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
