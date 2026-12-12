using System.IO.Compression;
using System.Text.Json;
using Ezlog.Core;

internal static class DiagnosticBundleChecks
{
    internal static void Run()
    {
        var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
        var primary = Record(1, now, "Application") with
        {
            ServicingEvidence = new(now, "982_42", "0x800F0915", "Component")
            {
                Excerpts = ["Matching CBS error line"]
            }
        };
        var later = Record(2, now.AddHours(1), "Application") with
        {
            Provider = "Windows Error Reporting",
            Fields = new Dictionary<string, string>
            {
                ["EventName"] = "WindowsServicingFailureInfo", ["P2"] = "0x800F0915", ["ReportId"] = "A4D85759-E32A-4E41-B7B6-2E0F8A996431"
            }
        };
        var near = Record(3, now.AddMinutes(2), "System");
        var far = Record(4, now.AddMinutes(6), "System");
        var captureSource = Record(9, now.AddDays(-4).AddSeconds(-15), "System");
        var historical = Record(5, now.AddDays(-4), "System") with
        {
            GraphicsEvidence = new(captureSource.Timestamp, [captureSource], null)
        };
        var unknown = Record(6, now.AddSeconds(15), "Unrelated");
        var afterReboot = Record(7, now.AddHours(1).AddMinutes(2), "System");
        var reboot = Record(8, now.AddHours(1).AddMinutes(1), "System") with
        {
            Id = 12, Provider = "Microsoft-Windows-Kernel-General"
        };
        var target = Event(primary, Categories.Apps);
        var second = Event(later, Categories.Apps);
        var nearby = new[] { target, second, Event(near), Event(far), Event(unknown, Categories.Other),
            Event(afterReboot), Event(reboot, Categories.Power) };
        var selection = new DateRange(now.AddHours(-1), now.AddHours(2));
        var finding = new CauseFinding("Related", CauseBasis.Corroborated, null, "Matched capture evidence", 1,
            [target.Key], [near.Key]) { EvidenceRecords = [historical, primary] };
        var coverage = new[] { new SourceCoverage("Application", now.AddDays(-1), null),
            new SourceCoverage("Print/Operational", null, "Channel disabled") };
        var partialHistory = new DateRange(now.AddMinutes(-30), now.AddMinutes(-5));
        var bundle = DiagnosticBundle.Create([target, second], nearby, [finding], selection,
            partialHistory, coverage, ["Driver inventory at collection"], null, now);
        Check(bundle.Records.Select(item => item.Record.RecordId).Order().SequenceEqual([1L, 2L, 3L, 5L, 8L, 9L]),
            "scope excludes unrelated and cross-boot records, includes the boundary and linked historical evidence once");
        var reference = bundle.Records.Single(item => item.Record == primary).Reference;
        var single = DiagnosticBundle.Create([target], nearby, [], selection, selection, coverage, [], null, now);
        Check(single.Records.Single(item => item.Record == primary).Reference == reference,
            "evidence references remain stable across incident and series bundles");
        Check(bundle.CollectionLimits.Count == 3 && single.CollectionLimits.Count == 1 &&
            single.CollectionLimits[0].Contains("in the future", StringComparison.Ordinal),
            "the analysis distinguishes earlier unloaded history, a history cutoff, and time that has not elapsed");
        using var shared = JsonDocument.Parse(DiagnosticCloudEvidence.Create(bundle).Json);
        Check(shared.RootElement.GetProperty("collectionLimits").EnumerateArray().Select(item => item.GetString())
            .SequenceEqual(bundle.CollectionLimits), "analysis receives the same limits as the local preview");
        using var buffer = new MemoryStream();
        bundle.WriteArchive(buffer, originalArtifacts:
        [
            new(reference, "Fixture diagnostic file", ".dmp", () => new MemoryStream([1, 2, 3])),
            new(reference, "Unavailable fixture", ".dmp", () => throw new UnauthorizedAccessException()),
            new("outside-scope", "Unrelated fixture", ".zip", () => throw new InvalidOperationException("Never open"))
        ]);
        buffer.Position = 0;
        using var archive = new ZipArchive(buffer, ZipArchiveMode.Read);
        string Read(string path)
        {
            using var reader = new StreamReader(archive.GetEntry(path)!.Open());
            return reader.ReadToEnd();
        }
        var prompt = Read("prompt.md");
        Check(prompt.Contains("manifest.json", StringComparison.Ordinal) && prompt.Contains("evidenceIndex", StringComparison.Ordinal),
            "the prompt tells another engine how to resolve a citation");
        var manifest = Read("manifest.json");
        Check(manifest.Contains("Channel disabled", StringComparison.Ordinal) &&
            manifest.Contains("Driver inventory at collection", StringComparison.Ordinal), "limits and system context are included");
        Check(manifest.Contains("Access denied", StringComparison.Ordinal) &&
            archive.GetEntry("originals/001.dmp")?.Length == 3 && archive.Entries.Count(item => item.FullName.StartsWith("originals/")) == 1,
            "available opted-in artifacts are exported and inaccessible or out-of-scope originals are omitted");
        using var manifestJson = JsonDocument.Parse(manifest);
        Check(manifestJson.RootElement.GetProperty("collectionLimits").EnumerateArray().Select(item => item.GetString())
            .SequenceEqual(bundle.CollectionLimits), "the offline manifest carries the same history limits");
        var cited = manifestJson.RootElement.GetProperty("analysis")[0].GetProperty("evidence").EnumerateArray()
            .Select(item => item.GetString()).ToArray();
        Check(cited.SequenceEqual(bundle.Records.Where(item => item.Record == primary || item.Record == near || item.Record == historical)
            .OrderBy(item => item.Record == historical).ThenBy(item => item.Record.Timestamp).Select(item => item.Reference)),
            "the finding cites its selected record, related Windows record and matched supplemental evidence once");
        var unmatched = bundle.Records.Single(item => item.Record == later).Reference;
        var supplements = manifestJson.RootElement.GetProperty("supplementalSources");
        Check(supplements.GetProperty("servicing").GetProperty("reportsWithoutExcerpt")[0].GetString() == unmatched &&
            supplements.GetProperty("errorReporting").GetProperty("reportsWithoutMetadata")[0].GetString() == unmatched,
            "an unmatched servicing report records the limits of both supplemental sources by evidence ID");
        var index = manifestJson.RootElement.GetProperty("evidenceIndex");
        var captureReference = bundle.Records.Single(item => item.Record == captureSource).Reference;
        Check(index.EnumerateObject().Select(item => item.Name).ToHashSet().SetEquals(bundle.Records.Select(item => item.Reference)),
            "every included record has a path and the index contains only in-scope evidence");
        foreach (var source in manifestJson.RootElement.GetProperty("logs").EnumerateArray())
        {
            var path = source.GetProperty("path").GetString()!;
            using var sourceLog = JsonDocument.Parse(Read(path));
            foreach (var entry in sourceLog.RootElement.EnumerateArray())
            {
                var id = entry.GetProperty("reference").GetString()!;
                Check(index.GetProperty(id).GetString() == path, "each exported record resolves to the log that contains it");
                if (entry.GetProperty("recordId").GetInt64() == historical.RecordId)
                    Check(entry.GetProperty("graphics").GetProperty("evidence")[0].GetString() == captureReference,
                        "capture evidence remains traceable when found through an explicitly linked record");
            }
        }
        using var log = JsonDocument.Parse(Read(index.GetProperty(reference).GetString()!));
        var first = log.RootElement.EnumerateArray().Single(item => item.GetProperty("reference").GetString() == reference);
        Check(first.GetProperty("xml").GetString() == primary.Xml &&
            first.GetProperty("fields").GetProperty("Code").GetString() == "0x800F0915", "raw XML and structured field round-trip");
        Check(Read("logs/cbs.txt").Contains($"{reference}\r\nMatching CBS error line", StringComparison.Ordinal) ||
            Read("logs/cbs.txt").Contains($"{reference}\nMatching CBS error line", StringComparison.Ordinal), "CBS excerpt links to its evidence");
    }

    private static EventRecord Record(long number, DateTimeOffset time, string channel) =>
        new(channel, "Fixture provider", 1001, 0, number, time,
            new Dictionary<string, string> { ["Code"] = "0x800F0915" }, "Original event", "<Event />");

    private static Incident Event(EventRecord record, string category = Categories.Display) =>
        new(record.Key, record.Timestamp, category, "Fixture symptom", "Fixture event", null, null,
            "Windows recorded a fixture event.", [record]);

    private static void Check(bool success, string detail)
    {
        if (!success)
            throw new InvalidOperationException(detail);
    }
}
