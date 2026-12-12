using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using Ezlog.Core;

namespace Ezlog.Windows.Tests;

internal static class DiagnosticExportChecks
{
    internal static void VerifyOriginalWindowsRecord(IReadOnlyList<Incident> incidents,
        IReadOnlyList<SourceCoverage> coverage, DateRange loadedRange)
    {
        var incident = incidents.FirstOrDefault(item => item.Records.Any(record =>
            record.Channel is "Application" or "System" && record.RecordId > 0 && record.Xml is not null));
        if (incident is null)
        {
            Console.WriteLine("Live export comparison skipped because this Windows history has no eligible original records.");
            return;
        }

        var selection = new DateRange(incident.Timestamp.AddMinutes(-5), incident.Timestamp.AddMinutes(5).AddTicks(1));
        var findings = IncidentAnalysis.Analyze(incidents, [incident], selection);
        var bundle = DiagnosticBundle.Create([incident], incidents, findings, selection, loadedRange, coverage, [], null,
            DateTimeOffset.UtcNow);
        using var buffer = new MemoryStream();
        bundle.WriteArchive(buffer);
        buffer.Position = 0;
        using var archive = new ZipArchive(buffer, ZipArchiveMode.Read);
        using var manifestStream = archive.GetEntry("manifest.json")!.Open();
        using var manifest = JsonDocument.Parse(manifestStream);
        var index = manifest.RootElement.GetProperty("evidenceIndex");
        var selectedReferences = manifest.RootElement.GetProperty("selected")[0].GetProperty("evidence")
            .EnumerateArray().Select(reference => reference.GetString()!).ToHashSet(StringComparer.Ordinal);
        var original = incident.Records.First(record =>
            record.Channel is "Application" or "System" && record.RecordId > 0 && record.Xml is not null);
        var reference = bundle.Records.Single(item => item.Record.Key == original.Key).Reference;
        if (!selectedReferences.Contains(reference))
            throw new InvalidOperationException("The selected incident's exported record is missing from its citations.");

        using var logStream = archive.GetEntry(index.GetProperty(reference).GetString()!)!.Open();
        using var log = JsonDocument.Parse(logStream);
        var exported = log.RootElement.EnumerateArray().Single(item => item.GetProperty("reference").GetString() == reference);
        var query = new EventLogQuery(original.Channel, PathType.LogName,
            string.Create(CultureInfo.InvariantCulture, $"*[System[EventRecordID={original.RecordId}]]"));
        using var reader = new EventLogReader(query);
        using var live = reader.ReadEvent(TimeSpan.FromSeconds(1));
        if (live is null || exported.GetProperty("recordId").GetInt64() != live.RecordId ||
            exported.GetProperty("channel").GetString() != live.LogName ||
            exported.GetProperty("provider").GetString() != live.ProviderName ||
            exported.GetProperty("id").GetInt32() != live.Id ||
            exported.GetProperty("xml").GetString() != live.ToXml())
            throw new InvalidOperationException("The exported citation did not resolve to the original Windows Event Log record.");

        Console.WriteLine("A live Windows export citation matched the channel, provider, record number, event ID and XML of its original.");
    }
}
