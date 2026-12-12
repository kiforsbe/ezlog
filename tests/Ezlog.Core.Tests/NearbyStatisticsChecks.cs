using System.IO.Compression;
using System.Text.Json;
using Ezlog.Core;

internal static class NearbyStatisticsChecks
{
    internal static void Run()
    {
        var start = DateTimeOffset.UnixEpoch.AddDays(1);
        var span = new DateRange(start.AddMinutes(-1), start.AddMinutes(5));
        var bootRecord = Record(2000, start, "Microsoft-Windows-Kernel-General", 12);
        var boot = new Incident("boot", start, Categories.Power, "Windows started", "Windows started",
            null, null, "", [bootRecord]);
        var crash = new Incident("crash", start.AddSeconds(3), Categories.Apps, "App crash", "Photo Editor closed",
            "photo", "Photo Editor", "", []);
        var bootReport = IncidentStatistics.Build([Retry(1, start.AddSeconds(-1)), boot, crash, Retry(2, start)],
            span, Categories.Apps, null, TimeZoneInfo.Utc);
        var sameBoot = bootReport.Nearby.Single().Matches;
        if (sameBoot.Count != 1 || sameBoot[0].NearbyIncidentKey != "disk-2" || sameBoot[0].Offset.TotalSeconds != -3)
            throw new InvalidOperationException("A retry before the reboot must not be presented alongside the later crash.");

        const int count = 600;
        var dense = Enumerable.Range(1, count).Select(i => Retry(i, start.AddMilliseconds(i * 35))).ToArray();
        _ = IncidentStatistics.Build(dense[..10], span, Categories.Storage, null, TimeZoneInfo.Utc);
        var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        var nearby = IncidentStatistics.Build(dense, span, Categories.Storage, null, TimeZoneInfo.Utc).Nearby.Single();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        if (nearby.Matches.Count != count * (count - 1) || nearby.Count != count ||
            nearby.Before != count - 1 || nearby.After != count - 1 ||
            !nearby.Matches.Take(2).Select(match => match.NearbyIncidentKey).SequenceEqual(["disk-2", "disk-3"]))
            throw new InvalidOperationException("The dense case must preserve exact ordered matches and directional counts.");
        if (allocated > 32 * 1024 * 1024)
            throw new InvalidOperationException($"Dense statistics allocated {allocated:N0} bytes.");

        var singletons = dense.Select(item => item with { EntityKey = item.Key }).ToArray();
        var split = IncidentStatistics.Build(singletons, span, Categories.Storage, null, TimeZoneInfo.Utc).Nearby.Single();
        if (split.Matches.Count != nearby.Matches.Count || !split.HasMoreGroups || split.Groups.Count != 20 ||
            split.Groups.Any(group => group.PairCount != 1 || group.Incidents[^1].Key != "disk-600") ||
            split.IncidentKeys.Count != count)
            throw new InvalidOperationException("The latest groups should form a bounded preview with all events available for drill-down.");

        var target = crash with { Records = [Record(3, crash.Timestamp, "disk", 153)] };
        var sharedRecord = Retry(3, crash.Timestamp) with { Records = target.Records };
        var sameTime = Retry(4, crash.Timestamp);
        var fiveMinutesBefore = Retry(5, crash.Timestamp.AddMinutes(-5));
        var input = new[] { target, sharedRecord, sameTime, fiveMinutesBefore };
        var exportStatistics = IncidentStatistics.Build(input, span, Categories.Apps, null, TimeZoneInfo.Utc);
        var exportNearby = exportStatistics.Nearby.Single();
        if (!exportNearby.Matches.Select(match => (match.NearbyIncidentKey, match.Offset))
                .SequenceEqual([("disk-5", TimeSpan.FromMinutes(-5)), ("disk-4", TimeSpan.Zero)]) ||
            exportNearby.Before != 1 || exportNearby.After != 0 ||
            !exportNearby.IncidentKeys.ToHashSet().SetEquals(["crash", "disk-4", "disk-5"]))
            throw new InvalidOperationException("Exact matches must exclude shared evidence and retain same-time and window-edge events.");

        var bundle = DiagnosticBundle.Create([target], input, [], span, span, [], [], exportStatistics, start);
        using var buffer = new MemoryStream();
        bundle.WriteArchive(buffer);
        using var archive = new ZipArchive(buffer, ZipArchiveMode.Read);
        using var manifestStream = archive.GetEntry("manifest.json")!.Open();
        using var manifest = JsonDocument.Parse(manifestStream);
        var exported = manifest.RootElement.GetProperty("statistics").GetProperty("nearby")[0].GetProperty("matches");
        if (!exported.EnumerateArray().Select(match => match.GetProperty("nearbyIncidentKey").GetString())
                .SequenceEqual(["disk-5", "disk-4"]))
            throw new InvalidOperationException("The diagnostic archive must still contain the exact ordered matches.");

        try
        {
            IncidentStatistics.Build(dense, span, Categories.Storage, null, TimeZoneInfo.Utc,
                cancellationToken: new CancellationToken(canceled: true));
        }
        catch (OperationCanceledException)
        {
            return;
        }
        throw new InvalidOperationException("Superseded statistics work must honor cancellation.");
    }

    private static Incident Retry(int number, DateTimeOffset time) =>
        new($"disk-{number}", time, Categories.Storage, "Disk operation retried", "Disk operation retried",
            "same-drive", "Disk 2", "Windows retried an operation.", [Record(number, time, "disk", 153)]);

    private static EventRecord Record(int number, DateTimeOffset time, string provider, int id) =>
        new("System", provider, id, 0, number, time, new Dictionary<string, string>());
}
