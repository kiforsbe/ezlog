using System.Globalization;

namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static ILookup<string, CommitSample> CommitSamples(IEnumerable<Incident> incidents) =>
        incidents.Where(item => item.Kind == "Low virtual memory")
            .SelectMany(item => item.Records.SelectMany(record => ReadCommitSamples(item.Key, record)))
            .ToLookup(sample => sample.Executable, StringComparer.OrdinalIgnoreCase);

    private static IEnumerable<CommitSample> ReadCommitSamples(string incidentKey, EventRecord record)
    {
        if (!EventCatalog.Equal(record.Channel, "System") ||
            !EventCatalog.Equal(record.Provider, "Microsoft-Windows-Resource-Exhaustion-Detector") ||
            record.Id != 2004 || record.Version != 0)
            yield break;

        for (var index = 1; index <= 6; index++)
        {
            var prefix = $"Process_{index}_";
            if (EventCatalog.Field(record, prefix + "Name") is not { } path ||
                !uint.TryParse(EventCatalog.Field(record, prefix + "ID"), NumberStyles.None, CultureInfo.InvariantCulture, out var pid) ||
                pid == 0 ||
                !DateTimeOffset.TryParse(EventCatalog.Field(record, prefix + "CreationTime"), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var created) || created.Year < 2000 || created > record.Timestamp ||
                !ulong.TryParse(EventCatalog.Field(record, prefix + "CommitCharge"), NumberStyles.None, CultureInfo.InvariantCulture,
                    out var commit) || commit == 0)
                continue;

            var name = path.Split('\\', '/').Last();
            yield return new(name, pid, created, commit, record.Timestamp, incidentKey);
        }
    }

    private static Observation? MemoryGrowth(Incident target, ILookup<string, CommitSample>? all)
    {
        if (all is null || target.Kind != "Possible memory leak" || target.EntityName is not { } app)
            return null;

        var reportTime = target.Records.Select(record => record.WerEvidence?.Created).OfType<DateTimeOffset>()
            .DefaultIfEmpty(target.Records[0].Timestamp).Min();
        var windows = all[app].Where(sample => sample.Time <= reportTime && reportTime - sample.Time <= TimeSpan.FromDays(1))
            .GroupBy(sample => (sample.Pid, sample.Created)).Select(group => group.OrderBy(sample => sample.Time).ToArray())
            .Where(series => series.Length >= 3 && reportTime - series[^1].Time <= TimeSpan.FromMinutes(30))
            .Take(2).ToArray();
        if (windows.Length != 1)
            return null;

        var samples = windows[0];
        if (samples.Zip(samples.Skip(1)).Any(pair => pair.First.Time >= pair.Second.Time || pair.First.Bytes >= pair.Second.Bytes) ||
            samples[^1].Bytes - samples[0].Bytes < 64UL * 1024 * 1024)
            return null;

        return new("Committed memory kept increasing", CauseBasis.Recurring, SymptomArea.Memory,
            "Windows measured rising committed memory across several samples from one process instance. Its executable matches the leak report. This supports retained memory as a possible cause. The records do not show whether the growth was expected for the workload.",
            target.Key, samples.Select(sample => sample.IncidentKey).ToArray());
    }

    private sealed record CommitSample(string Executable, uint Pid, DateTimeOffset Created, ulong Bytes,
        DateTimeOffset Time, string IncidentKey);
}
