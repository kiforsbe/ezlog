namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    private static void JoinAppDeploymentEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var managed = source.Select(record => (Record: record, Key: EventCatalog.RuntimeJoinKey(record)))
            .Where(item => item.Key is not null).GroupBy(item => (item.Key, item.Record.Generation));
        foreach (var group in managed)
        {
            JoinUnique(group.Where(item => item.Record.Id == 1000).Select(item => item.Record).ToArray(),
                group.Where(item => item.Record.Id == 1026).Select(item => item.Record).ToArray(), TimeSpan.FromSeconds(15));
        }

        var deployments = source.Select(record => (Record: record, Key: EventCatalog.AppxJoinKey(record)))
            .Where(item => item.Key.HasValue).GroupBy(item => (item.Key, item.Record.Generation));
        foreach (var group in deployments)
        {
            JoinUnique(group.Where(item => item.Record.Id == 404).Select(item => item.Record).ToArray(),
                group.Where(item => item.Record.Id == 401).Select(item => item.Record).ToArray(), TimeSpan.FromMinutes(2));
        }

        var blockedDeployments = source.Where(record => !attached.Contains(record.Key)
                && EventCatalog.AppxReason(record)?.Title == EventCatalog.AppxInUseTitle)
            .ToLookup(record => (EventCatalog.AppxActivity(record), record.Generation));
        foreach (var detail in source.Where(EventCatalog.IsAppxUsageEvidence))
        {
            if (EventCatalog.AppxActivity(detail) is not { } activity)
                continue;

            var package = EventCatalog.Field(detail, detail.Id == 664 ? "PackageMoniker" : "ProcessingPackageFullName");
            var matches = blockedDeployments[(activity, detail.Generation)].Where(primary =>
                (detail.Timestamp - primary.Timestamp).Duration() <= TimeSpan.FromMinutes(2) &&
                (package is null || string.Equals(package, EventCatalog.Field(primary, "PackageFullName"),
                    StringComparison.OrdinalIgnoreCase))).Take(2).ToArray();
            if (matches.Length == 1)
                AddEvidence(matches[0], detail, evidence, attached);
        }

        void JoinUnique(EventRecord[] primaries, EventRecord[] companions, TimeSpan window)
        {
            foreach (var primary in primaries)
            {
                var matching = companions.Where(candidate => Within(primary, candidate)).Take(2).ToArray();
                if (matching.Length == 1 && primaries.Count(candidate => Within(candidate, matching[0])) == 1)
                    AddEvidence(primary, matching[0], evidence, attached);
            }

            bool Within(EventRecord left, EventRecord right) => (left.Timestamp - right.Timestamp).Duration() <= window;
        }
    }
}
