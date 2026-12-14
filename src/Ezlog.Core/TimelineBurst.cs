namespace Ezlog.Core;

public sealed record TimelineBurst(IReadOnlyList<Incident> Incidents)
{
    internal static readonly TimeSpan MaximumSpan = TimeSpan.FromSeconds(30);

    public string Key => Incidents[^1].Key;

    public static IReadOnlyList<TimelineBurst> Group(IReadOnlyList<Incident> newestFirst, TimeZoneInfo timeZone)
    {
        var groups = new List<TimelineBurst>();
        for (var start = 0; start < newestFirst.Count;)
        {
            var end = start + 1;
            while (end < newestFirst.Count && Continues(newestFirst[start], newestFirst[end], timeZone))
                end++;

            var members = new Incident[end - start];
            for (var index = start; index < end; index++)
                members[index - start] = newestFirst[index];
            groups.Add(new TimelineBurst(members));
            start = end;
        }

        return groups;
    }

    public static IReadOnlySet<string> WithEarlierMatches(IReadOnlyList<Incident> incidents)
    {
        var matches = new HashSet<string>(StringComparer.Ordinal);
        var series = incidents
            .Where(item => item.Records.Count > 0 && item.Category != Categories.Other)
            .GroupBy(item => (item.Category, item.Kind,
                Subject: (item.EntityKey ?? item.Title).ToUpperInvariant(),
                Channel: item.Records[0].Channel.ToUpperInvariant(),
                Provider: item.Records[0].Provider.ToUpperInvariant(), item.Records[0].Id));
        foreach (var group in series)
        {
            var earliest = group.Min(item => item.Timestamp);
            foreach (var item in group.Where(item => item.Timestamp - earliest > MaximumSpan))
                matches.Add(item.Key);
        }
        return matches;
    }

    private static bool Continues(Incident newer, Incident older, TimeZoneInfo timeZone)
    {
        if (newer.Category != older.Category || newer.Kind != older.Kind ||
            (newer.Category == Categories.Storage && newer.EntityKey is null && newer.EntityName is not null) ||
            !StringComparer.OrdinalIgnoreCase.Equals(newer.EntityKey, older.EntityKey) ||
            !StringComparer.OrdinalIgnoreCase.Equals(newer.Title, older.Title) ||
            newer.Timestamp - older.Timestamp > MaximumSpan ||
            TimeZoneInfo.ConvertTime(newer.Timestamp, timeZone).Date !=
            TimeZoneInfo.ConvertTime(older.Timestamp, timeZone).Date)
        {
            return false;
        }

        return newer.Records.FirstOrDefault() is { } first && older.Records.FirstOrDefault() is { } second
            && first.Id == second.Id && first.Version == second.Version && first.Generation == second.Generation
            && EventCatalog.Equal(first.Provider, second.Provider) && EventCatalog.Equal(first.Channel, second.Channel)
            && (newer.Category == Categories.WindowsReporting ||
                first.GraphicsEvidence?.CaptureHint == second.GraphicsEvidence?.CaptureHint)
            && (newer.EntityKey is not null || newer.Description == older.Description);
    }
}
