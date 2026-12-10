namespace Ezlog.Core;

public sealed record TimelineBurst(IReadOnlyList<Incident> Incidents)
{
    private static readonly TimeSpan MaximumGap = TimeSpan.FromMinutes(1);

    public string Key => Incidents[^1].Key;

    public static IReadOnlyList<TimelineBurst> Group(IReadOnlyList<Incident> newestFirst, TimeZoneInfo timeZone)
    {
        var groups = new List<TimelineBurst>();
        for (var start = 0; start < newestFirst.Count;)
        {
            var end = start + 1;
            while (end < newestFirst.Count && Continues(newestFirst[end - 1], newestFirst[end], timeZone))
                end++;

            var members = new Incident[end - start];
            for (var index = start; index < end; index++)
                members[index - start] = newestFirst[index];
            groups.Add(new TimelineBurst(members));
            start = end;
        }

        return groups;
    }

    private static bool Continues(Incident newer, Incident older, TimeZoneInfo timeZone)
    {
        if (newer.Category != older.Category || newer.Kind != older.Kind ||
            (newer.Category == Categories.Storage && newer.EntityKey is null && newer.EntityName is not null) ||
            !StringComparer.OrdinalIgnoreCase.Equals(newer.EntityKey, older.EntityKey) ||
            !StringComparer.OrdinalIgnoreCase.Equals(newer.Title, older.Title) ||
            newer.Timestamp - older.Timestamp > MaximumGap ||
            TimeZoneInfo.ConvertTime(newer.Timestamp, timeZone).Date !=
            TimeZoneInfo.ConvertTime(older.Timestamp, timeZone).Date)
        {
            return false;
        }

        return newer.Records.FirstOrDefault() is { } first && older.Records.FirstOrDefault() is { } second
            && first.Id == second.Id && first.Version == second.Version && first.Generation == second.Generation
            && EventCatalog.Equal(first.Provider, second.Provider) && EventCatalog.Equal(first.Channel, second.Channel)
            && (newer.EntityKey is not null || newer.Description == older.Description);
    }
}
