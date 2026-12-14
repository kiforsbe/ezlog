namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    public static (IReadOnlyList<Incident> Selected, IReadOnlyList<Incident> History) RefreshDiagnosticEvidence(
        IReadOnlyList<Incident> selected, IReadOnlyList<Incident> history, IReadOnlyList<EventRecord> collected)
    {
        if (collected.Count == 0)
            return (selected, history);

        var originals = selected.Concat(history).SelectMany(item => item.Records)
            .DistinctBy(record => record.Key).ToDictionary(record => record.Key, StringComparer.Ordinal);
        var refreshed = collected.DistinctBy(record => record.Key).ToDictionary(record => record.Key,
            record => originals.TryGetValue(record.Key, out var original) ? RefreshRecord(original, record) : record,
            StringComparer.Ordinal);
        var rebuilt = Build(refreshed.Values.Concat(originals.Values).ToArray());
        var byRecord = rebuilt.SelectMany(item => item.Records.Select(record => (record.Key, Incident: item)))
            .ToLookup(item => item.Key, item => item.Incident, StringComparer.Ordinal);
        var claimed = selected.SelectMany(item => item.Records).Select(record => record.Key).ToHashSet(StringComparer.Ordinal);

        // A new companion record must not turn two already selected events into one apparent occurrence.
        var targets = selected.Select(item =>
        {
            if (item.Records.Count == 0)
                return item;
            var existing = item.Records.Select(record => refreshed.GetValueOrDefault(record.Key, record));
            var attached = item.Records.SelectMany(record => byRecord[record.Key]).SelectMany(match => match.Records)
                .Where(record => claimed.Add(record.Key));
            var updated = existing.Concat(attached).ToArray();
            if (updated.SequenceEqual(item.Records))
                return item;
            if (item.Category == Categories.WindowsReporting)
                return item with { Records = updated };
            var described = EventCatalog.WithEvidence(EventCatalog.Interpret(updated[0]), updated);
            return item.Category == described.Category && item.Kind == described.Kind
                ? item with { Records = updated, Description = described.Description, Title = described.Title,
                    EntityKey = described.EntityKey, EntityName = described.EntityName }
                : item with { Records = updated, Description = described.Description };
        }).ToArray();

        return (targets, targets.Concat(rebuilt.Where(item => !item.Records.Any(record => claimed.Contains(record.Key))))
            .Concat(history.Where(item => !item.Records.Any(record => claimed.Contains(record.Key))))
            .DistinctBy(item => item.Key).ToArray());
    }

    private static EventRecord RefreshRecord(EventRecord original, EventRecord collected)
    {
        var before = original.GraphicsEvidence;
        var after = collected.GraphicsEvidence;
        var graphics = after is not null && (before is null || after.Dump is not null ||
            (before.Dump is null && after.Records.Count >= before.Records.Count && after.Limitation is null)) ? after : before;
        return collected with
        {
            GraphicsEvidence = graphics,
            WerEvidence = collected.WerEvidence ?? original.WerEvidence,
            HostedWorkload = collected.HostedWorkload ?? original.HostedWorkload,
            UpdateDetails = collected.UpdateDetails ?? original.UpdateDetails,
            ServicingEvidence = collected.ServicingEvidence ?? original.ServicingEvidence
        };
    }
}
