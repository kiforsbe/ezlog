namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    private static readonly TimeSpan SleepEvidenceWindow = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MemoryTestEvidenceWindow = TimeSpan.FromSeconds(2);

    private static void JoinSleepAndMemoryEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var bootBoundaries = source.Where(EventCatalog.IsBootBoundary).Select(record => record.Timestamp).ToArray();
        var transitions = source.Where(EventCatalog.IsSleepTransition).ToArray();
        var wakeResults = source.Where(EventCatalog.IsWakeResult).ToArray();
        foreach (var transition in transitions)
        {
            var matches = wakeResults.Where(wake => MatchesSleepTransition(transition, wake, bootBoundaries)).Take(2).ToArray();
            if (matches.Length != 1)
                continue;
            var match = matches[0];
            if (transitions.Count(other => other.Id == transition.Id && MatchesSleepTransition(other, match, bootBoundaries)) == 1)
                AddEvidence(match, transition, evidence, attached);
        }

        foreach (var group in source.Where(record => EventCatalog.StandbySession(record) is not null)
            .GroupBy(record => (EventCatalog.StandbySession(record), record.Generation)))
        {
            var entries = group.Where(record => record.Id == 506).Take(2).ToArray();
            var exits = group.Where(record => record.Id == 507).Take(2).ToArray();
            if (entries.Length == 1 && exits.Length == 1 && entries[0].Timestamp <= exits[0].Timestamp &&
                SameBoot(entries[0].Timestamp, exits[0].Timestamp, bootBoundaries))
                AddEvidence(exits[0], entries[0], evidence, attached);
        }

        var memory = source.Where(EventCatalog.IsMemoryTest).ToArray();
        foreach (var detail in memory.Where(record => record.Id is 1101 or 1102))
        {
            var matches = memory.Where(summary => MemoryResultPair(detail, summary, bootBoundaries)).Take(2).ToArray();
            if (matches.Length != 1)
                continue;
            if (memory.Count(other => MemoryResultPair(other, matches[0], bootBoundaries)) == 1)
                AddEvidence(detail, matches[0], evidence, attached);
        }
    }

    private static bool MatchesSleepTransition(EventRecord transition, EventRecord wake, DateTimeOffset[] bootBoundaries)
    {
        var sleptAt = EventCatalog.PowerTimestamp(wake, "SleepTime");
        var wokeAt = EventCatalog.PowerTimestamp(wake, "WakeTime");
        if (sleptAt is not { } entry || wokeAt is not { } exit || entry > exit ||
            (wake.Timestamp - exit).Duration() > SleepEvidenceWindow || transition.Generation != wake.Generation)
            return false;
        var expected = transition.Id == 42 ? entry : exit;
        if ((transition.Timestamp - expected).Duration() > SleepEvidenceWindow ||
            !SameBoot(transition.Timestamp, wake.Timestamp, bootBoundaries) ||
            (transition.Id == 42 && !SameBoot(entry, exit, bootBoundaries)))
            return false;

        var reportedState = EventCatalog.Field(wake, "EffectiveState");
        var transitionState = EventCatalog.Field(transition, transition.Id == 42 ? "EffectiveState" : "WakeFromState");
        return reportedState is null || transitionState is null || reportedState == transitionState;
    }

    private static bool MemoryResultPair(EventRecord detail, EventRecord summary, DateTimeOffset[] bootBoundaries) =>
        detail.Id is 1101 or 1102 && summary.Id == detail.Id + 100 &&
        detail.Generation == summary.Generation && detail.RecordId > 0 && summary.RecordId > 0 &&
        Math.Abs(summary.RecordId - detail.RecordId) == 1 &&
        (summary.Timestamp - detail.Timestamp).Duration() <= MemoryTestEvidenceWindow &&
        EventCatalog.Field(detail, "CompletionType") is { } completion &&
        completion.Equals(EventCatalog.Field(summary, "CompletionType"), StringComparison.OrdinalIgnoreCase) &&
        SameBoot(detail.Timestamp, summary.Timestamp, bootBoundaries);

    internal static bool SameBoot(DateTimeOffset first, DateTimeOffset second, DateTimeOffset[] bootBoundaries)
    {
        var earliest = first <= second ? first : second;
        var latest = first <= second ? second : first;
        return !bootBoundaries.Any(boundary => boundary >= earliest && boundary <= latest);
    }
}
