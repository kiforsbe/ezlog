namespace Ezlog.Core;

public enum FindingRole { PossibleCause, RecordedOutcome, Pattern, DiagnosticLimit }

public enum FindingSupport { Limited, Moderate, Strong }

public sealed record RankedFinding(CauseFinding Finding, FindingSupport Support);

public sealed record DiagnosticSymptom(string Title, IReadOnlyList<Incident> Events)
{
    public Incident Latest => Events[0];
}

public sealed record DiagnosticSignal(string Title, IReadOnlyList<EventRecord> Records);

public sealed record DiagnosticAssessment(
    IReadOnlyList<DiagnosticSymptom> Symptoms,
    IReadOnlyList<DiagnosticSymptom> DiagnosticClues,
    IReadOnlyList<DiagnosticSignal> Signals,
    IReadOnlyList<CauseFinding> RecordedFailures,
    IReadOnlyList<CauseFinding> Patterns,
    IReadOnlyList<CauseFinding> Limits,
    IReadOnlyList<RankedFinding> Causes)
{
    public static FindingSupport SupportFor(CauseFinding finding)
    {
        var support = finding.Basis switch
        {
            CauseBasis.Recorded or CauseBasis.Corroborated => FindingSupport.Strong,
            CauseBasis.Recurring => FindingSupport.Moderate,
            _ => FindingSupport.Limited
        };
        return support > finding.MaximumSupport ? finding.MaximumSupport : support;
    }

    public static DiagnosticAssessment Build(IReadOnlyList<Incident> selected, IReadOnlyList<Incident> history,
        IReadOnlyList<CauseFinding> findings)
    {
        var selectedKeys = selected.Select(item => item.Key).ToHashSet(StringComparer.Ordinal);
        var clueSupport = findings.Where(item => item.Role != FindingRole.DiagnosticLimit)
            .SelectMany(item => item.ContextKeys.Select(key => (Key: key, Support: SupportFor(item))))
            .GroupBy(item => item.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Max(item => item.Support), StringComparer.Ordinal);
        var times = selected.Select(item => item.Timestamp).Order().ToArray();
        var symptoms = SymptomsOf(selected)
            .OrderByDescending(item => item.Events.Max(IncidentSeverityClassifier.Classify))
            .ThenByDescending(item => item.Events.Count).ThenByDescending(item => item.Latest.Timestamp).ToArray();
        var clues = SymptomsOf(history.Where(item => clueSupport.ContainsKey(item.Key) && !selectedKeys.Contains(item.Key)))
            .OrderByDescending(item => item.Events.Max(eventItem => clueSupport[eventItem.Key]))
            .ThenBy(item => item.Events.Min(eventItem => DistanceFromSelection(times, eventItem.Timestamp)))
            .ThenByDescending(item => item.Events.Count).ToArray();
        var knownRecords = selected.Concat(clues.SelectMany(item => item.Events)).SelectMany(item => item.Records)
            .Select(record => record.Key).ToHashSet(StringComparer.Ordinal);
        var captureTimes = selected.Select(item => IncidentAnalysis.GraphicsEvidenceFor(item)?.CaptureHint ?? item.Timestamp)
            .Order().ToArray();
        var signals = findings.Where(item => item.Role != FindingRole.DiagnosticLimit)
            .SelectMany(item => (item.EvidenceRecords ?? []).Select(record => (Record: record, Support: SupportFor(item))))
            .Where(item => !knownRecords.Contains(item.Record.Key))
            .GroupBy(item => IncidentAnalysis.DescribeGraphicsEvidence(item.Record), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(group => group.Max(item => item.Support))
            .ThenBy(group => group.Min(item => DistanceFromSelection(captureTimes, item.Record.Timestamp)))
            .Select(group => new DiagnosticSignal(group.Key,
                group.Select(item => item.Record).DistinctBy(record => record.Key).OrderByDescending(record => record.Timestamp).ToArray()))
            .ToArray();
        var causes = findings.Where(item => item.Role == FindingRole.PossibleCause)
            .Select(item => new RankedFinding(item, SupportFor(item)))
            .OrderByDescending(item => item.Support).ThenByDescending(item => item.Finding.AffectedCount)
            .ThenBy(item => item.Finding.Title, StringComparer.CurrentCultureIgnoreCase).ToArray();
        return new(symptoms, clues, signals, OfRole(FindingRole.RecordedOutcome), OfRole(FindingRole.Pattern),
            OfRole(FindingRole.DiagnosticLimit), causes);

        CauseFinding[] OfRole(FindingRole role) => findings.Where(item => item.Role == role).ToArray();
    }

    private static IEnumerable<DiagnosticSymptom> SymptomsOf(IEnumerable<Incident> events) =>
        events.GroupBy(item => (item.Category, item.Kind, Title: IncidentDescription.Headline(item)))
            .Select(group => new DiagnosticSymptom(group.Key.Title, group.OrderByDescending(item => item.Timestamp).ToArray()));

    private static TimeSpan DistanceFromSelection(DateTimeOffset[] times, DateTimeOffset clue)
    {
        if (times.Length == 0)
            return TimeSpan.MaxValue;
        var index = Array.BinarySearch(times, clue);
        if (index >= 0)
            return TimeSpan.Zero;
        index = ~index;
        var previous = index == 0 ? TimeSpan.MaxValue : clue - times[index - 1];
        var next = index == times.Length ? TimeSpan.MaxValue : times[index] - clue;
        return previous < next ? previous : next;
    }
}
