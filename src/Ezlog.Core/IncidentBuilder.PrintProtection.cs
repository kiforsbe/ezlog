namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    private static readonly TimeSpan PrintJobWindow = TimeSpan.FromMinutes(5);

    private static void JoinPrintAndProtectionEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var boot = 0;
        var printJobs = new List<(EventRecord Record, string Queue, uint Job, int Boot)>();
        foreach (var record in source)
        {
            if (EventCatalog.IsBootBoundary(record))
                boot++;
            if (EventCatalog.IsPrintRecord(record) && EventCatalog.PrintJobIdentity(record) is { } identity)
                printJobs.Add((record, identity.Queue, identity.Job, boot));
        }

        foreach (var group in printJobs.GroupBy(item => (item.Queue, item.Job, item.Record.Generation, item.Boot)))
        {
            var pending = new List<EventRecord>();
            foreach (var item in group)
            {
                if (pending.Count > 0 && item.Record.Timestamp - pending[^1].Timestamp > PrintJobWindow)
                {
                    JoinPrintJob(pending);
                    pending.Clear();
                }
                pending.Add(item.Record);
            }
            JoinPrintJob(pending);
        }

        var decisions = source.Where(EventCatalog.IsAppControlDecision)
            .Select(record => (Record: record, Activity: EventCatalog.AppControlActivityId(record)))
            .Where(item => item.Activity is not null)
            .ToLookup(item => (item.Activity, item.Record.Generation), item => item.Record);
        foreach (var signature in source.Where(EventCatalog.IsAppControlSignature))
        {
            if (EventCatalog.AppControlActivityId(signature) is not { } activity)
                continue;
            foreach (var decision in decisions[(activity, signature.Generation)])
            {
                // Multiple policies can issue decisions for the same evaluation.
                if (!evidence.TryGetValue(decision.Key, out var supporting))
                    evidence[decision.Key] = supporting = [];
                supporting.Add(signature);
                attached.Add(signature.Key);
            }
        }

        var detections = source.Where(EventCatalog.IsDefenderDetectionRecord)
            .Select(record => (Record: record, Detection: EventCatalog.DefenderDetectionId(record)))
            .Where(item => item.Detection is not null)
            .GroupBy(item => (item.Detection, item.Record.Generation));
        foreach (var detection in detections)
        {
            var records = detection.Select(item => item.Record).ToArray();
            var starts = records.Where(record => record.Id == 1116).Take(2).ToArray();
            if (starts.Length != 1)
                continue;

            var outcomes = records.Where(record => record.Id != 1116 && record.Timestamp >= starts[0].Timestamp).ToArray();
            if (outcomes.Length == 0)
                continue;

            var primary = outcomes[^1];
            AddEvidence(primary, starts[0], evidence, attached);
            foreach (var outcome in outcomes.Take(outcomes.Length - 1))
                AddEvidence(primary, outcome, evidence, attached);
        }

        return;

        void JoinPrintJob(List<EventRecord> group)
        {
            if (group.Count < 2 || group[^1].Timestamp - group[0].Timestamp > PrintJobWindow ||
                group.GroupBy(record => record.Id).Any(repeats => repeats.Count() > 1))
                return;

            var primary = group.LastOrDefault(record => record.Id is 307 or 824);
            if (primary is null)
                return;

            foreach (var record in group.Where(record => record.Key != primary.Key))
                AddEvidence(primary, record, evidence, attached);
        }
    }
}
