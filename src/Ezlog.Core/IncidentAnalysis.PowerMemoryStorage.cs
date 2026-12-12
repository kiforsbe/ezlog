namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static IEnumerable<Observation> PowerMemoryStorageCauses(Incident target,
        IReadOnlyList<Incident> candidates, DateRange range)
    {
        if (target.Records.FirstOrDefault() is not { } primary)
            yield break;

        if (target.Kind == "Unexpected restart")
        {
            if (bool.TryParse(EventCatalog.Field(primary, "LongPowerButtonPressDetected"), out var held) && held ||
                ulong.TryParse(EventCatalog.Field(primary, "PowerButtonTimestamp"), out var pressAt) && pressAt > 0)
                yield return new("Windows recorded a power-button shutdown", CauseBasis.Recorded, SymptomArea.Power,
                    "The restart metadata contains a long power-button press or a nonzero power-button timestamp. This can explain how the previous session ended, while the reason for the press remains unknown.",
                    target.Key, [], [primary]);

            var dumpFailures = target.Records.Where(EventCatalog.IsDumpFailure).ToArray();
            if (dumpFailures.Length > 0)
                yield return new("Crash-dump diagnostics were unavailable", CauseBasis.Recorded, SymptomArea.Power,
                    "A dump error in this boot can explain missing crash diagnostics. It does not establish that a stop error occurred.",
                    target.Key, [], dumpFailures, FindingRole.DiagnosticLimit);
        }

        if (target.Kind == "Wake details" && EventCatalog.ReportedWakeSource(primary) is { } wake)
            yield return new($"Windows reported a wake source · {wake}", CauseBasis.Recorded, SymptomArea.Power,
                "The source was recorded for this sleep session when Windows woke.",
                target.Key, [], [primary], FindingRole.RecordedOutcome);

        if (target.Kind == "Memory test found errors")
            yield return new("Windows detected errors in tested memory", CauseBasis.Recorded, SymptomArea.Memory,
                "The diagnostic detected a problem while testing the memory subsystem. The result does not identify a specific module, slot, or memory setting.",
                target.Key, [], [primary], FindingRole.RecordedOutcome);

        if (target.Kind == "Low virtual memory")
            yield return new("Windows recorded system commit pressure", CauseBasis.Recorded, SymptomArea.Memory,
                "The event reports system commit and the largest allocations at the time. A large allocation can add pressure, while a leak requires evidence of growth over time for the same process.",
                target.Key, [], [primary], FindingRole.RecordedOutcome);

        if (target.Category != Categories.Storage)
            yield break;

        if (target.Kind == "Drive reported a bad block")
            yield return new("The drive reported a bad block", CauseBasis.Recorded, SymptomArea.Storage,
                "A drive block could not be read or written. Multiple errors on the same drive or matching device reliability data would strengthen a media-failure diagnosis.",
                target.Key, [], [primary], FindingRole.RecordedOutcome);

        if (target.Kind is not ("Disk operation retried" or "Disk operation failed" or "Disk paging I/O error") ||
            EventCatalog.StableStorageIdentity(primary) is not { } device)
            yield break;

        var boot = candidates.Where(item => item.Timestamp <= target.Timestamp)
            .SelectMany(item => item.Records).Where(EventCatalog.IsBootBoundary)
            .Select(record => record.Timestamp).Where(timestamp => timestamp <= target.Timestamp)
            .DefaultIfEmpty(DateTimeOffset.MinValue).Max();
        var previous = candidates.Where(item => item.Category == Categories.Storage &&
                item.Timestamp < target.Timestamp && item.Timestamp > boot && range.Contains(item.Timestamp) &&
                StringComparer.OrdinalIgnoreCase.Equals(device, item.EntityKey) &&
                item.Records.FirstOrDefault()?.Generation == primary.Generation)
            .ToArray();
        var removals = previous.Where(item => item.Kind == "Disk unexpectedly removed" &&
            target.Timestamp - item.Timestamp <= PrecedingWindow).ToArray();
        if (removals.Length > 0)
            yield return new("Windows had lost access to this disk", CauseBasis.Corroborated, SymptomArea.Storage,
                "Windows recorded an unexpected removal of the same stable device shortly before this I/O error. The logs do not establish why the storage path dropped.",
                target.Key, removals.Select(item => item.Key).ToArray(), removals.SelectMany(item => item.Records).ToArray());

        var repeated = previous.Where(item => item.Kind == target.Kind).ToArray();
        if (repeated.Length > 0)
            yield return new("The same drive has had repeated I/O problems", CauseBasis.Recurring, SymptomArea.Storage,
                "Windows recorded the same I/O symptom for the same stable device in this boot. The storage link, controller, workload, and media are possible contributors until a more specific signal is available.",
                target.Key, repeated.Select(item => item.Key).ToArray(), repeated.SelectMany(item => item.Records).ToArray(),
                FindingRole.Pattern);
    }
}
