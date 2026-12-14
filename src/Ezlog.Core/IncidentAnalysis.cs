namespace Ezlog.Core;

public enum CauseBasis
{
    Corroborated,
    Recorded,
    Recurring,
    Timing
}

public enum SymptomArea
{
    App,
    Display,
    Storage,
    Network,
    Power,
    Memory,
    Hardware
}

public sealed record CauseFinding(string Title, CauseBasis Basis, SymptomArea? Area, string Explanation, int AffectedCount,
    IReadOnlyList<string> IncidentKeys, IReadOnlyList<string> ContextKeys)
{
    public IReadOnlyList<EventRecord>? EvidenceRecords { get; init; }
    public IReadOnlyList<CauseDetail> Details { get; init; } = [];
    public FindingRole Role { get; init; }
    public FindingSupport MaximumSupport { get; init; } = FindingSupport.Strong;
}

public sealed record CauseDetail(string Label, string Value, int AffectedCount);

public static partial class IncidentAnalysis
{
    private static readonly TimeSpan PrecedingWindow = TimeSpan.FromMinutes(5);

    public static IReadOnlyList<CauseFinding> Analyze(IReadOnlyList<Incident> incidents,
        IReadOnlyList<Incident> selected, DateRange range, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var candidates = incidents.OrderBy(item => item.Timestamp).ToArray();
        var signatures = candidates.Where(item => range.Contains(item.Timestamp) && FaultSignature(item) is not null)
            .ToLookup(item => FaultSignature(item)!, StringComparer.OrdinalIgnoreCase);
        var memorySamples = selected.Any(item => item.Kind == "Possible memory leak") ? CommitSamples(candidates) : null;
        var observations = new List<Observation>();
        var start = 0;
        foreach (var target in selected.OrderBy(item => item.Timestamp))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (target.Category == Categories.WindowsReporting)
                continue;
            observations.AddRange(GraphicsCauses(target));
            observations.AddRange(AppDeploymentCauses(target));
            observations.AddRange(NetworkDeviceCauses(target));
            observations.AddRange(PowerMemoryStorageCauses(target, incidents, range));
            observations.AddRange(PrintAndProtectionCauses(target));
            if (MemoryGrowth(target, memorySamples) is { } growth)
                observations.Add(growth);
            if (DirectReason(target) is { } recorded)
                observations.Add(new(recorded.Title, CauseBasis.Recorded, AreaOf(target.Category), recorded.Why, target.Key, [],
                    Role: recorded.Role));

            while (start < candidates.Length && target.Timestamp - candidates[start].Timestamp > PrecedingWindow)
                start++;
            if (IsReportReplay(target))
                continue;
            var before = start;
            while (before < candidates.Length && candidates[before].Timestamp < target.Timestamp)
                before++;
            for (var index = before - 1; index >= start; index--)
            {
                if ((index & 63) == 0)
                    cancellationToken.ThrowIfCancellationRequested();
                var context = candidates[index];
                if (context.Records.Any(EventCatalog.IsBootBoundary))
                    break;
                if (!IsReportReplay(context) && PrecedingClue(target, context) is { } clue &&
                    !target.Records.Any(record => context.Records.Any(other => other.Key == record.Key)))
                {
                    observations.Add(new(clue.Title, CauseBasis.Timing,
                        target.Category == Categories.Network ? SymptomArea.Network : AreaOf(context.Category),
                        clue.Why, target.Key, [context.Key]));
                }
            }
        }

        return observations.GroupBy(item => (item.Title, item.Basis, item.Area, item.Explanation, item.Role, item.MaximumSupport))
            .Select(group => new CauseFinding(group.Key.Title, group.Key.Basis, group.Key.Area, group.Key.Explanation,
                group.Select(item => item.TargetKey).Distinct().Count(),
                group.Select(item => item.TargetKey).Concat(group.SelectMany(item => item.ContextKeys)).Distinct().ToArray(),
                group.SelectMany(item => item.ContextKeys).Distinct().ToArray())
            {
                Role = group.Key.Role,
                MaximumSupport = group.Key.MaximumSupport,
                Details = group.SelectMany(item => (item.Details ?? []).Distinct()
                        .Select(detail => (Detail: detail, item.TargetKey)))
                    .GroupBy(item => item.Detail)
                    .Select(items => new CauseDetail(items.Key.Label, items.Key.Value,
                        items.Select(item => item.TargetKey).Distinct().Count())).ToArray(),
                EvidenceRecords = group.SelectMany(item => item.EvidenceRecords ?? []).DistinctBy(record => record.Key)
                    .OrderBy(record => record.Timestamp).ToArray()
            })
            .Concat(RecurringFaults(selected, signatures))
            .OrderBy(item => item.Basis).ThenByDescending(item => item.AffectedCount)
            .ThenBy(item => item.Title, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static IEnumerable<CauseFinding> RecurringFaults(IReadOnlyList<Incident> selected, ILookup<string, Incident> signatures)
    {
        foreach (var group in selected.GroupBy(FaultSignature, StringComparer.OrdinalIgnoreCase))
        {
            if (group.Key is null)
                continue;
            var matches = signatures[group.Key].Select(item => item.Key).ToArray();
            if (matches.Length < 2)
                continue;
            var target = group.First();
            var module = EventCatalog.Field(target.Records[0], "ModuleName");
            yield return new($"Recurring fault in {module}", CauseBasis.Recurring, SymptomArea.App,
                $"{target.EntityName ?? "The same app"} failed {matches.Length:N0} times in this module with the same exception code. The module identifies where the failure surfaced.",
                group.Count(), matches, []) { Role = FindingRole.Pattern };
        }
    }

    private static (string Title, string Why, FindingRole Role)? DirectReason(Incident target)
    {
        if (target.Records.FirstOrDefault() is not { } primary)
            return null;

        var exception = EventCatalog.Field(primary, "ExceptionCode");
        var reportCode = EventCatalog.Field(primary, "P2");
        var reason = EventCatalog.Field(primary, "Reason", "FailureReason");
        var storageStatus = EventCatalog.Field(primary, "Status", "StatusCode");
        const FindingRole failure = FindingRole.RecordedOutcome;
        const FindingRole cause = FindingRole.PossibleCause;
        return target.Kind switch
        {
            "App crash" when IsCode(exception, "C0000005") =>
                ("Invalid memory access", "Windows recorded exception 0xC0000005. Code in the process tried to read, write, or execute an address it could not access.", failure),
            "App crash" when IsCode(exception, "C000027B") && target.Records.Any(record =>
                EventCatalog.IsApplicationReport(record) &&
                string.Equals(EventCatalog.Field(record, "EventName"), "APPCRASH", StringComparison.OrdinalIgnoreCase) &&
                IsCode(EventCatalog.Field(record, "P7"), "80040154")) =>
                ("A required Windows component was not registered",
                    "The matching crash report gives error 0x80040154, class not registered. It does not identify which component activation failed.", cause),
            "App crash" when IsCode(exception, "C000027B") =>
                ("An asynchronous Windows Runtime operation failed",
                    "Exception 0xC000027B records a failure carried from an asynchronous operation. The original error or stack in a matching report or dump would identify the operation.", failure),
            "App crash" when GraphicsAppError(primary) == "887A0020" =>
                ("Internal graphics driver error", "The app's crash records DXGI_ERROR_DRIVER_INTERNAL_ERROR. DirectX reported an internal driver error.", failure),
            "Store deployment failed" when IsCode(reportCode, "80073D02") =>
                (EventCatalog.AppxInUseTitle, "The Store report gives error 0x80073D02. It does not identify a file or the app using it.", cause),
            "Update failed" when IsCode(EventCatalog.Field(primary, "errorCode"), "80073D02") =>
                (EventCatalog.AppxInUseTitle, "Windows Update recorded error 0x80073D02. Its record does not identify a file or the app using it.", cause),
            "Windows servicing failed" when EventCatalog.Field(primary, "P2")?.Contains("0x800F0915", StringComparison.OrdinalIgnoreCase) == true &&
                target.Records.Any(record => record.ServicingEvidence is not null) =>
                ("Required repair files were unavailable", "The matching Windows Component-Based Servicing session also reported that it could not find the repair content. The session and package details are shown when recorded.", cause),
            "Windows servicing failed" when EventCatalog.Field(primary, "P2")?.Contains("0x800F0915", StringComparison.OrdinalIgnoreCase) == true =>
                ("Required repair files were unavailable", "Windows servicing reported 0x800F0915 while trying to repair system components.", cause),
            "Application report" when EventCatalog.IsApplicationReport(primary) &&
                string.Equals(EventCatalog.Field(primary, "EventName"), "crashpad_log", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(EventCatalog.Field(primary, "P3")?.Split('|', 2)[0], "OnLogonLaunchError", StringComparison.OrdinalIgnoreCase) &&
                IsCode(EventCatalog.Field(primary, "P4"), "80070002") =>
                ("An updater could not find a file at sign-in", "The app's reporter recorded 0x80070002 during a sign-in launch. It did not name the missing file.", cause),
            "Disk operation retried" when IsCode(storageStatus, "C000009D") =>
                ("The storage device was unreachable", "The disk event reported 0xC000009D. The controller could not reach the device. A disconnected device or interrupted storage path can produce this status.", failure),
            "Disk operation retried" when IsCode(storageStatus, "C00000B5") =>
                ("The storage operation timed out", "The disk event reported 0xC00000B5. The request took longer than Windows allowed.", failure),
            "Wi-Fi disconnected" or "Wi-Fi connection failed" when reason is not null =>
                ("Windows reported a Wi-Fi reason", $"The Wi-Fi log says: {reason}", failure),
            "Stop error" or "Unexpected restart" when target.Records.Any(EventCatalog.IsBugcheckReport) ||
                TargetHasStopCode(primary) =>
                ("Windows stopped with a system error", "A stop code or crash report explains the restart mechanism. The code and any dump are the evidence for investigating the underlying fault.", failure),
            "Graphics driver recovery" or "Graphics engine timeout" or "Graphics driver timeout" =>
                ("Graphics work did not finish in time", "Windows detected a graphics timeout. App commands, the driver, and the GPU can each contribute. The timeout alone leaves the trigger unresolved.", failure),
            _ => null
        };
    }

    private static bool TargetHasStopCode(EventRecord record) =>
        EventCatalog.IsKernelRestart(record) && uint.TryParse(EventCatalog.Field(record, "BugcheckCode"), out var code) && code != 0;

    private static (string Title, string Why)? PrecedingClue(Incident target, Incident context)
    {
        if (target.Kind is "App crash" or "App hang")
        {
            return context.Kind switch
            {
                "Graphics driver recovery" or "Graphics engine timeout" or "Graphics driver timeout" =>
                    ("Possible graphics interruption", "A graphics timeout or recovery was recorded within five minutes before the app failed. This is most relevant if the app was drawing or rendering at the time."),
                "Low virtual memory" =>
                    ("Possible system memory pressure", "Windows reported low virtual memory within five minutes before the app failed. The memory event shows which processes were using the most committed memory."),
                _ => null
            };
        }

        if (context.Kind is "Wake details" or "Resumed from sleep" or "Standby ended")
        {
            return target.Kind switch
            {
                "Wi-Fi disconnected" or "Wi-Fi connection failed" => ("Possible reconnect after waking",
                    "Windows woke or resumed within five minutes before the connection problem. The adapter may have been re-establishing its link."),
                "Graphics engine timeout" or "Graphics driver timeout" or "Graphics driver recovery" =>
                    ("Possible graphics resume problem",
                        "Windows woke or resumed within five minutes before the graphics problem. This makes the display or graphics driver's wake behavior worth checking."),
                _ => null
            };
        }
        return null;
    }

    private static string? FaultSignature(Incident item)
    {
        if (item.Kind != "App crash" || item.EntityKey is null ||
            item.Records.FirstOrDefault() is not { } primary ||
            EventCatalog.Field(primary, "ModuleName") is not { } module ||
            EventCatalog.Field(primary, "ExceptionCode") is not { } code)
            return null;

        return $"{item.EntityKey}|{EventCatalog.Field(primary, "AppVersion")}|{module}|{code}";
    }

    private static bool IsReportReplay(Incident item) =>
        item.Category == Categories.WindowsReporting || item.IsRepeatedReport || IsDelayedGraphicsReport(item);

    private static SymptomArea? AreaOf(string category) => category switch
    {
        Categories.Apps => SymptomArea.App,
        Categories.Display => SymptomArea.Display,
        Categories.Storage => SymptomArea.Storage,
        Categories.Network => SymptomArea.Network,
        Categories.Power => SymptomArea.Power,
        Categories.Memory => SymptomArea.Memory,
        Categories.Hardware => SymptomArea.Hardware,
        _ => null
    };

    private static bool IsCode(string? value, string hex) =>
        string.Equals(value, hex, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(value, $"0x{hex}", StringComparison.OrdinalIgnoreCase);

    private sealed record Observation(string Title, CauseBasis Basis, SymptomArea? Area, string Explanation, string TargetKey,
        IReadOnlyList<string> ContextKeys, IReadOnlyList<EventRecord>? EvidenceRecords = null,
        FindingRole Role = FindingRole.PossibleCause, FindingSupport MaximumSupport = FindingSupport.Strong,
        IReadOnlyList<(string Label, string Value)>? Details = null);
}
