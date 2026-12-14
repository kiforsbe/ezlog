namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    private static readonly TimeSpan ReportWindow = TimeSpan.FromMinutes(5);

    public static IReadOnlyList<Incident> Build(IReadOnlyList<EventRecord> records)
    {
        var source = records
            .Concat(records.SelectMany(record => record.GraphicsEvidence?.Records ?? [])
                .Where(record => GraphicsReportEvidence.ReadKernelCaptureName(record) is not null))
            .DistinctBy(record => record.Key, StringComparer.OrdinalIgnoreCase)
            .OrderBy(record => record.Timestamp)
            .ThenBy(record => record.RecordId)
            .ToArray();
        var primaryReports = source.Where(record => EventCatalog.ApplicationKind(record) is not null)
            .Select(record => (Record: record, ReportId: ReadId(record, "IntegratorReportId", "ReportId")))
            .Where(item => item.ReportId.HasValue)
            .ToLookup(item => item.ReportId!.Value, item => item.Record);

        var evidence = new Dictionary<string, List<EventRecord>>(StringComparer.OrdinalIgnoreCase);
        var attached = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var repeatReports = JoinProblemReports(source, primaryReports, evidence, attached);
        var reportingActivity = JoinGraphicsCaptures(source, repeatReports, evidence, attached);

        JoinBootEvidence(source, evidence, attached);
        JoinSleepAndMemoryEvidence(source, evidence, attached);
        JoinUpdateEvidence(source, evidence, attached);
        JoinInstallerEvidence(source, evidence, attached);
        JoinAppDeploymentEvidence(source, evidence, attached);
        JoinNetworkDeviceEvidence(source, evidence, attached);
        JoinPrintAndProtectionEvidence(source, evidence, attached);

        return source.Where(record => !attached.Contains(record.Key) && !EventCatalog.IsAppxUsageDiagnostic(record))
            .Select(record =>
            {
                var incident = reportingActivity.TryGetValue(record.Key, out var capture)
                    ? EventCatalog.ReportingActivity(record, capture)
                    : repeatReports.GetValueOrDefault(record.Key) > 0 && EventCatalog.IsQueuedWindowsReport(record)
                        ? EventCatalog.ReportingActivity(record, null)
                        : EventCatalog.Interpret(record);
                if (repeatReports.TryGetValue(record.Key, out var earlier))
                    incident = incident with { IsRepeatedReport = true, EarlierReportCount = earlier };
                return evidence.TryGetValue(record.Key, out var supporting)
                    ? EventCatalog.WithEvidence(incident, [record, ..supporting])
                    : incident;
            })
            .OrderByDescending(incident => incident.Timestamp)
            .ThenBy(incident => incident.Key, StringComparer.Ordinal)
            .ToArray();
    }

    private static Dictionary<string, EventRecord?> JoinGraphicsCaptures(EventRecord[] source,
        Dictionary<string, int> repeatReports, Dictionary<string, List<EventRecord>> evidence, HashSet<string> attached)
    {
        var originals = source.Select(record => (Record: record, File: GraphicsReportEvidence.ReadKernelCaptureName(record)))
            .Where(item => item.File is not null).ToLookup(item => item.File!, item => item.Record, StringComparer.OrdinalIgnoreCase);
        var activity = new Dictionary<string, EventRecord?>(StringComparer.Ordinal);
        var historicalEvidence = new Dictionary<string, EventRecord>(StringComparer.Ordinal);
        foreach (var report in source.Where(record => EventCatalog.IsApplicationReport(record) && EventCatalog.IsGraphicsWindowsReport(record)))
        {
            var hint = report.GraphicsEvidence?.CaptureHint ?? GraphicsReportEvidence.ReadCaptureHint(report, TimeZoneInfo.Local);
            EventRecord? original = null;
            if (hint is { } minute && GraphicsReportEvidence.ReadAttachmentName(report) is { } file)
            {
                var matches = originals[file].Where(record => record.Timestamp >= minute &&
                    record.Timestamp < minute.AddMinutes(1) && record.Timestamp <= report.Timestamp).Take(2).ToArray();
                if (matches is [var match])
                    original = match;
            }

            var captured = original?.Timestamp ?? hint;
            if (repeatReports.GetValueOrDefault(report.Key) > 0 ||
                (captured is { } time && report.Timestamp - time >= TimeSpan.FromMinutes(3)))
            {
                activity.Add(report.Key, original);
                if (original is not null && (!historicalEvidence.TryGetValue(original.Key, out var saved) ||
                    (saved.GraphicsEvidence?.Dump is null && report.GraphicsEvidence?.Dump is not null)))
                    historicalEvidence[original.Key] = report;
            }
            else if (original is not null)
                AddEvidence(original, report, evidence, attached);
        }

        foreach (var (key, report) in historicalEvidence)
        {
            if (!evidence.ContainsKey(key))
                evidence[key] = [report];
        }
        return activity;
    }

    private static Dictionary<string, int> JoinProblemReports(EventRecord[] source, ILookup<Guid, EventRecord> primaryReports,
        Dictionary<string, List<EventRecord>> evidence, HashSet<string> attached)
    {
        var repeats = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var groups = source.Where(EventCatalog.IsApplicationReport).GroupBy(record =>
        {
            var id = ReadId(record, "ReportId");
            var type = EventCatalog.Field(record, "EventName")?.ToUpperInvariant();
            return (Id: id, Type: type, record.Generation,
                Signature: (EventCatalog.Field(record, "P1"), EventCatalog.Field(record, "P2"),
                    EventCatalog.Field(record, "P3"), EventCatalog.Field(record, "P4"), EventCatalog.Field(record, "P5"),
                    EventCatalog.Field(record, "P6"), EventCatalog.Field(record, "P7"), EventCatalog.Field(record, "P8"),
                    EventCatalog.Field(record, "P9"), EventCatalog.Field(record, "P10")),
                UngroupedKey: id is null || type is null ? record.Key : null);
        });

        foreach (var group in groups)
        {
            var reports = group.ToArray();
            var earlier = 0;
            for (var index = 1; index < reports.Length; index++)
            {
                while (reports[index].Timestamp - reports[earlier].Timestamp > TimelineBurst.MaximumSpan)
                    earlier++;
                repeats.Add(reports[index].Key, earlier);
            }

            if (group.Key.Id is { } id && EventCatalog.ReportApplicationKind(group.Key.Type) is { } kind)
            {
                var matches = primaryReports[id].Where(candidate => candidate.Generation == group.Key.Generation
                    && EventCatalog.ApplicationKind(candidate) == kind
                    && group.Any(report => (report.Timestamp - candidate.Timestamp).Duration() <= ReportWindow))
                    .Take(2).ToArray();
                if (matches.Length == 1)
                {
                    var matchingReports = reports.Where(report => (report.Timestamp - matches[0].Timestamp).Duration() <= ReportWindow);
                    var firstMatch = matchingReports.First();
                    foreach (var report in matchingReports.TakeWhile(report => report.Timestamp - firstMatch.Timestamp <= TimelineBurst.MaximumSpan))
                        AddEvidence(matches[0], report, evidence, attached);
                }
            }
        }
        return repeats;
    }

    private static void JoinBootEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        EventRecord? boot = null;
        var pending = new List<EventRecord>();
        foreach (var record in source)
        {
            if (EventCatalog.IsBootBoundary(record))
            {
                AttachCurrentBoot();
                boot = record;
                pending.Clear();
            }
            else if (boot is not null && record.Generation == boot.Generation &&
                record.Timestamp - boot.Timestamp <= TimeSpan.FromMinutes(10) &&
                (EventCatalog.IsUnexpectedRestartEvidence(record) || EventCatalog.IsDumpFailure(record)))
            {
                pending.Add(record);
            }
        }

        AttachCurrentBoot();
        return;

        void AttachCurrentBoot()
        {
            if (boot is null)
            {
                return;
            }

            var primary = pending.Where(EventCatalog.IsKernelRestart).Take(2).ToArray();
            if (primary.Length != 1)
            {
                return;
            }

            AddEvidence(primary[0], boot, evidence, attached);
            foreach (var item in pending.Where(item => !EventCatalog.IsKernelRestart(item)))
            {
                AddEvidence(primary[0], item, evidence, attached);
            }
        }
    }

    private static void JoinUpdateEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var groups = source.Where(EventCatalog.IsUpdate)
            .Select(record => (Record: record, Identity: EventCatalog.UpdateIdentity(record)))
            .Where(item => item.Identity is not null)
            .GroupBy(item => (item.Identity, item.Record.Id, Error: EventCatalog.Field(item.Record, "errorCode")));

        foreach (var group in groups)
        {
            var operational = group.Where(item => EventCatalog.Equal(item.Record.Channel,
                "Microsoft-Windows-WindowsUpdateClient/Operational")).Select(item => item.Record).ToArray();
            var system = group.Where(item => EventCatalog.Equal(item.Record.Channel, "System"))
                .Select(item => item.Record).ToArray();
            foreach (var primary in system)
            {
                var matches = operational.Where(candidate =>
                    (primary.Timestamp - candidate.Timestamp).Duration() <= TimeSpan.FromSeconds(2)).Take(2).ToArray();
                if (matches.Length == 1 && system.Count(candidate =>
                        (candidate.Timestamp - matches[0].Timestamp).Duration() <= TimeSpan.FromSeconds(2)) == 1)
                {
                    AddEvidence(primary, matches[0], evidence, attached);
                }
            }
        }
    }

    private static void JoinInstallerEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var groups = source.Where(EventCatalog.IsInstaller)
            .Select(record => (Record: record, Product: EventCatalog.MsiProductCode(record),
                Process: EventCatalog.Field(record, "ExecutionProcessId"), Kind: EventCatalog.MsiKind(record)))
            .Where(item => item.Product is not null && uint.TryParse(item.Process, out var process) && process != 0 &&
                item.Kind is "Software installed" or "Software install failed")
            .GroupBy(item => (item.Product, item.Process, item.Kind));
        foreach (var group in groups)
        {
            var status = group.Where(item => item.Record.Id == 1033).Select(item => item.Record).ToArray();
            var outcome = group.Where(item => item.Record.Id is 11707 or 11708).Select(item => item.Record).ToArray();
            foreach (var primary in status)
            {
                var matching = outcome.Where(candidate => WithinInstallerWindow(primary, candidate)).Take(2).ToArray();
                if (matching.Length == 1 && status.Count(candidate => WithinInstallerWindow(candidate, matching[0])) == 1)
                {
                    AddEvidence(primary, matching[0], evidence, attached);
                }
            }
        }

        static bool WithinInstallerWindow(EventRecord left, EventRecord right) =>
            left.Generation == right.Generation && (left.Timestamp - right.Timestamp).Duration() <= TimeSpan.FromSeconds(2);
    }

    private static void AddEvidence(EventRecord primary, EventRecord supporting,
        Dictionary<string, List<EventRecord>> evidence, HashSet<string> attached)
    {
        if (!attached.Add(supporting.Key))
        {
            return;
        }

        if (!evidence.TryGetValue(primary.Key, out var records))
        {
            records = [];
            evidence.Add(primary.Key, records);
        }

        records.Add(supporting);
    }

    private static Guid? ReadId(EventRecord record, params string[] keys) =>
        Guid.TryParse(EventCatalog.Field(record, keys), out var id) && id != Guid.Empty ? id : null;
}
