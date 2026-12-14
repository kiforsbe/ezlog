using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using Ezlog.Core;
using EventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

public sealed record WindowsDiagnosticResult(IReadOnlyList<EventRecord> Records, IReadOnlyList<DiagnosticInspection> Inspections);

public static class WindowsDiagnosticInspection
{
    private const string AppxChannel = "Microsoft-Windows-AppXDeploymentServer/Operational";
    private const string AppxProvider = "Microsoft-Windows-AppXDeployment-Server";
    private const int ActivityLimit = 12;
    private const int WindowLimit = 6;

    public static async Task<WindowsDiagnosticResult> CollectAsync(IReadOnlyList<Incident> selected, CancellationToken token)
    {
        var records = new List<EventRecord>();
        var inspections = new List<DiagnosticInspection>();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            var updates = await Task.Run(() =>
            {
                InspectDeployments(selected, inspections, budget.Token);
                return WindowsUpdateHistory.Enrich(selected.SelectMany(incident => incident.Records), budget.Token);
            }, budget.Token).ConfigureAwait(false);
            records.AddRange(updates);

            var read = new WindowsEventSource();
            var radius = TimeSpan.FromMinutes(5);
            var anchors = new List<DateTimeOffset>();
            foreach (var time in selected.Where(incident => incident.Records.Count > 0).Select(incident => incident.Timestamp).OrderDescending())
                if (anchors.Count == 0 || anchors[^1] - time > radius)
                    anchors.Add(time);
            var unavailable = new HashSet<string>();
            var completed = 0;
            try
            {
                foreach (var time in Sample(anchors, WindowLimit))
                {
                    var window = new DateRange(time - radius, time + radius);
                    var result = await read.ReadAsync(window, budget.Token).ConfigureAwait(false);
                    records.AddRange(result.Records);
                    unavailable.UnionWith(result.Coverage.Where(item => item.Limitation is not null || item.OldestAvailable > window.Start)
                        .Select(item => item.Channel));
                    completed++;
                }
            }
            finally
            {
                if (completed > 0)
                {
                    var distinct = records.Select(record => record.Key).Distinct().Count();
                    var status = $"Read {distinct:N0} monitored records within five minutes of {completed:N0} selected event times.";
                    if (completed < anchors.Count)
                        status += " The selected series was sampled.";
                    if (unavailable.Count > 0)
                        status += $" {unavailable.Count:N0} channels had limited coverage.";
                    inspections.Add(new("Surrounding Windows events", status, []));
                }
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            inspections.Add(new("Evidence collection limit",
                "The local evidence time limit was reached. The diagnosis uses the records collected so far.", []));
        }

        var original = selected.SelectMany(incident => incident.Records).ToArray();
        var selectedKeys = original.Select(record => record.Key).ToHashSet(StringComparer.Ordinal);
        var artifacts = records.Where(record => selectedKeys.Contains(record.Key)).Concat(original).ToArray();
        var graphics = artifacts.Select(record => record.GraphicsEvidence).OfType<GraphicsReportEvidence>()
            .GroupBy(item => item.CaptureHint).Select(group => group.OrderByDescending(item => item.Dump is not null)
                .ThenByDescending(item => item.Records.Count).First()).ToArray();
        if (graphics.Length > 0)
        {
            var signals = graphics.SelectMany(item => item.Records).DistinctBy(record => record.Key)
                .OrderBy(record => record.Timestamp).ToArray();
            var dumps = graphics.Count(item => item.Dump is not null);
            var status = $"Checked Windows history near {graphics.Length:N0} original capture times and found {signals.Length:N0} matching records.";
            if (dumps > 0)
                status += $" Local dump analysis was available for {dumps:N0} capture times.";
            if (dumps < graphics.Length)
                status += $" No local dump analysis was available for {graphics.Length - dumps:N0} capture times.";
            if (graphics.Any(item => item.Limitation is not null))
                status += " Windows log or dump access was limited for some captures.";
            inspections.Add(new("Graphics capture evidence", status, Sample(signals, 24).ToArray()));
        }

        var reports = artifacts.Where(record => record.WerEvidence is not null || record.ServicingEvidence is not null)
            .DistinctBy(record => record.Key).ToArray();
        if (reports.Length > 0)
            inspections.Add(new("Windows diagnostic artifacts",
                $"Matched {reports.Length:N0} selected event records to accessible Windows error-report metadata or servicing log excerpts.",
                Sample(reports, 24).ToArray()));
        var protectedReports = artifacts.Where(record => record.WerReportAccessDenied)
            .DistinctBy(record => record.Key).ToArray();
        if (protectedReports.Length > 0)
            inspections.Add(new("Protected Windows error report",
                "The event log had no app name and Windows denied access to the saved report. An administrator can retry the exact report lookup.",
                Sample(protectedReports, 24).ToArray()));

        return new(records.Concat(inspections.Where(item => item.Title == "App package deployment history")
            .SelectMany(item => item.Records)).DistinctBy(record => record.Key).ToArray(), inspections);
    }

    private static void InspectDeployments(IReadOnlyList<Incident> selected, List<DiagnosticInspection> result, CancellationToken token)
    {
        var events = selected.SelectMany(incident => incident.Records)
            .Where(record => IsDeployment(record) && record.Id is 401 or 404).ToArray();
        var activities = events.Select(record => (Record: record, Activity: Activity(record)))
            .Where(item => item.Activity is not null).GroupBy(item => item.Activity!.Value)
            .Select(group => group.OrderBy(item => item.Record.Id).First()).OrderByDescending(item => item.Record.Timestamp).ToArray();
        var labels = new WindowsPackageLabels();
        foreach (var (anchor, activity) in Sample(activities, ActivityLimit))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var activityText = Field(anchor, "SystemActivityId")!;
                if (activityText.Length != 38 || !Guid.TryParseExact(activityText, "B", out _))
                    activityText = activity!.Value.ToString("B");
                var selector = $"*[System[Provider[@Name='{AppxProvider}'] and Correlation[@ActivityID='{activityText}'] and " +
                    "(EventID=400 or EventID=401 or EventID=404 or EventID=419 or EventID=605 or EventID=664 or EventID=7017 or EventID=7018)]]";
                var matched = ReadAppx(selector, labels, token, 32).Where(record => Activity(record) == activity).ToList();
                var status = matched.Count > 0
                    ? $"Windows returned {matched.Count:N0} records for the exact deployment activity."
                    : "Windows returned no retained records for the exact deployment activity.";
                if (matched.Count == 32)
                    status += " The inspection reached its record limit.";

                result.Add(new("App package deployment history", status, matched));
                var outcome = FindSuccess(matched.Prepend(anchor), anchor, labels, token);
                if (outcome.Record is { } success)
                    matched.Add(success);
                result[^1] = new("App package deployment history", $"{status} {outcome.Status}", matched);
            }
            catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or TimeoutException)
            {
                result.Add(new("App package deployment history", "Windows could not complete the exact deployment activity lookup.", []));
            }
        }
        if (activities.Length > ActivityLimit)
            result.Add(new("App package deployment coverage", $"Checked a sample of {ActivityLimit:N0} distinct deployment activities.", []));
        if ((events.Length > 0 && activities.Length == 0) || selected.Any(item => item.Kind is "Store deployment failed" or "Update failed"))
            result.Add(new("Store and Windows Update reports",
                "Where a report has no matching AppX activity ID, surrounding events are timing clues and cannot identify the exact deployment attempt.", []));
    }

    private static (EventRecord? Record, string Status) FindSuccess(IEnumerable<EventRecord> records, EventRecord anchor,
        WindowsPackageLabels labels, CancellationToken token)
    {
        var packageRecord = records.FirstOrDefault(record => record.Id == 401);
        if (packageRecord is null || Field(packageRecord, "PackageFullName") is not { Length: > 0 and <= 200 } package ||
            package.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch is not ('.' or '_' or '-' or '~')) ||
            !uint.TryParse(Field(packageRecord, "DeploymentOperation"), NumberStyles.None, CultureInfo.InvariantCulture, out var operation))
            return (null, "The exact package operation needed to match a later success was unavailable.");

        var now = DateTimeOffset.UtcNow;
        var end = anchor.Timestamp.AddHours(24);
        if (end > now)
            end = now;
        if (end <= anchor.Timestamp)
            return (null, "There is no later recorded history to check yet.");
        var selector = FormattableString.Invariant(
            $"*[System[Provider[@Name='{AppxProvider}'] and EventID=400 and TimeCreated[@SystemTime > '{anchor.Timestamp.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffffffZ}' and @SystemTime <= '{end.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffffffZ}']]] and *[EventData[Data[@Name='PackageFullName']='{package}' and Data[@Name='DeploymentOperation']='{operation}']]");
        try
        {
            var success = ReadAppx(selector, labels, token, 1).FirstOrDefault();
            return success is null
                ? (null, end == now
                    ? "No later success for the same package version and operation was found up to collection time."
                    : "No later success for the same package version and operation was found in the following 24-hour window.")
                : (success, "A later record confirms the same package version and operation succeeded within 24 hours.");
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or TimeoutException)
        {
            return (null, "Windows could not complete the lookup for a later successful operation.");
        }
    }

    private static IEnumerable<EventRecord> ReadAppx(string selector, WindowsPackageLabels labels, CancellationToken token, int limit)
    {
        using var reader = new EventLogReader(new EventLogQuery(AppxChannel, PathType.LogName, selector));
        for (var index = 0; index < limit; index++)
        {
            token.ThrowIfCancellationRequested();
            using var native = reader.ReadEvent(TimeSpan.FromSeconds(1));
            if (native is null)
                yield break;
            if (WindowsEventProjection.Convert(native, AppxChannel) is { } record && IsDeployment(record))
                yield return labels.Enrich(record);
        }
    }

    private static bool IsDeployment(EventRecord record) => record.Version == 0 &&
        string.Equals(record.Channel, AppxChannel, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(record.Provider, AppxProvider, StringComparison.OrdinalIgnoreCase);

    private static Guid? Activity(EventRecord record) =>
        Guid.TryParse(Field(record, "SystemActivityId"), out var id) && id != Guid.Empty ? id : null;

    private static string? Field(EventRecord record, string name) =>
        record.Fields.TryGetValue(name, out var value) ? value.Trim() : null;

    private static IEnumerable<T> Sample<T>(IReadOnlyList<T> items, int limit) =>
        items.Count <= limit ? items : Enumerable.Range(0, limit).Select(index => items[index * (items.Count - 1) / (limit - 1)]);
}
