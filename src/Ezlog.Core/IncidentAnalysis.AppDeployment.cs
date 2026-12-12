namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static IEnumerable<Observation> AppDeploymentCauses(Incident item)
    {
        var deployment = item.Records.Select(EventCatalog.AppxReason).FirstOrDefault(reason => reason.HasValue);
        if (deployment is { } appx)
            yield return new(appx.Title, CauseBasis.Recorded, null, appx.Why, item.Key, [],
                item.Records.Where(evidence => EventCatalog.IsAppxFailure(evidence) || EventCatalog.IsAppxUsageEvidence(evidence)).ToArray(),
                Details: appx.Title == EventCatalog.AppxInUseTitle ? AppxUsageDetails(item).ToArray() : null);

        var record = item.Records.FirstOrDefault(evidence => EventCatalog.ReadRuntimeFailure(evidence)?.Exception is not null);
        if (record is null || EventCatalog.ReadRuntimeFailure(record)?.Exception is not { } exception)
            yield break;

        var (title, explanation) = exception switch
        {
            "System.IO.FileNotFoundException" => ("A required file could not be found",
                "The app's .NET runtime reported a missing file or assembly. The original exception may identify it."),
            "System.IO.DirectoryNotFoundException" => ("A required folder could not be found",
                "The app's .NET runtime reported that a directory in a path did not exist."),
            "System.UnauthorizedAccessException" => ("The app was denied access",
                "The app's .NET runtime reported that it could not access a resource with the current permissions."),
            "System.OutOfMemoryException" => ("The app could not allocate memory",
                "The app's .NET runtime reported a failed allocation. Process limits, a large allocation, or wider memory pressure can cause it."),
            "System.StackOverflowException" => ("The app ran out of stack space",
                "The app's .NET runtime recorded exhausted call-stack space. Deep or repeated calls can cause this."),
            _ => ("An unhandled .NET exception stopped the app",
                $"The runtime recorded {exception}. The original Windows record includes the exception detail when available.")
        };
        var role = exception is "System.IO.FileNotFoundException" or "System.IO.DirectoryNotFoundException" or
            "System.UnauthorizedAccessException" ? FindingRole.PossibleCause : FindingRole.RecordedOutcome;
        yield return new(title, CauseBasis.Recorded, SymptomArea.App, explanation, item.Key, [], [record], role);
    }

    private static IEnumerable<(string Label, string Value)> AppxUsageDetails(Incident incident)
    {
        var records = incident.Records;
        var usage = records.Where(EventCatalog.IsAppxUsageEvidence).ToArray();
        const string appsMarker = "the following apps need to be closed ";
        var hasFile = false;
        foreach (var record in usage.Where(record => record.Id is 7017 or 7018))
        {
            if (EventCatalog.Field(record, "FileName") is not { } file)
                continue;

            hasFile = true;
            var executable = EventCatalog.Field(record, "ExecutableName");
            var process = EventCatalog.Field(record, "ProcessId");
            var holder = executable ?? EventCatalog.Field(record, "ApplicationUserModelId");
            if (process is not null && process != "0")
                holder = holder is null ? $"PID {process}" : $"{holder} (PID {process})";
            yield return ("File in use", holder is null ? file : $"{file} · Held by {holder}");
        }

        var apps = usage.Where(record => record.Id == 419 && EventCatalog.Field(record, "filename") is not null)
            .Select(record => (Names: EventCatalog.Field(record, "filename")!, Label: record.InstalledPackageDisplayName)).ToArray();
        if (apps.Length == 0)
        {
            // Older entries can repeat the event 419 text in event 404 even when event 419 is absent.
            apps = records.Where(EventCatalog.IsAppxFailure).Select(record => EventCatalog.Field(record, "SummaryError"))
                .OfType<string>().Select(summary => (Summary: summary, Offset: summary.IndexOf(appsMarker, StringComparison.OrdinalIgnoreCase)))
                .Where(item => item.Offset >= 0)
                .Select(item => (Names: item.Summary[(item.Offset + appsMarker.Length)..].TrimEnd('.'), Label: (string?)null)).ToArray();
        }
        foreach (var (names, label) in apps)
        {
            var packages = names.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (packages.Length > 1 && packages.Any(package => package.Split('_').Length != 5))
            {
                yield return ("Apps Windows asked to close", names);
                continue;
            }
            foreach (var package in packages)
            {
                var name = package.Trim(',', ';').Split('_', 2)[0];
                if (PackageLabels.FriendlyName(name, label) is { Length: > 0 } app)
                    yield return ("App Windows asked to close", app);
            }
        }

        if (incident.EntityName is { } affected)
            yield return ("Package being changed", affected);
        foreach (var record in usage.Where(record => record.Id == 664))
        {
            if (EventCatalog.Field(record, "PackageMoniker")?.Split('_', 2)[0] is { } package &&
                PackageLabels.FriendlyName(package, record.InstalledPackageDisplayName) is { } name)
                yield return ("Package Windows found in use", name);
        }
        if (usage.Any(record => record.Id == 605))
            yield return ("Deployment check", "A runtime dependency was still in use.");
        if (records.Where(EventCatalog.IsAppxFailure).Select(record => EventCatalog.Field(record, "CallingProcess"))
                .FirstOrDefault(process => process is not null && !string.Equals(process, "NULL", StringComparison.OrdinalIgnoreCase)) is { } caller)
            yield return ("Requested by", caller);
        if (!hasFile)
            yield return ("Exact file", "Windows did not record a file name.");
    }
}
