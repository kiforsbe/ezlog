namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static IEnumerable<Observation> AppDeploymentCauses(Incident item)
    {
        var deployment = item.Records.Select(EventCatalog.AppxReason).FirstOrDefault(reason => reason.HasValue);
        if (deployment is { } appx)
            yield return new(appx.Title, CauseBasis.Recorded, null, appx.Why, item.Key, [],
                item.Records.Where(EventCatalog.IsAppxFailure).ToArray());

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
}
