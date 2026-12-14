namespace Ezlog.Core;

public enum IncidentSeverity { Routine, Information, Warning, Error, Critical }

public static class IncidentSeverityClassifier
{
    public static bool Matches(Incident incident, IReadOnlySet<IncidentSeverity>? severities) =>
        severities is null || severities.Contains(Classify(incident));

    public static IncidentSeverity Classify(Incident incident) => incident.Kind switch
    {
        "USB connected" or "USB disconnected" or "System started" or "Shutdown requested" or
        "Sleep started" or "Resumed from sleep" or "Wake details" or "Standby started" or "Standby ended" or
        "Volume checked" or "Storage drive detected" or "Update installed" or "Network connected" or
        "Wi-Fi connected" or "Memory test completed" or "Print job processed" => IncidentSeverity.Routine,
        "Stop error" or "Uncorrected hardware error" => IncidentSeverity.Critical,
        "App crash" or "Unexpected restart" or "Unexpected shutdown report" or
        "Drive reported a bad block" or "Storage controller error" or "Disk operation failed" or
        "File system error" or "File system write failed" or "Device driver problem" or
        "Windows servicing failed" or "Store deployment failed" or "Print job failed" or
        "Memory test found errors" or "Update failed" => IncidentSeverity.Error,
        "Disk operation retried" or "Disk unexpectedly removed" or "Disk paging I/O error" or "Storage reset" or
        "File system needs attention" or "Corrected hardware error" or "App hang" or "Low virtual memory" or
        "Possible memory leak" or "Graphics driver recovery" or "Graphics engine timeout" or "Graphics driver timeout" or
        "App graphics access blocked" or "Crash dump unavailable" or "Wi-Fi connection failed" or
        EventCatalog.DnsLookupTimeout or EventCatalog.DhcpAddressUnavailable => IncidentSeverity.Warning,
        "Graphics diagnostic" or "Kernel diagnostic" or EventCatalog.SavedDiagnosticReport => IncidentSeverity.Information,
        _ when incident.Category == Categories.Markers => IncidentSeverity.Routine,
        _ when incident.Records.FirstOrDefault()?.Fields.TryGetValue("WindowsLevel", out var level) == true => level switch
        {
            "1" => IncidentSeverity.Critical,
            "2" => IncidentSeverity.Error,
            "3" => IncidentSeverity.Warning,
            "4" => IncidentSeverity.Information,
            _ => IncidentSeverity.Routine
        },
        _ => IncidentSeverity.Routine
    };
}
