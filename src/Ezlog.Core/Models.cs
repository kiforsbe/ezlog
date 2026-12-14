namespace Ezlog.Core;

public sealed record EventRecord(
    string Channel,
    string Provider,
    int Id,
    byte Version,
    long RecordId,
    DateTimeOffset Timestamp,
    IReadOnlyDictionary<string, string> Fields,
    string? Message = null,
    string? Xml = null,
    string? Generation = null)
{
    public GraphicsReportEvidence? GraphicsEvidence { get; init; }
    public ServicingEvidence? ServicingEvidence { get; init; }
    public WerReportEvidence? WerEvidence { get; init; }
    public bool WerReportAccessDenied { get; init; }
    public WindowsUpdateDetails? UpdateDetails { get; init; }
    public HostedWorkload? HostedWorkload { get; init; }
    public string? InstalledPackageDisplayName { get; init; }

    public string Key => FormattableString.Invariant(
        $"{Channel.ToUpperInvariant()}|{Generation}|{RecordId}|{Timestamp.UtcTicks}");
}

public sealed record WindowsUpdateDetails(string? Description, Uri? SupportUrl);

public sealed record Incident(
    string Key,
    DateTimeOffset Timestamp,
    string Category,
    string Kind,
    string Title,
    string? EntityKey,
    string? EntityName,
    string Description,
    IReadOnlyList<EventRecord> Records)
{
    public bool IsRepeatedReport { get; init; }
    public int EarlierReportCount { get; init; }
    public string? OriginalGraphicsCaptureKey { get; init; }
}

public readonly record struct DateRange(DateTimeOffset Start, DateTimeOffset End)
{
    public bool Contains(DateTimeOffset time) => time >= Start && time < End;
}

public sealed record SourceCoverage(string Channel, DateTimeOffset? OldestAvailable, string? Limitation);

public sealed record EventReadResult(IReadOnlyList<EventRecord> Records, IReadOnlyList<SourceCoverage> Coverage);

public static class Categories
{
    public const string Apps = "Apps";
    public const string Devices = "Devices";
    public const string Storage = "Storage";
    public const string Network = "Network";
    public const string Power = "Power";
    public const string Updates = "Updates";
    public const string Display = "Display";
    public const string WindowsReporting = "Windows reporting";
    public const string Memory = "Memory";
    public const string Printing = "Printing";
    public const string Protection = "Protection";
    public const string Hardware = "Hardware";
    public const string Markers = "Markers";
    public const string Other = "Other";
}
