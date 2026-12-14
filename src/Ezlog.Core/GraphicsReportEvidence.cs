using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

public sealed partial record GraphicsReportEvidence(DateTimeOffset CaptureHint, IReadOnlyList<EventRecord> Records,
    string? Limitation)
{
    public GraphicsDumpEvidence? Dump { get; init; }

    public const string KernelReportChannel = "Microsoft-Windows-WerKernel/Operational";
    public const string KernelReportProvider = "Microsoft-Windows-WerKernel";

    internal static string? ReadKernelCaptureName(EventRecord record) =>
        record.Id == 1002 && record.Version == 0 &&
        EventCatalog.Equal(record.Channel, KernelReportChannel) && EventCatalog.Equal(record.Provider, KernelReportProvider) &&
        EventCatalog.Field(record, "Status") == "0" &&
        EventCatalog.Field(record, "ReportId") is { } file && WatchdogFilename().IsMatch(file) &&
        EventCatalog.Field(record, "ComponentName") is { } component &&
        file.StartsWith(component + "-", StringComparison.OrdinalIgnoreCase) ? file : null;

    public static string? ReadAttachmentName(EventRecord report)
    {
        var records = ReadWatchdogAttachments(report).Select(match => match.Groups["filename"].Value)
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
        return records.Length == 1 ? records[0] : null;
    }

    public static DateTimeOffset? ReadCaptureHint(EventRecord report, TimeZoneInfo zone)
    {
        var matches = ReadWatchdogAttachments(report).Select(match => match.Groups["time"].Value)
            .Distinct().Take(2).ToArray();
        if (matches.Length != 1 || !DateTime.TryParseExact(matches[0], "yyyyMMdd-HHmm",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var local) ||
            local.Year is < 2000 or 9999 || zone.IsAmbiguousTime(local) || zone.IsInvalidTime(local))
            return null;

        var candidate = new DateTimeOffset(local, zone.GetUtcOffset(local)).ToUniversalTime();
        return candidate <= report.Timestamp ? candidate : null;
    }

    private static IEnumerable<Match> ReadWatchdogAttachments(EventRecord report)
    {
        if (!EventCatalog.IsApplicationReport(report) ||
            !EventCatalog.IsGraphicsWindowsReport(report) ||
            EventCatalog.Field(report, "AttachedFiles") is not { } files)
            return [];

        return files.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(line => WatchdogAttachment().Match(line.Trim())).Where(match => match.Success);
    }

    [GeneratedRegex(@"^(?:\\\\\?\\)?[A-Za-z]:\\[^\r\n]*\\LiveKernelReports\\(?<kind>WATCHDOG\d*)\\(?<filename>\k<kind>-(?<time>\d{8}-\d{4})\.dmp)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WatchdogAttachment();

    [GeneratedRegex(@"\AWATCHDOG\d*-\d{8}-\d{4}\.dmp\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WatchdogFilename();
}

public sealed record GraphicsDumpEvidence(string? Image, string? Process);
