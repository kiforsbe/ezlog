using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

public sealed partial record GraphicsReportEvidence(DateTimeOffset CaptureHint, IReadOnlyList<EventRecord> Records,
    string? Limitation)
{
    public GraphicsDumpEvidence? Dump { get; init; }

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
            !string.Equals(EventCatalog.Field(report, "EventName"), "LiveKernelEvent", StringComparison.OrdinalIgnoreCase) ||
            EventCatalog.Field(report, "P1") is not { } code ||
            code.Trim().ToUpperInvariant() is not ("117" or "141" or "142" or "193" or "1A8" or "1B8"
                or "0X117" or "0X141" or "0X142" or "0X193" or "0X1A8" or "0X1B8") ||
            EventCatalog.Field(report, "AttachedFiles") is not { } files)
            return [];

        return files.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(line => WatchdogAttachment().Match(line.Trim())).Where(match => match.Success);
    }

    [GeneratedRegex(@"^(?:\\\\\?\\)?[A-Za-z]:\\[^\r\n]*\\LiveKernelReports\\(?<kind>WATCHDOG\d*)\\(?<filename>\k<kind>-(?<time>\d{8}-\d{4})\.dmp)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WatchdogAttachment();
}

public sealed record GraphicsDumpEvidence(string? Image, string? Process);
