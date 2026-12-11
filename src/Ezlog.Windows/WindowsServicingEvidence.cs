using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed partial class WindowsServicingEvidence
{
    private const int LogTailBytes = 2 * 1024 * 1024;
    private DateTimeOffset lastRead;
    private string[] lines = [];

    internal EventRecord Enrich(EventRecord record, CancellationToken cancellationToken)
    {
        if (record is not { Channel: "Application", Provider: "Windows Error Reporting", Id: 1001, Version: 0 } ||
            !record.Fields.TryGetValue("EventName", out var type) ||
            !type.Equals("WindowsServicingFailureInfo", StringComparison.OrdinalIgnoreCase) ||
            !record.Fields.TryGetValue("P2", out var problem) || ErrorCode().Match(problem) is not { Success: true } code)
            return record;

        if (DateTimeOffset.UtcNow - lastRead >= TimeSpan.FromSeconds(15))
        {
            lines = ReadLocalLogs(cancellationToken);
            lastRead = DateTimeOffset.UtcNow;
        }

        return record with { ServicingEvidence = Find(lines, record.WerEvidence?.Created ?? record.Timestamp, code.Value, TimeZoneInfo.Local) };
    }

    internal static ServicingEvidence? Find(IEnumerable<string> lines, DateTimeOffset timestamp, string errorCode,
        TimeZoneInfo zone)
    {
        var matches = new List<(DateTimeOffset Time, string Session, string? Component, bool IsSessionOutcome, string Line)>();
        foreach (var line in lines)
        {
            var result = SessionLine().Match(line);
            if (!result.Success || !result.Groups["code"].Value.Equals(errorCode, StringComparison.OrdinalIgnoreCase) ||
                !DateTime.TryParseExact(result.Groups["time"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var time) || zone.IsAmbiguousTime(time) || zone.IsInvalidTime(time))
                continue;

            var absolute = new DateTimeOffset(time, zone.GetUtcOffset(time)).ToUniversalTime();
            if ((timestamp - absolute).Duration() > TimeSpan.FromSeconds(20))
                continue;

            var detail = result.Groups["detail"].Value;
            var component = PackageName().Match(detail);
            matches.Add((absolute, result.Groups["session"].Value,
                component.Success ? component.Groups[1].Value : null,
                detail.StartsWith("failed to perform store corruption detect and repair", StringComparison.OrdinalIgnoreCase), line));
        }

        var outcomes = matches.Where(match => match.IsSessionOutcome).GroupBy(match => match.Session).Take(2).ToArray();
        if (outcomes.Length != 1)
            return null;

        var outcome = outcomes[0].MinBy(match => (match.Time - timestamp).Duration());
        var components = matches.Where(match => match.Session == outcome.Session).Select(match => match.Component)
            .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
        return new(outcome.Time, outcome.Session, errorCode.ToUpperInvariant(), components.Length == 1 ? components[0] : null)
        {
            Excerpts = matches.Where(match => match.Session == outcome.Session).Select(match => match.Line).Distinct().ToArray()
        };
    }

    private static string[] ReadLocalLogs(CancellationToken cancellationToken)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length == 0)
            return [];

        var directory = Path.Combine(windows, "Logs", "CBS");
        var files = new List<string> { Path.Combine(directory, "CBS.log") };
        try
        {
            files.AddRange(new DirectoryInfo(directory).EnumerateFiles("CbsPersist_*.log")
                .OrderByDescending(item => item.LastWriteTimeUtc).Take(2).Select(item => item.FullName));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // The currently open service log may still be readable independently.
        }

        var results = new List<string>();
        foreach (var path in files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var encoding = file.ReadByte() == 0xff && file.ReadByte() == 0xfe ? Encoding.Unicode : Encoding.UTF8;
                var position = Math.Max(0, file.Length - LogTailBytes) & ~1L;
                file.Position = position;
                using var reader = new StreamReader(file, encoding, detectEncodingFromByteOrderMarks: position == 0);
                if (position != 0)
                    reader.ReadLine();
                while (reader.ReadLine() is { } line)
                {
                    if (line.Contains("Session: ", StringComparison.Ordinal) && line.Contains("[HRESULT =", StringComparison.Ordinal))
                        results.Add(line);
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // Some retained CBS logs are unavailable to a standard user.
            }
        }
        return results.ToArray();
    }

    [GeneratedRegex(@"\b0x[0-9a-f]{8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCode();

    [GeneratedRegex(@"^(?<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\s+(?:Error|Info)\s+CBS\s+Session: (?<session>\d{1,15}_\d{1,15}) (?<detail>[^\r\n]{1,2048}?)\s+\[HRESULT = (?<code>0x[0-9a-f]{8})\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SessionLine();

    [GeneratedRegex(@"\bPackage:\s*([a-z0-9._~\-]{3,260})(?=[\s,\]]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PackageName();
}
