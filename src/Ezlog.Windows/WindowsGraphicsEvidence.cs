using System.Diagnostics.Eventing.Reader;
using Ezlog.Core;
using CoreEventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

internal sealed class WindowsGraphicsEvidence(bool live = false)
{
    private const int ReportLimit = 48;
    private const int RecordLimit = 192;
    private readonly Dictionary<DateTimeOffset, GraphicsReportEvidence> captures = [];
    private readonly WindowsGraphicsDump dumps = new();

    internal CoreEventRecord Enrich(CoreEventRecord report, CancellationToken cancellationToken)
    {
        if (GraphicsReportEvidence.ReadCaptureHint(report, TimeZoneInfo.Local) is not { } capture)
            return report;

        if (captures.TryGetValue(capture, out var evidence))
            return report with { GraphicsEvidence = dumps.Enrich(report, evidence, cancellationToken) };

        if (captures.Count >= ReportLimit)
        {
            if (!live)
                return report with { GraphicsEvidence = new(capture, [], "This read reached the graphics history lookup limit.") };
            captures.Remove(captures.Keys.Min());
        }

        evidence = Read(capture, cancellationToken);
        captures.Add(capture, evidence);
        return report with { GraphicsEvidence = dumps.Enrich(report, evidence, cancellationToken) };
    }

    private static GraphicsReportEvidence Read(DateTimeOffset capture, CancellationToken cancellationToken)
    {
        var window = new DateRange(capture.AddMinutes(-2), capture.AddMinutes(3));
        var system = new WindowsLogQuery("System",
            new("Display", 4101), new("nvlddmkm", 13, 153),
            new("Microsoft-Windows-WHEA-Logger", 17),
            new("Microsoft-Windows-Kernel-General", 12),
            new("Microsoft-Windows-Kernel-Power", 107, 507),
            new("Microsoft-Windows-Power-Troubleshooter", 1),
            new("Microsoft-Windows-Resource-Exhaustion-Detector", 2004));
        var application = new WindowsLogQuery("Application", new WindowsLogQuery.Provider("Application Error", 1000));
        var kernelReports = new WindowsLogQuery(GraphicsReportEvidence.KernelReportChannel,
            new WindowsLogQuery.Provider(GraphicsReportEvidence.KernelReportProvider, 1002));
        var records = new List<CoreEventRecord>();
        var systemLimitation = ReadLog(system, window, RecordLimit, records, cancellationToken);
        var applicationLimitation = ReadLog(application, new(capture.AddMinutes(-1), capture.AddMinutes(2)), 24,
            records, cancellationToken);
        var kernelLimitation = ReadLog(kernelReports, new(capture, capture.AddMinutes(1)), 24, records, cancellationToken);
        var limitation = string.Join(" ", new[] { systemLimitation, applicationLimitation, kernelLimitation }.OfType<string>());
        return new(capture, records, limitation.Length == 0 ? null : limitation);
    }

    private static string? ReadLog(WindowsLogQuery query, DateRange window, int limit, List<CoreEventRecord> records,
        CancellationToken cancellationToken)
    {
        var before = records.Count;
        try
        {
            using var reader = new EventLogReader(query.Create(window));
            for (var index = 0; index < limit; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent(TimeSpan.FromSeconds(1));
                if (record is null)
                {
                    if (records.Count > before)
                        return null;
                    using var oldestReader = new EventLogReader(new EventLogQuery(query.Channel, PathType.LogName));
                    using var oldest = oldestReader.ReadEvent(TimeSpan.FromSeconds(1));
                    var oldestTime = oldest is null ? null : WindowsEventProjection.ReadTimestamp(oldest);
                    return oldestTime is null || oldestTime > window.Start
                        ? $"Available {query.Channel} history does not cover the full capture window."
                        : null;
                }
                if (WindowsEventProjection.Convert(record, query.Channel) is { } projected)
                    records.Add(projected);
            }
            return $"Captured the first {limit:N0} matching {query.Channel} records near the graphics capture.";
        }
        catch (UnauthorizedAccessException)
        {
            return $"Windows denied access to the {query.Channel} log near the capture.";
        }
        catch (EventLogException)
        {
            return $"Windows could not read the {query.Channel} log near the capture.";
        }
        catch (TimeoutException)
        {
            return $"Windows did not return {query.Channel} history near the capture in time.";
        }
    }
}
