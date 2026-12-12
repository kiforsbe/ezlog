using System.Globalization;

namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    public static GraphicsReportEvidence? GraphicsEvidenceFor(Incident item)
    {
        var matches = item.Records.Select(record => record.GraphicsEvidence).OfType<GraphicsReportEvidence>()
            .DistinctBy(evidence => evidence.CaptureHint).Take(2).ToArray();
        return matches.Length == 1 ? matches[0] : null;
    }

    internal static bool IsDelayedGraphicsReport(Incident item) =>
        item.Category == Categories.Display && GraphicsEvidenceFor(item) is { } evidence &&
        item.Timestamp - evidence.CaptureHint >= TimeSpan.FromMinutes(3);

    public static string DescribeGraphicsEvidence(EventRecord record)
    {
        if (NvidiaSignal(record) is { } signal)
            return signal;
        if (GraphicsAppError(record) is { } appError)
            return appError == "887A0020" ? "An app reported an internal graphics driver error"
                : "An app failed with a graphics command error";
        if (IsDisplayPcieError(record))
            return "Windows corrected a PCIe error reported at a display adapter";

        return EventCatalog.Interpret(record).Title;
    }

    private static IEnumerable<Observation> GraphicsCauses(Incident item)
    {
        if (item.Category != Categories.Display || GraphicsEvidenceFor(item) is not { } evidence)
            yield break;

        // The minute in the attachment is a search hint. A boot in that minute makes its session ambiguous.
        var captureEnd = evidence.CaptureHint.AddMinutes(1);
        var boundaries = evidence.Records.Where(EventCatalog.IsBootBoundary).Select(record => record.Timestamp).ToArray();
        if (boundaries.Any(time => time >= evidence.CaptureHint && time < captureEnd))
            yield break;
        var start = boundaries.Where(time => time < evidence.CaptureHint).DefaultIfEmpty(DateTimeOffset.MinValue).Max();
        var end = boundaries.Where(time => time >= captureEnd).DefaultIfEmpty(DateTimeOffset.MaxValue).Min();
        var nearby = evidence.Records.Where(record => record.Timestamp > start && record.Timestamp < end).ToArray();
        if (evidence.Dump?.Image is { } image &&
            image.ToLowerInvariant() is not ("dxgkrnl.sys" or "dxgmms2.sys" or "ntoskrnl.exe" or "watchdog.sys" or "unknown_image"))
            yield return new($"Possible fault involving {image}", CauseBasis.Corroborated, SymptomArea.Display,
                "The local debugger named this image in the matching graphics dump. It identifies where the failure surfaced.", item.Key, [],
                MaximumSupport: FindingSupport.Moderate);

        var nvidia = nearby.Where(record => NvidiaSignal(record) is not null).ToArray();
        if (nvidia.Length > 0)
            yield return new("Possible failure in the NVIDIA graphics path", CauseBasis.Corroborated, SymptomArea.Display,
                "The NVIDIA driver logged graphics errors around the original capture. A graphics command may have failed in the app, driver, or GPU. The records show where the failure surfaced.", item.Key, [], nvidia,
                MaximumSupport: FindingSupport.Moderate);

        var recovery = nearby.Where(record => EventCatalog.Interpret(record).Kind == "Graphics driver recovery").ToArray();
        if (recovery.Length > 0 && item.Kind == "Graphics diagnostic")
            yield return new("Possible display-driver timeout and reset", CauseBasis.Corroborated, SymptomArea.Display,
                "The System log separately recorded a graphics-driver recovery near this diagnostic capture. A graphics timeout may explain the incident.", item.Key, [], recovery,
                MaximumSupport: FindingSupport.Moderate);

        var driverError = nearby.Where(record => GraphicsAppError(record) == "887A0020").ToArray();
        if (driverError.Length > 0)
            yield return new("Possible internal graphics driver error", CauseBasis.Corroborated, SymptomArea.Display,
                "A nearby application crash records DXGI_ERROR_DRIVER_INTERNAL_ERROR. DirectX reported that the driver hit an internal error. The timing connects it to this capture as a lead.", item.Key, [], driverError,
                MaximumSupport: FindingSupport.Limited);

        var commands = nearby.Where(record => GraphicsAppError(record) is "887A0006" or "887A0007").ToArray();
        if (commands.Length > 0)
            yield return new("Possible problem with an app's graphics commands", CauseBasis.Timing, SymptomArea.App,
                "A nearby app crash has a DirectX error associated with invalid graphics commands. The app might have contributed to the timeout or been affected by the same graphics interruption.", item.Key, [], commands);

        var pcie = nearby.Where(IsDisplayPcieError).ToArray();
        if (pcie.Length > 0)
            yield return new("Possible PCIe communication error at a display adapter", CauseBasis.Timing, SymptomArea.Hardware,
                "Windows corrected a PCI Express error that names a display endpoint around the original capture. The timing makes the graphics connection a lead, but does not identify a defective part.", item.Key, [], pcie);

        var before = nearby.Where(record => record.Timestamp < evidence.CaptureHint).ToArray();
        var wakes = before.Where(record => EventCatalog.Interpret(record).Kind is "Wake details" or "Resumed from sleep" or "Standby ended").ToArray();
        if (wakes.Length > 0)
            yield return new("Possible graphics resume problem", CauseBasis.Timing, SymptomArea.Power,
                "Windows resumed in the two minutes before the capture minute. The display or graphics driver may have had trouble resuming.", item.Key, [], wakes);

        var pressure = before.Where(record => EventCatalog.Interpret(record).Kind == "Low virtual memory").ToArray();
        if (pressure.Length > 0)
            yield return new("Possible system memory pressure", CauseBasis.Timing, SymptomArea.Memory,
                "Windows reported low virtual memory in the two minutes before the capture minute. This is system memory pressure. The records do not show whether video memory was exhausted.", item.Key, [], pressure);
    }

    private static bool IsDisplayPcieError(EventRecord record) =>
        string.Equals(record.Channel, "System", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(record.Provider, "Microsoft-Windows-WHEA-Logger", StringComparison.OrdinalIgnoreCase) &&
        record.Id == 17 && record.Version is 0 or 1 &&
        EventCatalog.Field(record, "PortType") is "0" or "1" or "9" &&
        ReadHex(EventCatalog.Field(record, "ValidBits"), out var flags) && (flags & 0x9) == 0x9 &&
        ReadHex(EventCatalog.Field(record, "ClassCode"), out var deviceClass) && deviceClass >> 16 == 3;

    private static bool ReadHex(string? value, out ulong parsed) =>
        ulong.TryParse(value?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true ? value.AsSpan(2) : value.AsSpan(),
            NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out parsed);

    private static string? GraphicsAppError(EventRecord record)
    {
        if (EventCatalog.ApplicationKind(record) != "App crash")
            return null;

        var code = EventCatalog.Field(record, "ExceptionCode");
        return IsCode(code, "887A0020") ? "887A0020" : IsCode(code, "887A0006") ? "887A0006"
            : IsCode(code, "887A0007") ? "887A0007" : null;
    }

    private static string? NvidiaSignal(EventRecord record)
    {
        if (!string.Equals(record.Channel, "System", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(record.Provider, "nvlddmkm", StringComparison.OrdinalIgnoreCase) ||
            record.Version != 0 || record.Id is not (13 or 153) ||
            (EventCatalog.Field(record, "WindowsLevel") is { } level && level is not ("1" or "2")))
            return null;

        var message = EventCatalog.Field(record, "param3", "param2");
        return record.Id == 13 && message?.StartsWith("Graphics ", StringComparison.OrdinalIgnoreCase) == true &&
            message.Contains("Exception", StringComparison.OrdinalIgnoreCase)
            ? "NVIDIA driver recorded a graphics engine exception"
            : "NVIDIA driver logged an error";
    }
}
