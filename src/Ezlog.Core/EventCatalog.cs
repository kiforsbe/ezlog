using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    private const string UpdateLog = "Microsoft-Windows-WindowsUpdateClient/Operational";

    internal static Incident Interpret(EventRecord record)
    {
        if (ApplicationKind(record) is { } appKind)
        {
            return Application(record, appKind);
        }

        if (IsApplicationReport(record))
        {
            return WindowsReport(record);
        }

        if (AppDeploymentEvent(record) is { } deployment)
            return deployment;

        if (Equal(record.Channel, "ezlog/Device") && Equal(record.Provider, "Ezlog.USB") &&
            record.Version == 0 && record.Id is 1 or 2)
        {
            var name = Field(record, "DeviceName");
            var kind = record.Id == 1 ? "USB connected" : "USB disconnected";
            return Make(record, Categories.Devices, kind, name is null ? kind : $"{name} {(record.Id == 1 ? "connected" : "disconnected")}",
                "Observed live while ezlog was open.", Field(record, "DeviceKey"), name);
        }

        if (IsUpdate(record))
        {
            return Update(record);
        }

        if (NetworkEvent(record) is { } network)
        {
            return network;
        }

        if (DeviceEvent(record) is { } device)
        {
            return device;
        }

        if (Equal(record.Channel, "System"))
        {
            return SystemEvent(record) ?? Unknown(record);
        }

        if (IsInstaller(record))
        {
            var name = record.Id == 1033 ? Field(record, "ProductName", "param1") : null;
            var code = record.Id == 1033 ? Field(record, "Status", "param4") : null;
            var kind = MsiKind(record);
            return Make(record, Categories.Updates, kind, kind,
                Describe("Windows Installer recorded an installation result.", ("Status", code),
                    ("Version", record.Id == 1033 ? Field(record, "ProductVersion", "param2") : null)),
                Identity("msi", MsiProductCode(record) ?? name), name);
        }

        return StorageSpacesArrival(record) ?? PrintOrProtectionEvent(record) ?? Unknown(record);
    }

    internal static string? ApplicationKind(EventRecord record) =>
        Equal(record.Channel, "Application") && record.Version == 0
            ? (record.Provider.ToUpperInvariant(), record.Id) switch
            {
                ("APPLICATION ERROR", 1000) => "App crash",
                ("APPLICATION HANG", 1002) => "App hang",
                _ => null
            }
            : null;

    internal static bool IsApplicationReport(EventRecord record) =>
        Equal(record.Channel, "Application") && Equal(record.Provider, "Windows Error Reporting") &&
        record.Id == 1001 && record.Version == 0;

    internal static bool IsBootBoundary(EventRecord record) => Equal(record.Channel, "System") &&
        Equal(record.Provider, "Microsoft-Windows-Kernel-General") && record.Id == 12 && record.Version <= 2;

    internal static bool IsUnexpectedRestartEvidence(EventRecord record) =>
        IsKernelRestart(record) || IsShutdownReport(record) || IsBugcheckReport(record);

    internal static bool IsKernelRestart(EventRecord record) =>
        Equal(record.Channel, "System") && Equal(record.Provider, "Microsoft-Windows-Kernel-Power") &&
        record.Id == 41 && record.Version <= 10;

    private static bool IsShutdownReport(EventRecord record) =>
        Equal(record.Channel, "System") && Equal(record.Provider, "EventLog") && record.Id == 6008 && record.Version == 0;

    internal static bool IsBugcheckReport(EventRecord record) =>
        Equal(record.Channel, "System") && Equal(record.Provider, "Microsoft-Windows-WER-SystemErrorReporting") &&
        record.Id == 1001 && record.Version is 0 or 1;

    internal static bool IsUpdate(EventRecord record) =>
        (Equal(record.Channel, "System") || Equal(record.Channel, UpdateLog)) &&
        Equal(record.Provider, "Microsoft-Windows-WindowsUpdateClient") && record.Version <= 1 &&
        record.Id is 19 or 20 or 43;

    internal static bool IsInstaller(EventRecord record) =>
        Equal(record.Channel, "Application") && Equal(record.Provider, "MsiInstaller") &&
        record.Version == 0 && record.Id is 1033 or 11707 or 11708;

    internal static string? MsiProductCode(EventRecord record) =>
        Guid.TryParse(Field(record, "MsiProductCode"), out var guid) && guid != Guid.Empty ? guid.ToString("N") : null;

    internal static string MsiKind(EventRecord record)
    {
        if (record.Id is 11707 or 11708)
        {
            return record.Id == 11707 ? "Software installed" : "Software install failed";
        }

        return uint.TryParse(Field(record, "Status", "param4"), CultureInfo.InvariantCulture, out var status)
            ? status is 0 or 1641 or 3010 ? "Software installed" : "Software install failed"
            : "Software installation result";
    }

    internal static string? UpdateIdentity(EventRecord record) =>
        Guid.TryParse(Field(record, "updateGuid"), out var guid) && guid != Guid.Empty &&
        uint.TryParse(Field(record, "updateRevisionNumber"), CultureInfo.InvariantCulture, out var revision)
            ? $"update:{guid:N}:{revision}"
            : null;

    internal static bool Equal(string left, string right) => StringComparer.OrdinalIgnoreCase.Equals(left, right);

    internal static Incident WithEvidence(Incident incident, IReadOnlyList<EventRecord> records)
    {
        var description = DescribePrintOrProtectionEvidence(incident.Description, records);
        description = DescribeNetworkDeviceEvidence(records, description);
        if (incident.Kind == "App crash" && records.Select(ReadRuntimeFailure).OfType<RuntimeFailure>().FirstOrDefault() is { } runtime)
            description = Describe(description, ("Managed exception", runtime.Exception), (".NET version", runtime.Version),
                ("Exception HRESULT", runtime.HResult));
        if (incident.Kind == "Unexpected restart" && FormatStopCode(Field(records[0], "BugcheckCode")) is null)
        {
            var fromReport = records.Where(IsBugcheckReport).Select(record => Field(record, "param1"))
                .Where(value => value is not null).Select(value => ReportedStopCode().Match(value!).Value)
                .Where(value => value.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
            if (fromReport.Length == 1)
            {
                description = $"A report from the same boot recorded stop code {fromReport[0]}.";
            }
        }

        if (records.Count > 1 && IsApplicationReport(records[0]))
        {
            var first = records[0].Timestamp.ToLocalTime();
            description += $"{Environment.NewLine}Windows logged this same report {records.Count:N0} times. "
                + $"First available entry {first:yyyy-MM-dd HH:mm:ss zzz}. The Timeline shows the latest log entry.";
            return incident with
            {
                Records = records,
                Timestamp = records[^1].Timestamp,
                Title = $"Repeat report · {incident.Title}",
                Description = description
            };
        }

        return incident with { Records = records, Description = description };
    }

    internal static string? Field(EventRecord record, params string[] names)
    {
        foreach (var name in names)
        {
            if (record.Fields.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value))
            {
                return value.Trim();
            }
        }

        return null;
    }

    private static Incident Application(EventRecord record, string kind)
    {
        var executable = Field(record, "AppPath", "ExeFileName");
        var name = FileName(Field(record, "AppName")) ?? FileName(executable);
        var id = Identity("app", executable ?? name);
        var hung = kind == "App hang";
        var title = name is null
            ? (hung ? "An app stopped responding" : "An app closed unexpectedly")
            : $"{name} {(hung ? "stopped responding" : "closed unexpectedly")}";
        var exceptionValue = Field(record, "ExceptionCode");
        var exception = HexCode(exceptionValue, "X8") ?? exceptionValue;
        var description = Describe(hung ? "The app stopped responding to Windows."
                : "The app closed unexpectedly.",
            ("App version", Field(record, "AppVersion")), ("Faulting module", FileName(Field(record, "ModuleName"))),
            ("Exception code", exception == "0xC0000005" ? $"{exception} (access violation)" : exception),
            ("Hang type", Field(record, "HangType")));
        return Make(record, Categories.Apps, kind, title, description, id, name);
    }

    private static Incident Update(EventRecord record)
    {
        var update = Field(record, "updateTitle");
        var kb = update is null ? null : KnowledgeBasePattern().Match(update).Value;
        var kind = record.Id switch
        {
            19 => "Update installed",
            20 => "Update failed",
            _ => "Update started"
        };
        var key = UpdateIdentity(record);
        var title = string.IsNullOrEmpty(kb) ? DisplayLabel(update) : kb.ToUpperInvariant();
        var error = Field(record, "errorCode");
        var summary = record.Id switch
        {
            19 => "Windows Update finished installing this update.",
            20 when HexCode(error) == "0x80073D02" => "Windows Update could not install this package because files or resources were in use.",
            20 => "Windows Update could not finish installing this update.",
            _ => "Windows Update started installing this update."
        };
        return Make(record, Categories.Updates, kind,
            title is null ? $"Windows {char.ToLowerInvariant(kind[0])}{kind[1..]}" : $"{kind} · {title}",
            Describe(summary, ("Update", update), ("Error code", error)),
            key, string.IsNullOrEmpty(kb) ? update : kb.ToUpperInvariant());
    }

    private static Incident? SystemEvent(EventRecord record)
    {
        if (PowerMemoryStorageEvent(record) is { } system)
            return system;

        if (IsBootBoundary(record))
        {
            return Make(record, Categories.Power, "System started", "Windows started",
                "Windows recorded a system boot.", "power:boot", "System boot");
        }

        if (IsKernelRestart(record))
        {
            var stopCode = FormatStopCode(Field(record, "BugcheckCode"));
            return Make(record, Categories.Power, "Unexpected restart", "Windows restarted after an unclean shutdown",
                stopCode is null ? "Windows did not record a confirmed cause in this event."
                    : $"Windows recorded stop code {stopCode}.");
        }

        if (IsShutdownReport(record) || IsBugcheckReport(record))
        {
            return Make(record, Categories.Power, IsBugcheckReport(record) ? "Stop error" : "Unexpected shutdown report",
                IsBugcheckReport(record) ? "Windows recorded a stop error" : "Windows reported a previous unexpected shutdown",
                "Open the original Windows report for details.");
        }

        return (record.Provider.ToUpperInvariant(), record.Id, record.Version) switch
        {
            ("DISPLAY", 4101, 0) =>
                Make(record, Categories.Display, "Graphics driver recovery", "Windows recovered the graphics driver",
                    "Windows recorded a timeout and recovery. Nearby events can help narrow the time of a screen interruption.",
                    "display:timeout", "Graphics driver"),
            ("MICROSOFT-WINDOWS-WHEA-LOGGER", 17 or 19 or 47, <= 1) =>
                Hardware(record, false),
            ("MICROSOFT-WINDOWS-WHEA-LOGGER", 18 or 20 or 46, 0) =>
                Hardware(record, true),
            _ => null
        };
    }

    private static Incident Hardware(EventRecord record, bool uncorrected)
    {
        var kind = uncorrected ? "Uncorrected hardware error" : "Corrected hardware error";
        var source = Field(record, "PrimaryDeviceName", "FRUText");
        return Make(record, Categories.Hardware, kind, kind,
            "Windows received a hardware error report. A reported bus or port can cover more than one component.",
            Identity("hardware", source), source);
    }

    private static Incident Unknown(EventRecord record) =>
        Make(record, Categories.Other, "Windows record", $"{DisplayLabel(record.Provider) ?? "Windows"} · event {record.Id}",
            DisplayLabel(record.Message) ?? "Windows supplied no readable message. The original record has the available details.");

    private static Incident Make(EventRecord record, string category, string kind, string title,
        string description, string? entityKey = null, string? entityName = null) =>
        new(record.Key, record.Timestamp, category, kind, title, entityKey, entityName, description, [record]);

    private static string? Identity(string scheme, string? value) =>
        value is null ? null : $"{scheme}:{value.ToLowerInvariant()}";

    private static string? FormatStopCode(string? code) =>
        uint.TryParse(code, CultureInfo.InvariantCulture, out var value) && value != 0 ? $"0x{value:X8}" : null;

    private static string? FileName(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var name = value[(Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/')) + 1)..].Trim();
        return string.IsNullOrWhiteSpace(name) ? null : name;
    }

    private static string Describe(string introduction, params (string Label, string? Value)[] details) =>
        string.Join(Environment.NewLine, new[] { introduction }.Concat(details
            .Where(item => !string.IsNullOrWhiteSpace(item.Value))
            .Select(item => $"{item.Label}: {item.Value}")));

    [GeneratedRegex(@"\bKB\d{5,9}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KnowledgeBasePattern();

    [GeneratedRegex(@"\A0x(?!00000000\b)[0-9a-f]{8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReportedStopCode();
}
