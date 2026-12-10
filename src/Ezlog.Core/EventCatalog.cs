using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    private const string WlanLog = "Microsoft-Windows-WLAN-AutoConfig/Operational";
    private const string NcsiLog = "Microsoft-Windows-NCSI/Operational";
    private const string NetworkProfileLog = "Microsoft-Windows-NetworkProfile/Operational";
    private const string UpdateLog = "Microsoft-Windows-WindowsUpdateClient/Operational";
    private static readonly string[] StorageResetProviders =
        ["storahci", "storport", "stornvme", "iaStorA", "iaStorAC", "iaStorAVC", "iaStorVD", "Microsoft-Windows-StorPort"];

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

        if (Equal(record.Channel, "System"))
        {
            return SystemEvent(record) ?? Unknown(record);
        }

        if (Equal(record.Channel, WlanLog) && Equal(record.Provider, "Microsoft-Windows-WLAN-AutoConfig") &&
            record.Version == 0 && record.Id is 8001 or 8002 or 8003)
        {
            var (topic, description) = record.Id switch
            {
                8001 => ("Wi-Fi connected", "The Wi-Fi adapter joined a wireless network."),
                8002 => ("Wi-Fi connection failed", "The Wi-Fi adapter tried to join a wireless network and could not connect."),
                _ => ("Wi-Fi disconnected", "The Wi-Fi adapter left its wireless network.")
            };
            return Make(record, Categories.Network, topic, topic,
                Describe(description, ("Network", Field(record, "SSID", "ProfileName")),
                    ("Reported reason", Field(record, "Reason", "FailureReason")),
                    ("Reason code", Field(record, "ReasonCode"))),
                Identity("wlan", Field(record, "InterfaceGuid")), Field(record, "InterfaceDescription"));
        }

        if (Equal(record.Channel, NetworkProfileLog) && Equal(record.Provider, "Microsoft-Windows-NetworkProfile") &&
            record.Version == 0 && record.Id is 10000 or 10001)
        {
            var kind = record.Id == 10000 ? "Network connected" : "Network disconnected";
            return Make(record, Categories.Network, kind, kind,
                record.Id == 10000 ? "Windows connected to this local network." : "Windows lost its connection to this local network.",
                Identity("network-profile", Field(record, "Guid")), Field(record, "Name"));
        }

        if (Equal(record.Channel, NcsiLog) && Equal(record.Provider, "Microsoft-Windows-NCSI") &&
            record.Version == 0 && record.Id == 4042)
        {
            var identifier = Field(record, "InterfaceGuid");
            var family = Field(record, "Family");
            return Make(record, Categories.Network, "Internet reachability changed", "Windows reported an internet reachability change",
                Describe("This is Windows’ assessment for the interface, which can vary with VPNs, proxies or sign-in portals.",
                    ("Previous capability", Field(record, "PreviousCapability")), ("New capability", Field(record, "Capability")),
                    ("Address family", family)),
                Identity("ncsi", identifier), identifier is null ? null : "Network interface");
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

        if (Equal(record.Channel, "Microsoft-Windows-Kernel-PnP/Configuration") &&
            Equal(record.Provider, "Microsoft-Windows-Kernel-PnP") &&
            ((record.Id == 400 && record.Version <= 1) || (record.Id is 410 or 411 or 420 && record.Version == 0)))
        {
            var device = Field(record, "DeviceInstanceId");
            var usb = device?.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) == true ||
                Field(record, "ParentDeviceInstanceId")?.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) == true;
            var action = record.Id switch
            {
                400 => "configuration",
                410 => "start",
                411 => "start problem",
                _ => "removal"
            };
            return Make(record, Categories.Devices, "Device configuration record",
                $"Windows recorded a {(usb ? "USB " : "")}device {action}",
                Describe("Historical device configuration record.", ("Status", Field(record, "Status"))),
                Identity("pnp", device));
        }

        return OtherChannelEvent(record) ?? Unknown(record);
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
        var description = incident.Description;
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
        return Make(record, Categories.Updates, kind,
            title is null ? $"Windows {char.ToLowerInvariant(kind[0])}{kind[1..]}" : $"{kind} · {title}",
            Describe("Windows Update recorded an installation event.", ("Update", update),
                ("Error code", Field(record, "errorCode"))), key, string.IsNullOrEmpty(kb) ? update : kb.ToUpperInvariant());
    }

    private static Incident? SystemEvent(EventRecord record)
    {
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
            ("USER32" or "MICROSOFT-WINDOWS-USER32", 1074, 0) =>
                Make(record, Categories.Power, "Shutdown requested", "A program requested a shutdown or restart",
                    "Windows recorded a user or process requesting the transition."),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 42, <= 3) =>
                Make(record, Categories.Power, "Sleep started", "Windows entered sleep", "Windows recorded the sleep transition.",
                    "power:sleep", "System sleep"),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 107, <= 1) =>
                Make(record, Categories.Power, "Resumed from sleep", "Windows resumed from sleep", "Windows recorded the resume transition.",
                    "power:sleep", "System sleep"),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 506, <= 3) or ("MICROSOFT-WINDOWS-KERNEL-POWER", 507, <= 12) =>
                ModernStandby(record),
            ("MICROSOFT-WINDOWS-POWER-TROUBLESHOOTER", 1, <= 3) =>
                Make(record, Categories.Power, "Wake details", "Windows recorded wake details",
                    Describe("Windows recorded a wake from a low-power state.", ("Slept at", Field(record, "SleepTime")),
                        ("Woke at", Field(record, "WakeTime")), ("Reported wake source", Field(record, "WakeSourceText"))),
                    "power:sleep", "System sleep"),
            ("DISPLAY", 4101, 0) =>
                Make(record, Categories.Display, "Graphics driver recovery", "Windows recovered the graphics driver",
                    "Windows recorded a timeout and recovery. Nearby events can help narrow the time of a screen interruption.",
                    "display:timeout", "Graphics driver"),
            ("MICROSOFT-WINDOWS-RESOURCE-EXHAUSTION-DETECTOR", 2004, 0) => LowMemory(record),
            ("DISK", 153, 0) => Disk(record, "Disk operation retried",
                "A disk operation did not complete on the first attempt, so Windows tried it again."),
            ("DISK", 157, 0) => Disk(record, "Disk unexpectedly removed", "Windows reported an unexpected disk removal."),
            ("NTFS" or "MICROSOFT-WINDOWS-NTFS", 55, 0) =>
                Disk(record, "File system error", "Windows reported a file system problem. Check that backups are current."),
            (_, 129, 0) when StorageResetProviders.Contains(record.Provider, StringComparer.OrdinalIgnoreCase) =>
                Disk(record, "Storage reset", "Windows reset an affected storage path after it stopped responding."),
            ("MICROSOFT-WINDOWS-KERNEL-PNP", 219, 0) =>
                Make(record, Categories.Devices, "Device driver problem", "Windows could not load a device driver",
                    Describe("Windows recorded a driver load problem.", ("Status", Field(record, "Status"))),
                    Identity("pnp", Field(record, "DriverName"))),
            ("MICROSOFT-WINDOWS-DRIVERFRAMEWORKS-USERMODE", 10110 or 10111, 1) =>
                Make(record, Categories.Devices, "Device driver interrupted", "Windows reported a device driver interruption",
                    "A user-mode driver host or device became unavailable.",
                    Identity("pnp", Field(record, "InstanceId")), Field(record, "FriendlyName")),
            ("MICROSOFT-WINDOWS-WHEA-LOGGER", 17 or 19 or 47, <= 1) =>
                Hardware(record, false),
            ("MICROSOFT-WINDOWS-WHEA-LOGGER", 18 or 20 or 46, 0) =>
                Hardware(record, true),
            _ => null
        };
    }

    private static Incident? OtherChannelEvent(EventRecord record)
    {
        if (Equal(record.Provider, "Microsoft-Windows-PrintService") && record.Version == 0 &&
            ((record.Id == 307 && Equal(record.Channel, "Microsoft-Windows-PrintService/Operational")) ||
                (record.Id == 372 && Equal(record.Channel, "Microsoft-Windows-PrintService/Admin"))))
        {
            var printer = record.Id == 307 ? Field(record, "Param5") : Field(record, "Param3");
            var kind = record.Id == 307 ? "Print job processed" : "Print job failed";
            return Make(record, Categories.Printing, kind, kind,
                record.Id == 307 ? "Windows processed a print job in its queue." : "Windows reported an error while processing a print job.",
                Identity("printer", printer), printer);
        }

        if (Equal(record.Channel, "Microsoft-Windows-Windows Defender/Operational") &&
            Equal(record.Provider, "Microsoft-Windows-Windows Defender") &&
            record.Version == 0 && record.Id is 1116 or 1117 or 1118 or 1119)
        {
            var threat = Field(record, "Threat Name");
            var action = Field(record, "Action Name");
            var kind = record.Id switch
            {
                1116 => "Protection detection",
                1117 => "Protection action taken",
                _ => "Protection action failed"
            };
            return Make(record, Categories.Protection, kind, kind,
                Describe("Microsoft Defender recorded a protection event.", ("Detection", threat), ("Action", action),
                    ("Error code", Field(record, "Error Code"))),
                Identity("defender", Field(record, "Detection ID")), threat);
        }

        if (Equal(record.Channel, "Microsoft-Windows-CodeIntegrity/Operational") &&
            Equal(record.Provider, "Microsoft-Windows-CodeIntegrity") &&
            record.Version <= 5 && record.Id is 3076 or 3077)
        {
            var kind = record.Id == 3077 ? "Execution blocked" : "Execution audit";
            return Make(record, Categories.Protection, kind, kind,
                record.Id == 3077 ? "Windows enforced an app control policy." : "Windows recorded what an app control policy would block.",
                Identity("policy", Field(record, "PolicyID", "PolicyGUID")), Field(record, "PolicyName"));
        }

        return null;
    }

    private static Incident Disk(EventRecord record, string kind, string description)
    {
        var number = Field(record, "DiskNumber", "DeviceNumber");
        var drive = Field(record, "DriveName", "DeviceName") ?? (number is null ? null : $"Disk {number}")
            ?? Field(record, "DeviceGuid");
        return Make(record, Categories.Storage, kind, kind,
            Describe(description, ("Disk number", number), ("Block address", Field(record, "Lba", "LogicalBlockAddress")),
                ("Status code", Field(record, "Status", "StatusCode"))),
            Identity("storage", drive), drive);
    }

    private static Incident Hardware(EventRecord record, bool uncorrected)
    {
        var kind = uncorrected ? "Uncorrected hardware error" : "Corrected hardware error";
        var source = Field(record, "PrimaryDeviceName", "FRUText");
        return Make(record, Categories.Hardware, kind, kind,
            "Windows received a hardware error report. A reported bus or port can cover more than one component.",
            Identity("hardware", source), source);
    }

    private static Incident ModernStandby(EventRecord record)
    {
        var entry = record.Id == 506;
        var kind = entry ? "Standby started" : "Standby ended";
        var boot = Field(record, "BootId");
        var session = Field(record, "ScenarioInstanceIdV2", "ScenarioInstanceId");
        var key = boot is not null && session is not null ? Identity("standby", $"{boot}/{session}") : null;
        return Make(record, Categories.Power, kind, kind, "Windows recorded a Modern Standby transition.",
            key, "Modern Standby");
    }

    private static Incident LowMemory(EventRecord record)
    {
        var consumers = new List<string>();
        for (var index = 1; index <= 6; index++)
        {
            if (FileName(Field(record, $"Process_{index}_Name")) is { } name)
            {
                var measured = ulong.TryParse(Field(record, $"Process_{index}_CommitCharge"),
                    CultureInfo.InvariantCulture, out var bytes);
                consumers.Add(measured ? $"{name} ({bytes / 1048576d:N0} MiB)" : name);
            }
        }

        return Make(record, Categories.Memory, "Low virtual memory", "Windows reported low virtual memory",
            Describe("Windows reported pressure on committed memory at the time of this event.",
                ("Reported commit consumers", consumers.Count == 0 ? null : string.Join(", ", consumers))),
            "memory:commit", "Committed memory");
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
