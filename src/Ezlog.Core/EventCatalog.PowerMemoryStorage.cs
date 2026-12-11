using System.Globalization;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    private const string KernelPower = "Microsoft-Windows-Kernel-Power";
    private const string MemoryDiagnostics = "Microsoft-Windows-MemoryDiagnostics-Results";
    private const string StorageSpaces = "Microsoft-Windows-StorageSpaces-Driver";
    private static readonly string[] StorageControllers =
        ["storahci", "storport", "stornvme", "iaStorA", "iaStorAC", "iaStorAVC", "iaStorVD", "Microsoft-Windows-StorPort"];

    private static Incident? PowerMemoryStorageEvent(EventRecord record)
    {
        return (record.Provider.ToUpperInvariant(), record.Id, record.Version) switch
        {
            ("USER32" or "MICROSOFT-WINDOWS-USER32", 1074, 0) => RequestedShutdown(record),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 42, <= 3) => SleepTransition(record, entering: true),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 107, <= 1) => SleepTransition(record, entering: false),
            ("MICROSOFT-WINDOWS-KERNEL-POWER", 506, <= 3) or ("MICROSOFT-WINDOWS-KERNEL-POWER", 507, <= 12) =>
                StandbyTransition(record),
            ("MICROSOFT-WINDOWS-POWER-TROUBLESHOOTER", 1, <= 3) => WakeResult(record),
            ("VOLMGR" or "MICROSOFT-WINDOWS-VOLMGR", 46 or 161, 0) =>
                Make(record, Categories.Power, "Crash dump unavailable", "Windows could not save crash diagnostics",
                    record.Id == 46 ? "Crash-dump initialization failed." : "Windows reported an error while creating a crash dump."),
            ("MICROSOFT-WINDOWS-MEMORYDIAGNOSTICS-RESULTS", 1101 or 1102 or 1103 or 1201 or 1202, 0) =>
                MemoryTest(record),
            ("MICROSOFT-WINDOWS-RESOURCE-EXHAUSTION-DETECTOR", 2004, 0) => CommitPressure(record),
            ("DISK", 7 or 11 or 51 or 153 or 154 or 157, 0) => StorageEvent(record),
            ("NTFS" or "MICROSOFT-WINDOWS-NTFS", 50 or 55 or 98 or 140, <= 1) => StorageEvent(record),
            (_, 129, 0) when StorageControllers.Contains(record.Provider, StringComparer.OrdinalIgnoreCase) => StorageEvent(record),
            _ => null
        };
    }

    internal static bool IsDumpFailure(EventRecord record) => Equal(record.Channel, "System") && record.Version == 0 &&
        (Equal(record.Provider, "volmgr") || Equal(record.Provider, "Microsoft-Windows-volmgr")) && record.Id is 46 or 161;

    internal static bool IsWakeResult(EventRecord record) => Equal(record.Channel, "System") &&
        Equal(record.Provider, "Microsoft-Windows-Power-Troubleshooter") && record.Id == 1 && record.Version <= 3;

    internal static bool IsSleepTransition(EventRecord record) => Equal(record.Channel, "System") &&
        Equal(record.Provider, KernelPower) &&
        (record.Id == 42 && record.Version <= 3 || record.Id == 107 && record.Version <= 1);

    internal static bool IsMemoryTest(EventRecord record) => Equal(record.Channel, "System") &&
        Equal(record.Provider, MemoryDiagnostics) && record.Version == 0 &&
        record.Id is 1101 or 1102 or 1103 or 1201 or 1202;

    internal static string? StandbySession(EventRecord record) =>
        Equal(record.Channel, "System") && Equal(record.Provider, KernelPower) &&
        (record.Id == 506 && record.Version == 3 || record.Id == 507 && record.Version is >= 8 and <= 12) &&
        ulong.TryParse(Field(record, "BootId"), CultureInfo.InvariantCulture, out var boot) &&
        ulong.TryParse(Field(record, "ScenarioInstanceIdV2"), CultureInfo.InvariantCulture, out var session) && session != 0
            ? FormattableString.Invariant($"standby:{boot}/{session}")
            : null;

    internal static DateTimeOffset? PowerTimestamp(EventRecord record, string name) =>
        DateTimeOffset.TryParse(Field(record, name), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var parsed) ? parsed.ToUniversalTime() : null;

    internal static string? ReportedWakeSource(EventRecord record)
    {
        var source = DisplayLabel(Field(record, "WakeSourceText"));
        return Field(record, "WakeSourceType") == "0" || source is null ||
            Equal(source, "Unknown") || source == "-" ? null : source;
    }

    private static Incident RequestedShutdown(EventRecord record)
    {
        var process = Field(record, "ProcessName", "param1");
        if (process?.LastIndexOf(" (", StringComparison.Ordinal) is >= 0 and var suffix && process.EndsWith(')'))
            process = process[..suffix];
        var app = DisplayLabel(FileName(process));
        var transition = Field(record, "ShutdownType", "param5")?.ToUpperInvariant() switch
        {
            "RESTART" => "a restart",
            "SHUTDOWN" or "POWER OFF" => "a shutdown",
            _ => "a shutdown or restart"
        };
        return Make(record, Categories.Power, "Shutdown requested",
            app is null ? $"Windows received a request for {transition}" : $"{app} requested {transition}",
            Describe("Windows logged the process's request to change power state.",
                ("Reported reason", DisplayLabel(Field(record, "Reason", "param3"))),
                ("Reason code", Field(record, "ReasonCode", "param4"))),
            Identity("power-request", app), app);
    }

    private static Incident SleepTransition(EventRecord record, bool entering)
    {
        var state = PowerState(Field(record, entering ? "EffectiveState" : "WakeFromState"));
        var hibernate = state == "Hibernation";
        var kind = entering ? "Sleep started" : "Resumed from sleep";
        var title = entering
            ? hibernate ? "Windows entered hibernation" : "Windows entered sleep"
            : hibernate ? "Windows resumed from hibernation" : "Windows resumed from sleep";
        return Make(record, Categories.Power, kind, title,
            Describe(entering ? "Windows recorded the low-power transition." : "Windows recorded the return from a low-power state.",
                ("Power state", state), ("Current system capability snapshot", Field(record, "EzlogCurrentSleepCapabilities"))),
            "power:sleep", "System sleep");
    }

    private static Incident WakeResult(EventRecord record)
    {
        var source = ReportedWakeSource(record);
        var sleep = PowerTimestamp(record, "SleepTime");
        var wake = PowerTimestamp(record, "WakeTime");
        var elapsed = sleep is { } began && wake is { } ended && ended >= began ? ended - began : (TimeSpan?)null;
        var state = PowerState(Field(record, "EffectiveState", "TargetState"));
        var title = state == "Hibernation" ? "Windows resumed from hibernation" : "Windows woke from sleep";
        return Make(record, Categories.Power, "Wake details", source is null ? title : $"{title} · {source}",
            Describe(source is null ? "Windows recorded the wake and gave no identified wake source."
                    : "Windows reported the wake source for this transition.",
                ("Slept at", sleep?.ToLocalTime().ToString("g")), ("Woke at", wake?.ToLocalTime().ToString("g")),
                ("Time asleep", elapsed?.ToString(@"d\.hh\:mm\:ss", CultureInfo.InvariantCulture)), ("Power state", state),
                ("Reported wake source", source), ("Wake timer owner", DisplayLabel(FileName(Field(record, "WakeTimerOwner")))),
                ("Current system capability snapshot", Field(record, "EzlogCurrentSleepCapabilities"))),
            "power:sleep", "System sleep");
    }

    private static string? PowerState(string? state) => state switch
    {
        "2" => "Sleep (S1)",
        "3" => "Sleep (S2)",
        "4" => "Sleep (S3)",
        "5" => "Hibernation",
        _ => null
    };

    private static Incident StandbyTransition(EventRecord record)
    {
        var entry = record.Id == 506;
        var measured = !entry && ulong.TryParse(Field(record, "DurationInUs"), CultureInfo.InvariantCulture, out var microseconds) &&
            microseconds <= (ulong)(TimeSpan.MaxValue.Ticks / 10)
            ? TimeSpan.FromTicks((long)microseconds * 10)
            : (TimeSpan?)null;
        return Make(record, Categories.Power, entry ? "Standby started" : "Standby ended",
            entry ? "Modern Standby started" : "Modern Standby ended",
            Describe(entry ? "Windows recorded the start of a Modern Standby session."
                    : "Windows recorded the end of a Modern Standby session.",
                ("Recorded duration", measured?.ToString(@"d\.hh\:mm\:ss", CultureInfo.InvariantCulture)),
                ("Current system capability snapshot", Field(record, "EzlogCurrentSleepCapabilities"))),
            "power:modern-standby", "Modern Standby");
    }

    private static Incident MemoryTest(EventRecord record)
    {
        var (kind, title, description) = record.Id switch
        {
            1102 or 1202 => ("Memory test found errors", "Windows Memory Diagnostic found hardware errors",
                "The memory diagnostic detected errors during the recorded test."),
            1103 => ("Memory test canceled", "Windows Memory Diagnostic was canceled",
                "Windows recorded an incomplete test. The result cannot establish memory health."),
            _ => ("Memory test completed", "Windows Memory Diagnostic found no errors in this test",
                "Windows reported no errors in the memory it tested during this run.")
        };
        return Make(record, Categories.Memory, kind, title,
            Describe(description, ("Pages tested", ReadCount(record, "NumPagesTested")),
                ("Pages not tested", ReadCount(record, "NumPagesUnTested")), ("Bad pages found", ReadCount(record, "NumBadPages"))),
            "memory:diagnostic", "Memory Diagnostic");
    }

    private static Incident CommitPressure(EventRecord record)
    {
        var consumers = new List<string>();
        for (var index = 1; index <= 6; index++)
        {
            if (DisplayLabel(FileName(Field(record, $"Process_{index}_Name"))) is not { } name)
                continue;
            var measured = ReadBytes(record, $"Process_{index}_CommitCharge");
            consumers.Add(measured is null ? name : $"{name} ({measured})");
        }

        return Make(record, Categories.Memory, "Low virtual memory", "Windows reported low virtual memory",
            Describe("Windows reported pressure on committed memory, which is memory that needs backing from RAM or the paging file.",
                ("Committed at the time", ReadBytes(record, "SystemCommitCharge")),
                ("Commit limit", ReadBytes(record, "SystemCommitLimit")),
                ("Largest reported process allocations", consumers.Count == 0 ? null : string.Join(", ", consumers))),
            "memory:commit", "Committed memory");
    }

    private static string? ReadCount(EventRecord record, string name) =>
        ulong.TryParse(Field(record, name), CultureInfo.InvariantCulture, out var count) ? $"{count:N0}" : null;

    private static string? ReadBytes(EventRecord record, string name) =>
        ulong.TryParse(Field(record, name), CultureInfo.InvariantCulture, out var bytes) ? $"{bytes / 1048576d:N0} MiB" : null;

    internal static string? StableStorageIdentity(EventRecord record)
    {
        if (!Equal(record.Channel, "System"))
            return null;
        if ((Equal(record.Provider, "Ntfs") || Equal(record.Provider, "Microsoft-Windows-Ntfs")) &&
            StableGuid(Field(record, "VolumeId")) is { } volume)
            return $"storage-volume:{volume}";
        if (Equal(record.Provider, "disk") && StableGuid(Field(record, "DeviceGuid")) is { } device)
            return $"storage-device:{device}";
        return null;

        static string? StableGuid(string? value) =>
            Guid.TryParse(value, out var guid) && guid != Guid.Empty ? guid.ToString("N") : null;
    }

    private static Incident? StorageSpacesArrival(EventRecord record)
    {
        if (!Equal(record.Channel, $"{StorageSpaces}/Operational") ||
            !Equal(record.Provider, StorageSpaces) || record.Id != 207 || record.Version != 0)
            return null;

        var model = DisplayLabel(Field(record, "DriveModel", "DriveManufacturer"));
        var number = Field(record, "DeviceNumber");
        var label = model ?? (number is null ? null : $"Disk {number}");
        var identity = Guid.TryParse(Field(record, "DriveId"), out var drive) && drive != Guid.Empty
            ? $"storage-spaces:{drive:N}"
            : null;
        return Make(record, Categories.Storage, "Storage drive detected",
            label is null ? "Windows detected a storage drive" : $"{label} · storage drive detected",
            Describe("The Storage Spaces driver recorded a physical drive becoming available.",
                ("Disk number at the time", number), ("Current drive reliability snapshot", Field(record, "EzlogStorageReliabilitySnapshot"))),
            identity, label);
    }

    private static Incident StorageEvent(EventRecord record)
    {
        var isDisk = Equal(record.Provider, "disk");
        var actionKnown = uint.TryParse(Field(record, "CorruptionActionState"), CultureInfo.InvariantCulture, out var action);
        var (kind, description) = record.Id switch
        {
            7 => ("Drive reported a bad block", "Windows reported a block that the drive could not read or write."),
            11 => ("Storage controller error", "Windows received an error from the controller or storage path."),
            51 => ("Disk paging I/O error", "Windows reported a storage error during a paging-type I/O operation."),
            98 when actionKnown && action == 0 => ("Volume checked", "NTFS reported a healthy volume requiring no action."),
            98 when actionKnown && (action is 1 or 2 || Field(record, "WindowsLevel") is "1" or "2") =>
                ("File system needs attention", "NTFS recorded a volume that requires attention. The original message describes the requested action."),
            98 => ("Volume check result", "NTFS recorded a volume check without a recognized health result."),
            129 => ("Storage reset", "Windows reset a storage controller path after a request timed out."),
            140 => ("File system write failed", "NTFS reported that it could not flush data to a volume."),
            153 => ("Disk operation retried", "A disk operation did not complete on the first attempt, so Windows retried it."),
            154 => ("Disk operation failed", "Windows reported a disk operation that failed with a hardware error."),
            157 => ("Disk unexpectedly removed", "Windows lost access to a disk without an orderly removal."),
            _ => ("File system error", "NTFS reported a file system or write error.")
        };
        var number = Field(record, "DiskNumber", "DeviceNumber");
        if (isDisk && record.Id is 153 or 154 or 157 && number is null &&
            uint.TryParse(Field(record, record.Id == 157 ? "param1" : "param2"), CultureInfo.InvariantCulture, out var disk))
            number = disk.ToString(CultureInfo.InvariantCulture);
        var drive = DisplayLabel(Field(record, "DriveName"));
        var location = DisplayLabel(Field(record, "DeviceName") ?? (record.Id == 129 ? Field(record, "param1") : null));
        if (record.Id == 98)
        {
            if (drive is "?" or "??")
                drive = null;
            var volume = drive ?? DescribeVolumePath(location);
            var result = kind switch
            {
                "Volume checked" => "No issues found",
                "File system needs attention" => "Needs attention",
                _ => "Result unclear"
            };
            var title = volume is null ? "Volume check" : $"{volume} file system check";
            return Make(record, Categories.Storage, kind, $"{title} · {result}",
                Describe(description, ("Volume", drive),
                    ("Drive letter", drive is null ? "Windows did not record a drive letter for this check." : null),
                    ("Storage path at the time", location),
                    ("Reported check state", Field(record, "CorruptionActionState"))),
                StableStorageIdentity(record), volume);
        }

        var label = drive ?? (number is null ? null : $"Disk {number}") ?? location;
        if (record.Id == 153 && label is not null)
            description = $"An operation on {label} did not complete on the first attempt, so Windows retried it.";
        return Make(record, Categories.Storage, kind, label is null ? kind : $"{kind} · {label}",
            Describe(description, ("Volume", drive), ("Disk number at the time", number), ("Storage path at the time", location),
                ("Block address", Field(record, "Lba", "LogicalBlockAddress")),
                ("Status code", Field(record, "Status", "StatusCode", "Error"))),
            StableStorageIdentity(record), label);
    }

    private static string? DescribeVolumePath(string? path)
    {
        const string shadowPrefix = @"\Device\HarddiskVolumeShadowCopy";
        const string volumePrefix = @"\Device\HarddiskVolume";
        if (path is null)
            return null;
        if (path.StartsWith(shadowPrefix, StringComparison.OrdinalIgnoreCase) &&
            uint.TryParse(path.AsSpan(shadowPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var shadow))
            return $"Shadow copy {shadow}";
        if (path.StartsWith(volumePrefix, StringComparison.OrdinalIgnoreCase) &&
            uint.TryParse(path.AsSpan(volumePrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var volume))
            return $"Windows volume {volume}";
        return null;
    }
}
