using Ezlog.Core;

internal static class PowerMemoryStorageChecks
{
    private static readonly DateTimeOffset Start = new(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
    private static readonly DateRange Range = new(Start.AddHours(-1), Start.AddHours(1));
    private const string Power = "Microsoft-Windows-Kernel-Power";
    private const string Memory = "Microsoft-Windows-MemoryDiagnostics-Results";
    private const string Wake = "Microsoft-Windows-Power-Troubleshooter";

    public static void Run()
    {
        var boot = Record("Microsoft-Windows-Kernel-General", 12, 0, 1, 0);
        var restart = Record(Power, 41, 10, 2, 1, ("BugcheckCode", "0"), ("PowerButtonTimestamp", "0"),
            ("LongPowerButtonPressDetected", "false"), ("SleepInProgress", "0"));
        var dump = Record("volmgr", 46, 0, 3, 2);
        var incident = IncidentBuilder.Build([boot, restart, dump]).Single(item => item.Key == restart.Key);
        var findings = IncidentAnalysis.Analyze([incident], [incident], Range);
        if (findings.Count != 1 || findings[0].EvidenceRecords?.SingleOrDefault()?.Key != dump.Key ||
            findings[0].Basis != CauseBasis.Recorded)
            throw new InvalidOperationException("Dump initialization failure should explain the missing evidence, without asserting a stop error.");

        var shutdown = Record("User32", 1074, 0, 4, 3, ("param1", @"C:\Windows\System32\example.exe"),
            ("param3", "Operating system update"), ("param5", "restart"));
        var shutdownIncident = IncidentBuilder.Build([shutdown]).Single();
        if (!shutdownIncident.Title.Contains("example.exe") || !shutdownIncident.Description.Contains("Operating system update"))
            throw new InvalidOperationException("A requested restart should show the initiating program and reason.");

        var sleep = Record(Power, 42, 3, 5, 5, ("EffectiveState", "4"));
        var resume = Record(Power, 107, 1, 6, 15, ("WakeFromState", "4"));
        var wake = Record(Wake, 1, 3, 7, 16, ("SleepTime", Start.AddSeconds(5).ToString("O")),
            ("WakeTime", Start.AddSeconds(15).ToString("O")), ("WakeSourceText", "Power Button"));
        var session = IncidentBuilder.Build([sleep, resume, wake]).Single();
        if (session.Key != wake.Key || session.Records.Count != 3 || !session.Description.Contains("Power Button") ||
            IncidentAnalysis.Analyze([session], [session], Range).SingleOrDefault()?.Basis != CauseBasis.Recorded)
            throw new InvalidOperationException("Wake evidence with exact transition times should form one sleep session.");
        if (IncidentBuilder.Build([sleep, boot with { Timestamp = Start.AddSeconds(10) }, resume, wake]).Count != 3)
            throw new InvalidOperationException("Sleep entry before a recorded boot must remain separate from wake details.");

        var test = Record(Memory, 1102, 0, 8, 20, ("CompletionType", "Fail"), ("NumPagesTested", "1000"),
            ("NumPagesUnTested", "20"), ("NumBadPages", "14"));
        var summary = Record(Memory, 1202, 0, 9, 21, ("CompletionType", "Fail"));
        var testIncident = IncidentBuilder.Build([test, summary]).Single();
        if (testIncident.Kind != "Memory test found errors" || !testIncident.Description.Contains("14") ||
            testIncident.Records.Count != 2 || IncidentAnalysis.Analyze([testIncident], [testIncident], Range).SingleOrDefault()?.Basis != CauseBasis.Recorded)
            throw new InvalidOperationException("The memory test should show one outcome with its measured coverage.");
        var canceled = IncidentBuilder.Build([Record(Memory, 1103, 0, 10, 22, ("NumPagesUnTested", "1000"))]).Single();
        if (canceled.Kind != "Memory test canceled" || IncidentAnalysis.Analyze([canceled], [canceled], Range).Count != 0)
            throw new InvalidOperationException("A canceled test must not be interpreted as clean or faulty memory.");

        var healthy = Record("Microsoft-Windows-Ntfs", 98, 0, 11, 23, ("CorruptionActionState", "0"), ("DriveName", "C:"));
        var unhealthy = Record("Microsoft-Windows-Ntfs", 98, 0, 12, 24, ("CorruptionActionState", "2"), ("DriveName", "D:"));
        var partitions = IncidentBuilder.Build([healthy, unhealthy]);
        if (partitions.Single(item => item.Key == healthy.Key).Kind != "Volume checked" ||
            partitions.Single(item => item.Key == unhealthy.Key).Kind != "File system needs attention")
            throw new InvalidOperationException("NTFS 98 health results must distinguish successful checks from reported action.");
        if (partitions.Single(item => item.Key == healthy.Key).Title != "C: file system check · No issues found" ||
            partitions.Single(item => item.Key == unhealthy.Key).Title != "D: file system check · Needs attention")
            throw new InvalidOperationException("The volume check headline must show the recorded drive and the result.");
        var snapshot = Record("Microsoft-Windows-Ntfs", 98, 0, 16, 25, ("CorruptionActionState", "0"),
            ("DriveName", "??"), ("DeviceName", @"\Device\HarddiskVolumeShadowCopy15"));
        var snapshotCheck = IncidentBuilder.Build([snapshot]).Single();
        if (snapshotCheck.Title != "Shadow copy 15 file system check · No issues found" ||
            snapshotCheck.Description.Contains("Volume: ??") ||
            !snapshotCheck.Description.Contains("Windows did not record a drive letter"))
            throw new InvalidOperationException("A shadow copy should be identified from the logged path without inventing its source drive.");
        if (IncidentAnalysis.Analyze(partitions, [partitions.Single(item => item.Key == healthy.Key)], Range).Count != 0)
            throw new InvalidOperationException("A healthy NTFS volume check cannot be evidence of a fault.");
        var undocumented = Record("Microsoft-Windows-Ntfs", 98, 0, 15, 25, ("CorruptionActionState", "4456540"),
            ("WindowsLevel", "4"));
        if (IncidentBuilder.Build([undocumented]).Single().Kind != "Volume check result")
            throw new InvalidOperationException("Unknown informational volume-check states must not be presented as faults.");

        var removed = Record("disk", 157, 0, 13, 30, ("DiskNumber", "2"));
        var retried = Record("disk", 153, 0, 14, 31, ("DiskNumber", "2"));
        var repeatedNumber = IncidentBuilder.Build([retried, retried with { RecordId = 140, Timestamp = retried.Timestamp.AddSeconds(5) }]);
        if (TimelineBurst.Group(repeatedNumber, TimeZoneInfo.Utc).Count != 2)
            throw new InvalidOperationException("An unverified disk number cannot identify a drive for burst grouping.");
        CheckStoragePair(removed, retried, expectCorrelation: false);
        const string diskId = "{59A6DDBA-CDA7-4AF7-B285-F5B75F0DAA58}";
        removed = removed with { Fields = new Dictionary<string, string>(removed.Fields) { ["DeviceGuid"] = diskId } };
        retried = retried with { Fields = new Dictionary<string, string>(retried.Fields) { ["DeviceGuid"] = diskId } };
        CheckStoragePair(removed, retried, expectCorrelation: true);
        CheckStoragePair(removed, retried, expectCorrelation: false, boot with { Timestamp = Start.AddSeconds(30.5) });

        var storageSpaces = new EventRecord("Microsoft-Windows-StorageSpaces-Driver/Operational",
            "Microsoft-Windows-StorageSpaces-Driver", 207, 0, 100, Start.AddSeconds(40),
            new Dictionary<string, string>
            {
                ["DriveId"] = diskId, ["DriveModel"] = "Example Disk", ["DriveSerial"] = "Unnecessary-serial",
                ["EzlogStorageReliabilitySnapshot"] = "Read errors (uncorrected) 1"
            });
        var arrival = IncidentBuilder.Build([storageSpaces]).Single();
        if (arrival.Kind != "Storage drive detected" || !arrival.Description.Contains("Read errors (uncorrected) 1") ||
            arrival.Description.Contains("Unnecessary-serial") || IncidentAnalysis.Analyze([arrival], [arrival], Range).Count != 0)
            throw new InvalidOperationException("Storage Spaces arrivals may show present-day counters without diagnosing a fault or surfacing private identifiers.");
    }

    private static void CheckStoragePair(EventRecord removed, EventRecord retried, bool expectCorrelation, params EventRecord[] extra)
    {
        var incidents = IncidentBuilder.Build([removed, retried, .. extra]);
        var target = incidents.Single(item => item.Key == retried.Key);
        var related = IncidentAnalysis.Analyze(incidents, [target], Range)
            .Any(finding => finding.ContextKeys.Contains(removed.Key));
        if (related != expectCorrelation)
            throw new InvalidOperationException("A preceding storage removal may explain the retry only with the same stable identity and boot.");
    }

    private static EventRecord Record(string provider, int id, byte version, long key, int seconds,
        params (string Name, string Value)[] fields) =>
        new("System", provider, id, version, key, Start.AddSeconds(seconds),
            fields.ToDictionary(field => field.Name, field => field.Value));
}
