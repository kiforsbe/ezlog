using Ezlog.Core;

internal static class NetworkDeviceEvidenceChecks
{
    private const string Wlan = "Microsoft-Windows-WLAN-AutoConfig";
    private const string Profile = "Microsoft-Windows-NetworkProfile";
    private const string Ncsi = "Microsoft-Windows-NCSI";
    private const string Dns = "Microsoft-Windows-DNS-Client";
    private const string Dhcp = "Microsoft-Windows-Dhcp-Client";
    private const string Pnp = "Microsoft-Windows-Kernel-PnP";
    private const string Driver = "Microsoft-Windows-DriverFrameworks-UserMode";
    private const string Adapter = "{38DC686F-1214-46F2-A633-72EE3AC72E00}";
    private const string OtherAdapter = "{DDBD11F8-3461-4424-91C9-09A110BB342D}";
    private const string ProfileId = "{B401E790-50A4-44F9-817D-AAA2FBA10AE8}";
    private const string Device = @"USB\VID_0123&PID_4567\ABCDEF";
    private const string OtherDevice = @"USB\VID_0123&PID_4567\ZZZZZZ";

    public static void Run()
    {
        WiFiAttemptEvidence();
        AdapterEvidence();
        PnpRetryEvidence();
        UserModeDriverEvidence();
        NameResolutionEvidence();
        AddressHistoryCoverage();
    }

    private static void WiFiAttemptEvidence()
    {
        var failure = Wifi(8002, 1, 25, ("InterfaceGuid", Adapter), ("ConnectionId", "0x2a"));
        var auth = Wifi(11006, 2, 24, ("DeviceGuid", Adapter), ("ConnectionId", "42"),
            ("ReasonText", "The certificate could not be verified."));
        var wrongAdapter = Wifi(11002, 3, 24, ("DeviceGuid", OtherAdapter), ("ConnectionId", "42"));
        var zero = Wifi(11002, 4, 24, ("DeviceGuid", Adapter), ("ConnectionId", "0"));
        var older = Wifi(11002, 5, 10, ("DeviceGuid", Adapter), ("ConnectionId", "42"));
        var boot = Record("System", "Microsoft-Windows-Kernel-General", 12, 6, 12);
        var incidents = IncidentBuilder.Build([failure, auth, wrongAdapter, zero, older, boot]);
        var attempt = incidents.Single(item => item.Key == failure.Key);
        Check(attempt.Records.Count == 2 && attempt.Records.Contains(auth) && incidents.All(item => item.Key != auth.Key),
            "Only an exact nonzero adapter and connection ID within the same boot can attach a WLAN stage.");
        Check(IncidentDescription.Create(attempt).Preview.Contains("certificate", StringComparison.OrdinalIgnoreCase),
            "A matched stage supplies a readable reason when the final outcome has none.");
        Check(Analyze(incidents, attempt).Any(item => item.Basis == CauseBasis.Corroborated &&
            item.EvidenceRecords?.Contains(auth) == true && item.Title.Contains("security", StringComparison.OrdinalIgnoreCase)),
            "The failed security stage supports a diagnosis for that exact connection attempt.");

        var repeated = failure with { RecordId = 7, Timestamp = failure.Timestamp.AddSeconds(1) };
        incidents = IncidentBuilder.Build([failure, auth, repeated]);
        Check(incidents.Count == 3 && incidents.All(item => item.Records.Count == 1),
            "Ambiguous stage matches remain separate incidents.");
    }

    private static void AdapterEvidence()
    {
        var disconnected = Record(Profile + "/Operational", Profile, 10001, 1, 25, ("Guid", ProfileId));
        var bridge = Record(Profile + "/Operational", Profile, 20002, 2, 26,
            ("ProfileGuid", ProfileId), ("InterfaceGuid", Adapter));
        var ncsi = Record(Ncsi + "/Operational", Ncsi, 4042, 3, 30, ("InterfaceGuid", Adapter));
        var wrongNcsi = ncsi with { RecordId = 4, Fields = Fields(("InterfaceGuid", OtherAdapter)) };
        var dhcp = Record(Dhcp + "/Admin", Dhcp, 1001, 5, 37, ("HWLength", "6"),
            ("HWAddress", "AC23456789AB"), ("StatusCode", "0x79"));
        var sameMac = Wifi(11001, 6, 21, ("DeviceGuid", Adapter), ("LocalMac", "AC:23:45:67:89:AB"), ("Adapter", "Wi-Fi example"));
        var wrongMac = Wifi(11001, 7, 36, ("DeviceGuid", OtherAdapter), ("LocalMac", "DE:AD:BE:EF:22:44"));
        var incidents = IncidentBuilder.Build([disconnected, bridge, ncsi, wrongNcsi, dhcp, sameMac, wrongMac]);
        var profile = incidents.Single(item => item.Key == disconnected.Key);
        Check(profile.Records.Contains(bridge) && profile.Records.Contains(ncsi) && !profile.Records.Contains(wrongNcsi),
            "A unique profile GUID bridge can supply only the matching adapter's reachability context.");
        Check(incidents.Any(item => item.Key == ncsi.Key) && incidents.All(item => item.Key != bridge.Key),
            "A reachability assessment remains a separate event; the profile mapping is supporting evidence.");
        var lease = incidents.Single(item => item.Key == dhcp.Key);
        Check(lease.Records.Contains(sameMac) && !lease.Records.Contains(wrongMac) &&
            lease.Description.Contains("Wi-Fi example", StringComparison.Ordinal),
            "DHCP uses the historical MAC match for the affected adapter, independent of which event is closest.");

        var duplicate = sameMac with { RecordId = 8, Fields = Fields(("DeviceGuid", OtherAdapter), ("LocalMac", "AC23456789AB")) };
        var conflicting = bridge with { RecordId = 9, Fields = Fields(("ProfileGuid", ProfileId), ("InterfaceGuid", OtherAdapter)) };
        incidents = IncidentBuilder.Build([disconnected, bridge, conflicting, ncsi, dhcp, sameMac, duplicate]);
        Check(incidents.Single(item => item.Key == dhcp.Key).Records.Count == 1 &&
            incidents.Single(item => item.Key == disconnected.Key).Records.Count == 1,
            "Conflicting adapter identity prevents a profile or DHCP join.");
    }

    private static void PnpRetryEvidence()
    {
        var boot = Record("System", "Microsoft-Windows-Kernel-General", 12, 1, 0);
        var retry = Record("System", Driver, 10118, 2, 8) with { Version = 1 };
        var warning = Record("System", Pnp, 219, 3, 10, ("DriverName", Device), ("FailureName", @"\Driver\WudfRd"));
        var other = PnpRecord(410, 4, 12, OtherDevice);
        var recovery = PnpRecord(410, 5, 20, Device);
        var initial = IncidentBuilder.Build([boot, retry, warning, other]);
        var target = initial.Single(item => item.Key == warning.Key);
        Check(Analyze(initial, target).Any(item => item.Explanation.Contains("outcome", StringComparison.OrdinalIgnoreCase) &&
            item.EvidenceRecords?.Contains(retry) == true && item.EvidenceRecords?.Contains(boot) == true),
            "A boot-associated UMDF retry explains the timing and leaves the device outcome unresolved.");
        var withStart = IncidentBuilder.Build([boot, retry, warning, other, recovery]);
        Check(Analyze(withStart, withStart.Single(item => item.Key == warning.Key)).Any(item =>
            item.Basis == CauseBasis.Corroborated && item.EvidenceRecords?.Contains(recovery) == true &&
            item.Explanation.Contains("started", StringComparison.OrdinalIgnoreCase)),
            "A subsequent start of the exact device instance corroborates a transient startup issue.");
        var refused = PnpRecord(411, 6, 20, Device);
        var withProblem = IncidentBuilder.Build([boot, retry, warning, other, refused]);
        Check(Analyze(withProblem, withProblem.Single(item => item.Key == warning.Key)).Any(item =>
            item.EvidenceRecords?.Contains(refused) == true && item.Explanation.Contains("still", StringComparison.OrdinalIgnoreCase)),
            "A subsequent failed start of the exact device means an unresolved startup problem.");
    }

    private static void NameResolutionEvidence()
    {
        var dns = Record("System", Dns, 1014, 1, 16, ("QueryName", "photo.example"), ("ClientPID", "29")) with { Version = 1 };
        var incident = IncidentBuilder.Build([dns]).Single();
        Check(incident.Category == Categories.Network && incident.Title.Contains("photo.example", StringComparison.Ordinal) &&
            Analyze([incident], incident).Any(item => item.Basis == CauseBasis.Recorded),
            "DNS timeout identifies the failed name lookup without joining a process ID or current adapter.");
        Check(!IncidentSummary.Create(incident).Contains("photo.example", StringComparison.Ordinal),
            "The local DNS query remains excluded from shared summaries.");
    }

    private static void UserModeDriverEvidence()
    {
        var host = Record("System", Driver, 10110, 1, 16, ("LifetimeId", ProfileId), ("ExitCode", "0xC0000005")) with { Version = 1 };
        var lookup = Record("System", Driver, 10111, 2, 17, ("LifetimeId", ProfileId), ("InstanceId", Device)) with { Version = 1 };
        var other = Record("System", Driver, 10110, 3, 17, ("LifetimeId", Adapter)) with { Version = 1 };
        var incidents = IncidentBuilder.Build([host, lookup, other]);
        var device = incidents.Single(item => item.Key == lookup.Key);
        Check(device.Records.Contains(host) && !device.Records.Contains(other) && incidents.All(item => item.Key != host.Key),
            "A user-mode driver failure supports the device outage only when both records carry the same host lifetime ID.");
        Check(device.Description.Contains("0xC0000005", StringComparison.Ordinal) &&
            Analyze(incidents, device).Any(item => item.Basis == CauseBasis.Corroborated && item.EvidenceRecords?.Contains(host) == true),
            "The device outage displays and diagnoses its exact driver-host failure evidence.");
    }

    private static void AddressHistoryCoverage()
    {
        var dns = Record("System", Dns, 1014, 1, 16, ("QueryName", "photo.example"));
        var dhcp = Record(Dhcp + "/Admin", Dhcp, 1001, 2, 20, ("HWLength", "6"), ("HWAddress", "AC23456789AB"));
        var wifi = Wifi(8003, 3, 25, ("InterfaceGuid", Adapter));
        var incidents = IncidentBuilder.Build([dns, dhcp, wifi]);
        var range = new DateRange(dns.Timestamp.AddMinutes(-1), dns.Timestamp.AddMinutes(1));
        var loaded = new DateRange(range.Start.AddMinutes(-2), range.End);
        SourceCoverage[] coverage = [new("System", loaded.Start, null), new(Wlan + "/Operational", loaded.Start, null),
            new(Dhcp + "/Admin", null, "Windows has disabled this channel.")];
        StatisticsReport Statistics(EventRecord record)
        {
            var incident = incidents.Single(item => item.Key == record.Key);
            return IncidentStatistics.Build(incidents, range, Categories.Network, incident.EntityKey, TimeZoneInfo.Utc,
                incident.Kind, coverage, loaded);
        }

        Check(Statistics(dns).Comparison?.CurrentCount == 1 && Statistics(wifi).Comparison?.CurrentCount == 1 &&
            Statistics(dhcp).Comparison is null,
            "DNS and Wi-Fi counts retain their own coverage while disclosing when DHCP history is unavailable.");
    }

    private static IReadOnlyList<CauseFinding> Analyze(IReadOnlyList<Incident> items, Incident target) =>
        IncidentAnalysis.Analyze(items, [target], new(target.Timestamp.AddMinutes(-1), target.Timestamp.AddMinutes(1)));

    private static EventRecord Wifi(int id, long index, int seconds, params (string Key, string Value)[] fields) =>
        Record(Wlan + "/Operational", Wlan, id, index, seconds, fields);

    private static EventRecord PnpRecord(int id, long index, int seconds, string instance) =>
        Record(Pnp + "/Configuration", Pnp, id, index, seconds, ("DeviceInstanceId", instance));

    private static EventRecord Record(string channel, string provider, int id, long index, int seconds,
        params (string Key, string Value)[] fields) =>
        new(channel, provider, id, 0, index, DateTimeOffset.UnixEpoch.AddSeconds(seconds), Fields(fields));

    private static IReadOnlyDictionary<string, string> Fields(params (string Key, string Value)[] fields) =>
        fields.ToDictionary(field => field.Key, field => field.Value, StringComparer.OrdinalIgnoreCase);

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
