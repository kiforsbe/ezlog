using System.Globalization;
using System.Net.NetworkInformation;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    private const string WlanProvider = "Microsoft-Windows-WLAN-AutoConfig";
    private const string NetworkProfileProvider = "Microsoft-Windows-NetworkProfile";
    private const string NcsiProvider = "Microsoft-Windows-NCSI";
    private const string DnsProvider = "Microsoft-Windows-DNS-Client";
    private const string DhcpProvider = "Microsoft-Windows-Dhcp-Client";
    private const string PnpProvider = "Microsoft-Windows-Kernel-PnP";
    private const string DeviceSetupProvider = "Microsoft-Windows-DeviceSetupManager";
    private const string UserModeDriverProvider = "Microsoft-Windows-DriverFrameworks-UserMode";
    internal const string DeviceSetupLog = DeviceSetupProvider + "/Admin";
    internal const string DhcpLog = DhcpProvider + "/Admin";
    internal const string DeviceSoftwareInstalled = "Device software installed";
    internal const string DhcpAddressUnavailable = "Could not get a network address";
    internal const string DnsLookupTimeout = "DNS lookup timed out";

    private static Incident? NetworkEvent(EventRecord record)
    {
        if (IsDnsTimeout(record))
        {
            var name = DisplayLabel(Field(record, "QueryName"));
            return Make(record, Categories.Network, DnsLookupTimeout, TitleWithName(DnsLookupTimeout, name),
                Describe("Windows waited for a reply from its configured DNS servers while looking up this name.",
                    ("Name requested", name), ("Process ID at the time", record.Version == 1 ? Field(record, "ClientPID") : null)),
                Identity("dns-name", name is "." ? name : name?.TrimEnd('.')), name);
        }

        if (IsDhcpFailure(record))
        {
            return Make(record, Categories.Network, DhcpAddressUnavailable, DhcpAddressUnavailable,
                Describe("Windows could not get an IP address from the network and reported that it would retry.",
                    ("Windows status code", Field(record, "StatusCode")), ("Adapter hardware address", DhcpMac(record))),
                Identity("dhcp-adapter", DhcpMac(record)));
        }

        if (record.Version != 0)
            return null;

        if (Equal(record.Channel, WlanProvider + "/Operational") && Equal(record.Provider, WlanProvider) &&
            record.Id is 8001 or 8002 or 8003)
        {
            return WiFiEvent(record);
        }

        if (IsProfileTransition(record))
        {
            var profile = DisplayLabel(Field(record, "Name", "Description"));
            var connected = record.Id == 10000;
            var kind = connected ? "Network connected" : "Network disconnected";
            return Make(record, Categories.Network, kind, TitleWithName(kind, profile),
                connected ? "Windows connected to this local network." : "Windows disconnected from this local network.",
                GuidIdentity("network-profile", Field(record, "Guid")), profile);
        }

        if (IsNetworkReachability(record))
        {
            var identity = GuidIdentity("ncsi", Field(record, "InterfaceGuid"));
            var family = Field(record, "Family") switch
            {
                "2" => "IPv4",
                "23" => "IPv6",
                "0" => "Unspecified (0)",
                var other => other
            };
            return Make(record, Categories.Network, "Internet reachability changed", "Windows changed its internet assessment",
                Describe("Windows updated its connectivity assessment for this interface. Probe results can vary with VPNs, proxies, or sign-in portals.",
                    ("Address family", family), ("Previous capability code", Field(record, "PreviousCapability")),
                    ("New capability code", Field(record, "Capability")),
                    ("Change reason code", Field(record, "CapabilityChangeReason"))),
                identity, identity is null ? null : "Network interface");
        }

        if (IsWlanStage(record) && record.Id is 11002 or 11006)
        {
            var (kind, summary) = record.Id == 11002
                ? ("Wi-Fi association failed", "The adapter could not complete its initial connection to the wireless access point.")
                : ("Wi-Fi security failed", "The connection could not complete its wireless security checks.");
            var network = DisplayLabel(Field(record, "SSID"));
            return Make(record, Categories.Network, kind, TitleWithName(kind, network),
                Describe(summary, ("Reported reason", WlanStageReason(record)), ("Reason code", Field(record, "ReasonCode")),
                    ("Access point status code", Field(record, "Dot11StatusCode")), ("Security error code", Field(record, "ErrorCode")),
                    ("Adapter", DisplayLabel(Field(record, "Adapter")))),
                GuidIdentity("wlan", Field(record, "DeviceGuid")), DisplayLabel(Field(record, "Adapter")));
        }

        return null;
    }

    internal static bool IsWlanOutcome(EventRecord record) => IsWlanRecord(record) && record.Id is 8001 or 8002;

    internal static bool IsWlanStage(EventRecord record) => IsWlanRecord(record) && record.Id is 11001 or 11002 or 11006;

    private static bool IsWlanRecord(EventRecord record) => record.Version == 0 &&
        Equal(record.Channel, WlanProvider + "/Operational") && Equal(record.Provider, WlanProvider);

    internal static bool IsProfileTransition(EventRecord record) => IsProfileRecord(record) && record.Id is 10000 or 10001;

    internal static bool IsProfileBridge(EventRecord record) => IsProfileRecord(record) && record.Id == 20002;

    private static bool IsProfileRecord(EventRecord record) => record.Version == 0 &&
        Equal(record.Channel, NetworkProfileProvider + "/Operational") && Equal(record.Provider, NetworkProfileProvider);

    internal static bool IsNetworkReachability(EventRecord record) => record.Id == 4042 && record.Version == 0 &&
        Equal(record.Channel, NcsiProvider + "/Operational") && Equal(record.Provider, NcsiProvider);

    internal static bool IsDnsTimeout(EventRecord record) => record.Id == 1014 && record.Version is 0 or 1 &&
        Equal(record.Channel, "System") && Equal(record.Provider, DnsProvider);

    internal static bool IsDhcpFailure(EventRecord record) => record.Id == 1001 && record.Version == 0 &&
        Equal(record.Channel, DhcpLog) && Equal(record.Provider, DhcpProvider);

    internal static bool IsPnpDriverLoadFailure(EventRecord record) => record.Id == 219 && record.Version == 0 &&
        Equal(record.Channel, "System") && Equal(record.Provider, PnpProvider);

    internal static bool IsPnpStartOutcome(EventRecord record) => record.Id is 410 or 411 && record.Version == 0 &&
        Equal(record.Channel, PnpProvider + "/Configuration") && Equal(record.Provider, PnpProvider);

    internal static bool IsUmdfStartupRetry(EventRecord record) => record.Id == 10118 && record.Version == 1 &&
        Equal(record.Channel, "System") && Equal(record.Provider, UserModeDriverProvider);

    internal static bool IsUmdfInterruption(EventRecord record) => record.Id is 10110 or 10111 && record.Version == 1 &&
        Equal(record.Channel, "System") && Equal(record.Provider, UserModeDriverProvider);

    internal static bool IsUmdfReflectorLoadFailure(EventRecord record) => IsPnpDriverLoadFailure(record) &&
        Equal(Field(record, "FailureName") ?? "", @"\Driver\WudfRd");

    internal static Guid? NetworkGuid(EventRecord record, string field) =>
        Guid.TryParse(Field(record, field), out var value) && value != Guid.Empty ? value : null;

    internal static string? DhcpMac(EventRecord record) => Field(record, "HWLength") == "6"
        ? NetworkMac(record, "HWAddress")
        : null;

    internal static string? NetworkMac(EventRecord record, string field) =>
        PhysicalAddress.TryParse(Field(record, field), out var address) && address.GetAddressBytes() is { Length: 6 } bytes &&
        (bytes[0] & 1) == 0 && bytes.Any(value => value != 0) ? address.ToString() : null;

    internal static string? WlanStageReason(EventRecord record) =>
        DisplayLabel(Field(record, record.Id == 11002 ? "FailureReason" : "ReasonText"));

    private static string DescribeNetworkDeviceEvidence(IReadOnlyList<EventRecord> records, string description)
    {
        if (records.Count < 2)
            return description;

        var primary = records[0];
        if (IsWlanOutcome(primary) && primary.Id == 8002)
        {
            foreach (var stage in records.Skip(1).Where(IsWlanStage))
            {
                var name = stage.Id == 11002 ? "Wireless association failed" : "Wireless security failed";
                var reason = WlanStageReason(stage);
                var text = reason is null ? name : $"{name} · {reason}";
                var label = Field(primary, "FailureReason") is null ? "Reported reason" : "Connection stage";
                description += $"{Environment.NewLine}{label}: {text}";
            }
        }
        else if (IsProfileTransition(primary) && records.Skip(1).FirstOrDefault(IsProfileBridge) is { } mapping &&
            NetworkGuid(mapping, "InterfaceGuid") is { } adapter)
        {
            description += $"{Environment.NewLine}Matched adapter: {adapter:D}";
            if (records.Skip(1).Any(IsNetworkReachability))
                description += $"{Environment.NewLine}Windows also updated its internet assessment for this adapter.";
        }
        else if (IsDhcpFailure(primary) && records.Skip(1).FirstOrDefault(IsWlanStage) is { } association &&
            DisplayLabel(Field(association, "Adapter")) is { } name)
        {
            description += $"{Environment.NewLine}Matched adapter: {name}";
        }
        else if (IsUmdfInterruption(primary) && primary.Id == 10111 && records.Skip(1).FirstOrDefault(IsUmdfInterruption) is { } host &&
            Field(host, "ExitCode") is { } exitCode)
        {
            description += $"{Environment.NewLine}Matching driver host exit code: {exitCode}";
        }

        return description;
    }

    private static Incident WiFiEvent(EventRecord record)
    {
        var (kind, summary) = record.Id switch
        {
            8001 => ("Wi-Fi connected", "The Wi-Fi adapter joined a wireless network."),
            8002 => ("Wi-Fi connection failed", "The Wi-Fi adapter tried to join a wireless network and could not connect."),
            _ => ("Wi-Fi disconnected", "The Wi-Fi adapter left its wireless network.")
        };
        var network = DisplayLabel(Field(record, "SSID", "ProfileName"));
        var adapter = DisplayLabel(Field(record, "InterfaceDescription"));
        var reason = DisplayLabel(record.Id switch
        {
            8002 => Field(record, "FailureReason"),
            8003 => Field(record, "Reason"),
            _ => null
        });
        var strength = record.Id == 8002 && int.TryParse(Field(record, "RSSI"), CultureInfo.InvariantCulture, out var rssi) && rssi < 0
            ? $"{rssi} dBm"
            : null;
        return Make(record, Categories.Network, kind, TitleWithName(kind, network),
            Describe(summary, ("Reported reason", reason), ("Reason code", Field(record, "ReasonCode")),
                ("Network", network), ("Adapter", adapter), ("Connection mode", Field(record, "ConnectionMode")),
                ("Signal at the time", strength)),
            GuidIdentity("wlan", Field(record, "InterfaceGuid")), adapter);
    }

    private static Incident? DeviceEvent(EventRecord record)
    {
        if (Equal(record.Provider, PnpProvider))
        {
            if (Equal(record.Channel, PnpProvider + "/Configuration") &&
                (record.Id == 400 && record.Version is 0 or 1 || record.Id is 410 or 411 or 420 or 430 && record.Version == 0))
            {
                return PnpConfiguration(record);
            }

            if (IsPnpDriverLoadFailure(record))
            {
                var device = Field(record, "DriverName");
                var driver = DisplayLabel(Field(record, "FailureName"));
                var name = DeviceLabel(device);
                return Make(record, Categories.Devices, "Device driver problem",
                    TitleWithName("Device driver failed to load", name ?? driver),
                    Describe("Windows recorded a failed attempt to load a driver for this device.",
                        ("Driver that failed", driver), ("Driver load status", Field(record, "Status")), ("Device instance", device)),
                    Identity("pnp", device), name);
            }
        }

        if (Equal(record.Channel, DeviceSetupLog) && Equal(record.Provider, DeviceSetupProvider) &&
            record.Id == 160 && record.Version == 0)
        {
            var device = Field(record, "Prop_DeviceInstanceId");
            var software = DisplayLabel(Field(record, "Prop_SoftwareName"));
            var name = DeviceLabel(device);
            var duration = uint.TryParse(Field(record, "Prop_InstallTime"), CultureInfo.InvariantCulture, out var milliseconds)
                ? $"{milliseconds:N0} ms"
                : null;
            return Make(record, Categories.Devices, DeviceSoftwareInstalled, TitleWithName(DeviceSoftwareInstalled, software ?? name),
                Describe("Windows finished installing software for this device.", ("Software", software),
                    ("Install duration", duration), ("Device instance", device)), Identity("pnp", device), name);
        }

        if (IsUmdfInterruption(record))
        {
            return UserModeDriverEvent(record);
        }

        return null;
    }

    private static Incident PnpConfiguration(EventRecord record)
    {
        var device = Field(record, "DeviceInstanceId");
        var name = DeviceLabel(device);
        var identity = Identity("pnp", device);
        var driver = Field(record, "DriverName");
        var status = Field(record, "Status");
        var service = Field(record, "ServiceName");
        const string configuration = "Device configuration record";
        return record.Id switch
        {
            400 => Make(record, Categories.Devices, configuration, TitleWithName("Windows configured a device", name),
                Describe("Windows recorded the driver configuration selected for this device.",
                    ("Driver INF", driver), ("Driver version", Field(record, "DriverVersion")),
                    ("Driver provider", Field(record, "DriverProvider")), ("Driver date", Field(record, "DriverDate")),
                    ("Driver package", Field(record, "DriverPackageId")), ("Configuration status", status),
                    ("Device instance", device), ("Parent device instance", Field(record, "ParentDeviceInstanceId"))), identity, name),
            410 => Make(record, Categories.Devices, configuration, TitleWithName("Windows started a device", name),
                Describe("Windows recorded a successful device start.", ("Driver INF", driver),
                    ("Driver service", service), ("Device instance", device)), identity, name),
            411 => Make(record, Categories.Devices, "Device driver problem", TitleWithName("Device could not start", name),
                Describe("Windows recorded a problem starting this device.", ("Device Manager code", DeviceProblem(Field(record, "Problem"))),
                    ("Driver status", status), ("Driver INF", driver), ("Driver service", service), ("Device instance", device)), identity, name),
            420 => Make(record, Categories.Devices, configuration, TitleWithName("Windows removed a device entry", name),
                Describe("Windows removed this device entry from its configuration.", ("Device instance", device)), identity, name),
            _ => Make(record, Categories.Devices, configuration, TitleWithName("Device setup needed another step", name),
                Describe("At this point in setup Windows recorded that this device needed further installation.",
                    ("Device instance", device)), identity, name)
        };
    }

    private static Incident UserModeDriverEvent(EventRecord record)
    {
        const string kind = "Device driver interrupted";
        var lifetime = Field(record, "LifetimeId");
        if (record.Id == 10110)
        {
            return Make(record, Categories.Devices, kind, "Windows stopped a device driver host",
                Describe("Windows stopped a process hosting one or more device drivers after a problem.",
                    ("Reported problem", Field(record, "Problem")), ("Operation", Field(record, "ActiveOperation")),
                    ("Process exit code", Field(record, "ExitCode")), ("Driver status", Field(record, "Status")),
                    ("Driver host lifetime", lifetime)));
        }

        var device = Field(record, "InstanceId");
        var name = DisplayLabel(Field(record, "FriendlyName")) ?? DeviceLabel(device);
        return Make(record, Categories.Devices, kind, TitleWithName("Device went offline after a driver crash", name),
            Describe("Windows reported that this device was offline after a user-mode driver crash.",
                ("Restart attempts remaining", Field(record, "RestartCount")), ("Device instance", device),
                ("Driver host lifetime", lifetime)), Identity("pnp", device), name);
    }

    private static string? DeviceProblem(string? value)
    {
        if (value is null)
            return null;

        var parsed = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(value.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code)
            : uint.TryParse(value, CultureInfo.InvariantCulture, out code);
        if (!parsed)
            return value;

        var explanation = code switch
        {
            10 => "Device failed to start",
            14 => "Windows needs a restart to complete setup",
            22 => "Device is disabled",
            28 => "Drivers are missing",
            31 => "Windows could not load required drivers",
            43 => "Device reported a problem",
            52 => "Windows could not verify the driver signature",
            _ => null
        };
        return explanation is null ? code.ToString(CultureInfo.InvariantCulture) : $"{code} ({explanation})";
    }

    private static string? DeviceLabel(string? instance)
    {
        // The last segment may identify a particular physical unit. Keep it in full details.
        var parts = instance?.Split('\\', 3);
        return parts is { Length: 3 } ? DisplayLabel($"{parts[0]} {parts[1]}") : null;
    }

    private static string? GuidIdentity(string scheme, string? value) =>
        Guid.TryParse(value, out var guid) && guid != Guid.Empty ? $"{scheme}:{guid:N}" : null;

    private static string TitleWithName(string title, string? name) => name is null ? title : $"{title} · {name}";
}
