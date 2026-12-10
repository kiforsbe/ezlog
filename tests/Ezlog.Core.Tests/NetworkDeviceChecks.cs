using Ezlog.Core;

internal static class NetworkDeviceChecks
{
    private const string Wlan = "Microsoft-Windows-WLAN-AutoConfig";
    private const string NetworkProfile = "Microsoft-Windows-NetworkProfile";
    private const string Ncsi = "Microsoft-Windows-NCSI";
    private const string Pnp = "Microsoft-Windows-Kernel-PnP";
    private const string DeviceSetup = "Microsoft-Windows-DeviceSetupManager";
    private const string UserModeDrivers = "Microsoft-Windows-DriverFrameworks-UserMode";
    private const string Adapter = "{38DC686F-1214-46F2-A633-72EE3AC72E00}";
    private const string Device = @"USB\VID_0123&PID_4567\ABCDEF";

    public static void Run()
    {
        WiFiOutcomes();
        ProfileAndReachability();
        DeviceSetupOutcomes();
        DeviceSetupCoverage();
        DriverStartupOutcomes();
        Require(Interpret(Pnp + "/Configuration", Pnp, 411, 1, ("Problem", "43")).Category == Categories.Other,
            "An unsupported event version cannot supply interpreted device evidence.");
    }

    private static void WiFiOutcomes()
    {
        var disconnected = Interpret(Wlan + "/Operational", Wlan, 8003, 0, ("InterfaceGuid", Adapter),
            ("InterfaceDescription", "Example wireless adapter"), ("SSID", "Example wireless network"),
            ("Reason", "A policy has disabled automatic connection."), ("ReasonCode", "5"));
        Require(disconnected.Title.Contains("Example wireless network", StringComparison.Ordinal) &&
            IncidentDescription.Create(disconnected).Preview.Contains("policy has disabled", StringComparison.Ordinal) &&
            disconnected.Description.Contains("Reason code: 5", StringComparison.Ordinal),
            "A Wi-Fi disconnect names the affected network and retains Windows' stated reason and raw code.");

        var failed = Interpret(Wlan + "/Operational", Wlan, 8002, 0,
            ("InterfaceGuid", "38dc686f-1214-46f2-a633-72ee3ac72e00"), ("RSSI", "-67"));
        Require(failed.EntityKey == disconnected.EntityKey && failed.Description.Contains("-67 dBm", StringComparison.Ordinal),
            "The same adapter is stable across GUID formats and measured signal appears on a failed connection.");
    }

    private static void ProfileAndReachability()
    {
        var local = Interpret(NetworkProfile + "/Operational", NetworkProfile, 10001, 0,
            ("Guid", Adapter), ("Name", "Example Ethernet"));
        Require(local.Title.Contains("Example Ethernet", StringComparison.Ordinal) &&
            !local.Description.Contains("lost", StringComparison.OrdinalIgnoreCase),
            "A profile disconnect shows which network disconnected without ascribing a failure.");

        var scope = Interpret(Ncsi + "/Operational", Ncsi, 4042, 0,
            ("InterfaceGuid", Adapter), ("Family", "23"), ("CapabilityChangeReason", "13"));
        Require(scope.Description.Contains("IPv6", StringComparison.Ordinal) &&
            scope.Description.Contains("Change reason code: 13", StringComparison.Ordinal),
            "A reachability assessment retains the affected address family and source reason code.");
    }

    private static void DeviceSetupOutcomes()
    {
        var configured = Interpret(Pnp + "/Configuration", Pnp, 400, 1, ("DeviceInstanceId", Device),
            ("DriverName", "oem123.inf"), ("DriverVersion", "1.2.3.4"), ("DriverPackageId", "example-driver-package"));
        Require(configured.Description.Contains("oem123.inf", StringComparison.Ordinal) &&
            configured.Description.Contains("1.2.3.4", StringComparison.Ordinal) &&
            configured.Description.Contains("example-driver-package", StringComparison.Ordinal),
            "A PnP configuration retains the specific driver and version from its schema.");

        var removed = Interpret(Pnp + "/Configuration", Pnp, 420, 0, ("DeviceInstanceId", Device));
        var pending = Interpret(Pnp + "/Configuration", Pnp, 430, 0, ("DeviceInstanceId", Device));
        Require(removed.Kind != "USB disconnected" && removed.Description.Contains("device entry", StringComparison.Ordinal) &&
            pending.Category == Categories.Devices && pending.EntityKey == configured.EntityKey,
            "Removing a devnode is a configuration event, and a pending installation links to its device history.");

        var installed = Interpret(DeviceSetup + "/Admin", DeviceSetup, 160, 0,
            ("Prop_DeviceInstanceId", Device), ("Prop_SoftwareName", "Example driver"), ("Prop_InstallTime", "50"));
        Require(installed.EntityKey == configured.EntityKey && installed.Description.Contains("50 ms", StringComparison.Ordinal),
            "Device software setup correlates with the same PnP instance and reports duration in milliseconds.");
    }

    private static void DriverStartupOutcomes()
    {
        var failed = Interpret(Pnp + "/Configuration", Pnp, 411, 0, ("DeviceInstanceId", Device),
            ("Problem", "0x2B"), ("Status", "0xC0000001"));
        Require(failed.Description.Contains("Device Manager code: 43", StringComparison.Ordinal) &&
            failed.Description.Contains("reported a problem", StringComparison.Ordinal) &&
            failed.Description.Contains("0xC0000001", StringComparison.Ordinal),
            "The Device Manager problem code and its meaning stay separate from the driver load status.");

        var driver = Interpret("System", Pnp, 219, 0, ("DriverName", Device), ("FailureName", @"\Driver\WudfRd"));
        Require(driver.EntityKey == failed.EntityKey && driver.Description.Contains(@"\Driver\WudfRd", StringComparison.Ordinal),
            "The driver load warning identifies the driver and links to the device instance.");

        var interrupted = Interpret("System", UserModeDrivers, 10111, 1,
            ("InstanceId", Device), ("FriendlyName", "Example device"), ("RestartCount", "4"));
        Require(interrupted.EntityKey == failed.EntityKey && interrupted.Title.Contains("Example device", StringComparison.Ordinal) &&
            interrupted.Description.Contains("Restart attempts remaining: 4", StringComparison.Ordinal),
            "A user-mode driver crash identifies the offline device and its remaining recovery attempts.");
    }

    private static void DeviceSetupCoverage()
    {
        var setup = Interpret(DeviceSetup + "/Admin", DeviceSetup, 160, 0, ("Prop_DeviceInstanceId", Device));
        var configured = Interpret(Pnp + "/Configuration", Pnp, 400, 1, ("DeviceInstanceId", Device));
        var range = new DateRange(setup.Timestamp.AddDays(-1), setup.Timestamp.AddDays(1));
        var loaded = new DateRange(range.Start.AddDays(-2), range.End);
        SourceCoverage[] core = [new("System", loaded.Start, null), new(Pnp + "/Configuration", loaded.Start, null),
            new("ezlog/Device", loaded.Start, null)];
        SourceCoverage[] setupLog = [new(DeviceSetup + "/Admin", loaded.Start, null)];
        var missing = IncidentStatistics.Build([setup], range, Categories.Devices, setup.EntityKey, TimeZoneInfo.Utc,
            setup.Kind, core, loaded);
        var covered = IncidentStatistics.Build([setup], range, Categories.Devices, setup.EntityKey, TimeZoneInfo.Utc,
            setup.Kind, setupLog, loaded);
        var unrelated = IncidentStatistics.Build([configured], range, Categories.Devices, null, TimeZoneInfo.Utc,
            configured.Kind, core, loaded);
        Require(missing.Comparison is null && covered.Comparison?.CurrentCount == 1 && unrelated.Comparison?.CurrentCount == 1,
            "Device software setup comparisons use the setup log even when unrelated device logs are unavailable.");
    }

    private static Incident Interpret(string channel, string provider, int id, byte version,
        params (string Key, string Value)[] fields) => IncidentBuilder.Build([
            new EventRecord(channel, provider, id, version, 1, DateTimeOffset.UnixEpoch,
                fields.ToDictionary(field => field.Key, field => field.Value, StringComparer.OrdinalIgnoreCase))]).Single();

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
