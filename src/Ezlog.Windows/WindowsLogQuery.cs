using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml.Linq;
using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed record WindowsLogQuery(string Channel, params WindowsLogQuery.Provider[] Providers)
{
    internal sealed record Provider(string Name, params int[] Ids);

    internal static IReadOnlyList<WindowsLogQuery> Catalog { get; } =
    [
        new("Application", new("Application Error", 1000), new("Application Hang", 1002),
            new("Windows Error Reporting", 1001), new(".NET Runtime", 1026), new("MsiInstaller", 1033, 11707, 11708)),
        new(GraphicsReportEvidence.KernelReportChannel, new Provider(GraphicsReportEvidence.KernelReportProvider, 1002)),
        new("System", new("Microsoft-Windows-Kernel-General", 12),
            new("Microsoft-Windows-Kernel-Power", 41, 42, 107, 506, 507),
            new("Microsoft-Windows-Power-Troubleshooter", 1), new("User32", 1074),
            new("Microsoft-Windows-User32", 1074), new("EventLog", 6008),
            new("Microsoft-Windows-WER-SystemErrorReporting", 1001),
            new("Microsoft-Windows-Resource-Exhaustion-Detector", 2004), new("Display", 4101),
            new("disk", 7, 11, 51, 153, 154, 157), new("Ntfs", 50, 55, 98, 140), new("Microsoft-Windows-Ntfs", 50, 55, 98, 140),
            new("storahci", 129), new("stornvme", 129), new("storport", 129), new("Microsoft-Windows-StorPort", 129),
            new("volmgr", 46, 161), new("Microsoft-Windows-volmgr", 46, 161),
            new("Microsoft-Windows-MemoryDiagnostics-Results", 1101, 1102, 1103, 1201, 1202),
            new("iaStorA", 129), new("iaStorAC", 129), new("iaStorAVC", 129), new("iaStorVD", 129),
            new("Microsoft-Windows-WindowsUpdateClient", 19, 20, 43),
            new("Microsoft-Windows-Kernel-PnP", 219), new("Microsoft-Windows-DriverFrameworks-UserMode", 10110, 10111, 10118),
            new("Microsoft-Windows-DNS-Client", 1014),
            new("Microsoft-Windows-WHEA-Logger", 17, 18, 19, 20, 46, 47)),
        new("Microsoft-Windows-WLAN-AutoConfig/Operational", new Provider("Microsoft-Windows-WLAN-AutoConfig", 8001, 8002, 8003, 11001, 11002, 11006)),
        new("Microsoft-Windows-NetworkProfile/Operational", new Provider("Microsoft-Windows-NetworkProfile", 10000, 10001, 20002)),
        new("Microsoft-Windows-Dhcp-Client/Admin", new Provider("Microsoft-Windows-Dhcp-Client", 1001)),
        new("Microsoft-Windows-NCSI/Operational", new Provider("Microsoft-Windows-NCSI", 4042)),
        new("Microsoft-Windows-WindowsUpdateClient/Operational", new Provider("Microsoft-Windows-WindowsUpdateClient", 19, 20, 43)),
        new("Microsoft-Windows-AppXDeploymentServer/Operational", new Provider("Microsoft-Windows-AppXDeployment-Server", 401, 404, 419, 605, 664, 7017, 7018)),
        new("Microsoft-Windows-Kernel-PnP/Configuration", new Provider("Microsoft-Windows-Kernel-PnP", 400, 410, 411, 420, 430)),
        new("Microsoft-Windows-DeviceSetupManager/Admin", new Provider("Microsoft-Windows-DeviceSetupManager", 160)),
        new("Microsoft-Windows-StorageSpaces-Driver/Operational", new Provider("Microsoft-Windows-StorageSpaces-Driver", 207)),
        new("Microsoft-Windows-PrintService/Admin", new Provider("Microsoft-Windows-PrintService", 372)),
        new("Microsoft-Windows-PrintService/Operational", new Provider("Microsoft-Windows-PrintService", 307, 824, 842)),
        new("Microsoft-Windows-Windows Defender/Operational", new Provider("Microsoft-Windows-Windows Defender", 1116, 1117, 1118, 1119)),
        new("Microsoft-Windows-CodeIntegrity/Operational", new Provider("Microsoft-Windows-CodeIntegrity", 3076, 3077, 3089))
    ];

    internal EventLogQuery Create(DateRange? range)
    {
        var timestamp = range is { } dates
            ? $" and TimeCreated[@SystemTime >= '{Format(dates.Start)}' and @SystemTime < '{Format(dates.End)}']"
            : "";
        var selectors = Providers.Select(provider =>
        {
            var ids = string.Join(" or ", provider.Ids.Select(id => $"EventID={id.ToString(CultureInfo.InvariantCulture)}"));
            return new XElement("Select", new XAttribute("Path", Channel),
                $"*[System[Provider[@Name='{provider.Name}'] and ({ids}){timestamp}]]");
        });
        var query = new XElement("QueryList",
            new XElement("Query", new XAttribute("Id", "0"), new XAttribute("Path", Channel), selectors));

        return new EventLogQuery(Channel, PathType.LogName, query.ToString(SaveOptions.DisableFormatting))
        {
            ReverseDirection = range.HasValue
        };
    }

    private static string Format(DateTimeOffset timestamp) =>
        timestamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
}
