using System.Runtime.InteropServices;
using Ezlog.Core;
using Windows.ApplicationModel;
using Windows.Management.Deployment;

namespace Ezlog.Windows;

internal sealed class WindowsPackageLabels
{
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromMinutes(2);
    private DateTimeOffset refreshAt = DateTimeOffset.MinValue;
    private Dictionary<string, string?> names = new(StringComparer.OrdinalIgnoreCase);

    internal EventRecord Enrich(EventRecord record)
    {
        string? identity = null;
        if (record.Provider.Equals("Microsoft-Windows-WindowsUpdateClient", StringComparison.OrdinalIgnoreCase) &&
            record.Fields.TryGetValue("updateTitle", out var updateTitle))
        {
            identity = PackageLabels.StorePackageName(updateTitle.Trim());
        }
        else if (record.Provider.Equals("Microsoft-Windows-AppXDeployment-Server", StringComparison.OrdinalIgnoreCase) &&
            record.Fields.TryGetValue(record.Id switch
            {
                419 => "filename",
                664 => "PackageMoniker",
                _ => "PackageFullName"
            }, out var fullName))
        {
            var parts = fullName.Trim().Split('_');
            if (parts.Length == 5 && !parts[0].Any(char.IsWhiteSpace) && !parts[^1].Any(char.IsWhiteSpace))
                identity = $"{parts[0]}_{parts[^1]}";
        }
        if (identity is null)
            return record;

        var now = DateTimeOffset.UtcNow;
        if (now >= refreshAt)
        {
            names = ReadInstalledNames();
            refreshAt = now + RefreshInterval;
        }
        return names.TryGetValue(identity, out var label) && label is not null
            ? record with { InstalledPackageDisplayName = label } : record;
    }

    private static Dictionary<string, string?> ReadInstalledNames()
    {
        var names = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var package in new PackageManager().FindPackagesForUser(string.Empty))
            {
                if (ReadLabel(package) is not { } label)
                    continue;

                var identity = package.Id;
                Add(identity.Name, label);
                Add(identity.FamilyName, label);
            }
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            // Installed package metadata can be unavailable while Windows is applying updates.
        }

        return names;

        void Add(string identity, string label)
        {
            if (!names.TryAdd(identity, label) && !StringComparer.OrdinalIgnoreCase.Equals(names[identity], label))
                names[identity] = null;
        }
    }

    private static string? ReadLabel(Package package)
    {
        try
        {
            return package.DisplayName is { Length: > 0 } label && !label.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)
                ? label : null;
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }
    }
}
