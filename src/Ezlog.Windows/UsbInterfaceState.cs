namespace Ezlog.Windows;

internal sealed record UsbDeviceIdentity(string Key, string Name, bool ConfirmedContainer);

internal sealed class UsbInterfaceState
{
    private readonly Dictionary<string, UsbDeviceIdentity> interfaces = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> activeCounts = new(StringComparer.OrdinalIgnoreCase);

    internal void Seed(string path, UsbDeviceIdentity identity) => Apply(path, true, identity);

    internal UsbDeviceIdentity? Apply(string path, bool arrived, UsbDeviceIdentity identity)
    {
        if (arrived)
        {
            if (!interfaces.TryAdd(path, identity))
                return null;

            var count = activeCounts.GetValueOrDefault(identity.Key);
            activeCounts[identity.Key] = count + 1;
            return count == 0 ? identity : null;
        }

        if (!interfaces.Remove(path, out var cachedIdentity))
            return identity;

        var remaining = activeCounts[cachedIdentity.Key] - 1;
        if (remaining > 0)
        {
            activeCounts[cachedIdentity.Key] = remaining;
            return null;
        }

        activeCounts.Remove(cachedIdentity.Key);
        return cachedIdentity;
    }
}
