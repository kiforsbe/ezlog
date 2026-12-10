using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Ezlog.Core;

namespace Ezlog.Windows;

public sealed class UsbDeviceObserver
{
    private const int NotificationLimit = 1024;
    internal const string ChannelName = "ezlog/Device";
    internal const string ProviderName = "Ezlog.USB";

    public async IAsyncEnumerable<EventRecord> ObserveAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var notifications = Channel.CreateBounded<UsbInterfaceNotification>(new BoundedChannelOptions(NotificationLimit)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        using var registration = await Task.Run(
            () => UsbConfigurationManager.Open(notifications.Writer), cancellationToken).ConfigureAwait(false);
        var initialInterfaces = await Task.Run(
            () => UsbConfigurationManager.GetPresentInterfaces()
                .Select(path => (Path: path, Identity: UsbConfigurationManager.Resolve(path))).ToArray(),
            cancellationToken).ConfigureAwait(false);
        var pending = new List<UsbInterfaceNotification>();
        while (pending.Count < NotificationLimit && notifications.Reader.TryRead(out var notification))
            pending.Add(notification);

        // An arrival during enumeration can appear both in the snapshot and the callback queue.
        // Keep the callback as the actual observation, with its original timestamp.
        var earlyArrivals = pending.DistinctBy(item => item.Path, StringComparer.OrdinalIgnoreCase)
            .Where(item => item.Arrived)
            .Select(item => item.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var state = new UsbInterfaceState();
        foreach (var (path, identity) in initialInterfaces)
        {
            if (!earlyArrivals.Contains(path))
                state.Seed(path, identity);
        }

        var generation = Guid.NewGuid().ToString("N");
        long sequence = 0;
        foreach (var item in pending)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (CreateRecord(item) is { } record)
                yield return record;
        }

        await foreach (var item in notifications.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            if (CreateRecord(item) is { } record)
                yield return record;
        }

        EventRecord? CreateRecord(UsbInterfaceNotification item)
        {
            var candidate = item.Arrived ? UsbConfigurationManager.Resolve(item.Path) : UsbConfigurationManager.Unknown(item.Path);
            var device = state.Apply(item.Path, item.Arrived, candidate);
            if (device is null)
                return null;

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["DeviceKey"] = device.Key,
                ["DeviceName"] = device.Name,
                ["InterfacePath"] = item.Path,
                ["IdentityEvidence"] = device.ConfirmedContainer ? "Device container" : "Individual USB interface"
            };
            return new EventRecord(ChannelName, ProviderName, item.Arrived ? 1 : 2, 0,
                ++sequence, item.Time, fields, Generation: generation);
        }
    }
}

internal readonly record struct UsbInterfaceNotification(string Path, bool Arrived, DateTimeOffset Time);

internal static class UsbConfigurationManager
{
    private const uint Success = 0;
    private const uint BufferSmall = 0x1a;
    private const uint GuidProperty = 0x0d;
    private const uint StringProperty = 0x12;
    private const int InterfacePathOffset = 24;
    private const int MaxInterfacePathCharacters = 2048;
    private const uint MaxInterfaceListCharacters = 512 * 1024;
    private static readonly Guid UsbInterface = new("A5DCBF10-6530-11D2-901F-00C04FB951ED");
    private static readonly Guid SystemContainer = new("00000000-0000-0000-FFFF-FFFFFFFFFFFF");
    private static readonly DevicePropertyKey DeviceInstance = new(new Guid("78C34FC8-104A-4ACA-9EA4-524D52996E57"), 256);
    private static readonly DevicePropertyKey DeviceContainer = new(new Guid("8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C"), 2);
    private static readonly DevicePropertyKey BusDescription = new(new Guid("540B947E-8B40-45BC-A8A2-6A0B894CBDA2"), 4);
    private static readonly DevicePropertyKey FriendlyName = new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 14);
    private static readonly DevicePropertyKey DeviceDescription = new(new Guid("A45C254E-DF1C-4EFD-8020-67D146A850E0"), 2);

    internal static IDisposable Open(ChannelWriter<UsbInterfaceNotification> notifications)
    {
        var callback = new NotificationCallback((_, _, action, eventData, byteCount) =>
        {
            if (action > 1 || eventData == 0 || byteCount <= InterfacePathOffset)
                return Success;

            var length = (int)Math.Min((byteCount - InterfacePathOffset) / sizeof(char), MaxInterfacePathCharacters);
            var path = Marshal.PtrToStringUni(eventData + InterfacePathOffset, length);
            var terminator = path?.IndexOf('\0') ?? -1;
            if (terminator > 0 &&
                !notifications.TryWrite(new UsbInterfaceNotification(path![..terminator], action == 0, DateTimeOffset.UtcNow)))
            {
                notifications.TryComplete(new InvalidOperationException(
                    "USB observation could not keep up with device changes. Restart observation to continue."));
            }

            return Success;
        });
        var filter = new NotificationFilter { Size = (uint)Marshal.SizeOf<NotificationFilter>(), ClassGuid = UsbInterface };
        var status = CM_Register_Notification(ref filter, 0, callback, out var handle);
        if (status != Success)
            throw new InvalidOperationException($"Windows could not start USB observation (Configuration Manager 0x{status:X}).");

        return new Registration(handle, callback);
    }

    internal static string[] GetPresentInterfaces()
    {
        var usbInterface = UsbInterface;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var status = CM_Get_Device_Interface_List_SizeW(out var size, ref usbInterface, null, 0);
            if (status != Success || size > MaxInterfaceListCharacters)
                throw new InvalidOperationException("Windows could not establish the initial USB interface list.");
            if (size <= 1)
                return [];

            var buffer = new byte[size * sizeof(char)];
            status = CM_Get_Device_Interface_ListW(ref usbInterface, null, buffer, size, 0);
            if (status == Success)
                return Encoding.Unicode.GetString(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries);
            if (status != BufferSmall)
                break;
        }

        throw new InvalidOperationException("The initial USB interface list could not be read while devices were changing.");
    }

    internal static UsbDeviceIdentity Resolve(string path)
    {
        var instanceKey = DeviceInstance;
        var bytes = new byte[4096];
        uint size = (uint)bytes.Length;
        var status = CM_Get_Device_Interface_PropertyW(path, ref instanceKey, out var type, bytes, ref size, 0);
        var instance = ReadString(status, type, size, bytes);
        if (instance is null || CM_Locate_DevNodeW(out var device, instance, 0) != Success)
            return Unknown(path);

        var name = GetString(device, BusDescription, bytes) ?? GetString(device, FriendlyName, bytes) ??
            GetString(device, DeviceDescription, bytes) ?? "Unknown USB device";
        var containerKey = DeviceContainer;
        size = (uint)bytes.Length;
        status = CM_Get_DevNode_PropertyW(device, ref containerKey, out type, bytes, ref size, 0);
        if (status == Success && type == GuidProperty && size == 16)
        {
            var container = new Guid(bytes.AsSpan(0, 16));
            if (container != Guid.Empty && container != SystemContainer)
                return new UsbDeviceIdentity($"usb-container:{container:N}", name, true);
        }

        return Unknown(path) with { Name = name };
    }

    internal static UsbDeviceIdentity Unknown(string path)
    {
        var hash = SHA256.HashData(Encoding.Unicode.GetBytes(path.ToUpperInvariant()));
        return new UsbDeviceIdentity($"usb-interface:{Convert.ToHexString(hash)}", "Unknown USB device", false);
    }

    private static string? GetString(uint device, DevicePropertyKey key, byte[] bytes)
    {
        var size = (uint)bytes.Length;
        var status = CM_Get_DevNode_PropertyW(device, ref key, out var type, bytes, ref size, 0);
        return ReadString(status, type, size, bytes);
    }

    private static string? ReadString(uint status, uint type, uint size, byte[] bytes)
    {
        if (status != Success || type != StringProperty || size == 0 || size > bytes.Length || size % sizeof(char) != 0)
            return null;

        var value = Encoding.Unicode.GetString(bytes, 0, (int)size).TrimEnd('\0').Trim();
        return value.Length > 0 ? value : null;
    }

    [StructLayout(LayoutKind.Explicit, Size = 416)]
    private struct NotificationFilter
    {
        [FieldOffset(0)] internal uint Size;
        [FieldOffset(16)] internal Guid ClassGuid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DevicePropertyKey(Guid category, uint id)
    {
        internal Guid Category = category;
        internal uint Id = id;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint NotificationCallback(nint handle, nint context, uint action, nint data, uint size);

    private sealed class Registration(nint handle, NotificationCallback callback) : IDisposable
    {
        public void Dispose()
        {
            CM_Unregister_Notification(handle);
            GC.KeepAlive(callback);
        }
    }

    [DllImport("cfgmgr32.dll", ExactSpelling = true)]
    private static extern uint CM_Register_Notification(ref NotificationFilter filter, nint context,
        NotificationCallback callback, out nint handle);

    [DllImport("cfgmgr32.dll", ExactSpelling = true)]
    private static extern uint CM_Unregister_Notification(nint handle);

    [DllImport("cfgmgr32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_Interface_List_SizeW(out uint size, ref Guid classGuid, string? instance, uint flags);

    [DllImport("cfgmgr32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_Interface_ListW(ref Guid classGuid, string? instance, [Out] byte[] buffer,
        uint characters, uint flags);

    [DllImport("cfgmgr32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_Interface_PropertyW(string path, ref DevicePropertyKey key, out uint type,
        [Out] byte[] buffer, ref uint size, uint flags);

    [DllImport("cfgmgr32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNodeW(out uint device, string instance, uint flags);

    [DllImport("cfgmgr32.dll", ExactSpelling = true)]
    private static extern uint CM_Get_DevNode_PropertyW(uint device, ref DevicePropertyKey key, out uint type,
        [Out] byte[] buffer, ref uint size, uint flags);
}
