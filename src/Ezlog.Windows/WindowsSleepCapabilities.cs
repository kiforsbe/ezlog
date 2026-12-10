using System.Runtime.InteropServices;
using CoreEventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

internal sealed class WindowsSleepCapabilities
{
    private readonly string snapshot;

    private WindowsSleepCapabilities(string snapshot)
    {
        this.snapshot = snapshot;
    }

    internal static WindowsSleepCapabilities Capture()
    {
        if (!GetPwrCapabilities(out var power))
            return new("Windows did not provide the current sleep capabilities.");

        var supported = new List<string>();
        if (power.ModernStandby != 0)
            supported.Add("Modern Standby (S0 low-power idle)");
        if (power.SystemS1 != 0)
            supported.Add("S1 sleep");
        if (power.SystemS2 != 0)
            supported.Add("S2 sleep");
        if (power.SystemS3 != 0)
            supported.Add("S3 sleep");
        if (power.SystemS4 != 0 && power.HibernateFilePresent != 0)
            supported.Add("hibernation");
        var summary = supported.Count == 0 ? "No supported sleep state reported" : string.Join(", ", supported);
        if (power.ModernStandby == 0)
            summary += ". Modern Standby SleepStudy does not apply to the current configuration";
        return new(summary.TrimEnd('.') + ".");
    }

    internal CoreEventRecord Enrich(CoreEventRecord record)
    {
        if (!record.Channel.Equals("System", StringComparison.OrdinalIgnoreCase) ||
            !(record.Provider.Equals("Microsoft-Windows-Kernel-Power", StringComparison.OrdinalIgnoreCase) &&
                record.Id is 42 or 107 or 506 or 507 ||
              record.Provider.Equals("Microsoft-Windows-Power-Troubleshooter", StringComparison.OrdinalIgnoreCase) &&
                record.Id == 1))
            return record;

        var fields = new Dictionary<string, string>(record.Fields, StringComparer.OrdinalIgnoreCase)
        {
            ["EzlogCurrentSleepCapabilities"] = snapshot
        };
        return record with { Fields = fields };
    }

    // The Windows 10+ SYSTEM_POWER_CAPABILITIES layout is 76 bytes on all supported architectures.
    // The byte offsets follow winnt.h, where BOOLEAN and BYTE have the same size.
    [StructLayout(LayoutKind.Explicit, Size = 76)]
    private struct NativeCapabilities
    {
        [FieldOffset(3)] internal byte SystemS1;
        [FieldOffset(4)] internal byte SystemS2;
        [FieldOffset(5)] internal byte SystemS3;
        [FieldOffset(6)] internal byte SystemS4;
        [FieldOffset(8)] internal byte HibernateFilePresent;
        [FieldOffset(20)] internal byte ModernStandby;
    }

    [DllImport("powrprof.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool GetPwrCapabilities(out NativeCapabilities capabilities);
}
