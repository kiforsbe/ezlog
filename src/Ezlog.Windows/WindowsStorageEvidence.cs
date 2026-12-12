using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed class WindowsStorageEvidence
{
    private const string Provider = "Microsoft-Windows-StorageSpaces-Driver";
    private static readonly TimeSpan SnapshotLifetime = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(4);
    private DateTimeOffset expires;
    private IReadOnlyDictionary<Guid, string> snapshots = new Dictionary<Guid, string>();

    // The local Storage Spaces provider's PhysicalDisk WMI key names its individual
    // drive in the final PD segment. Other providers and ID representations are skipped.
    private const string Query = """
        $ErrorActionPreference = 'Stop'
        $PSModuleAutoLoadingPreference = 'None'
        $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
        foreach ($module in 'Microsoft.PowerShell.Utility', 'CimCmdlets', 'Storage') {
            Import-Module -Name ([IO.Path]::Combine($env:PSModulePath, $module, "$module.psd1"))
        }
        $driveKeys = Get-PhysicalDisk | ForEach-Object {
            $match = [regex]::Match($_.ObjectId, '\\SPACES_PhysicalDisk\.ObjectId="\{[a-fA-F0-9-]{36}\}:PD:\{(?<drive>[a-fA-F0-9-]{36})\}"$')
            if ($match.Success) {
                [pscustomobject]@{ Drive = $match.Groups['drive'].Value.ToLowerInvariant(); Disk = $_ }
            }
        } | Group-Object -Property Drive | Where-Object Count -eq 1 | Select-Object -First 64
        $rows = foreach ($group in $driveKeys) {
            $entry = $group.Group[0]
            try {
                $counter = @(Get-StorageReliabilityCounter -PhysicalDisk $entry.Disk)
                if ($counter.Count -eq 1) {
                    [pscustomobject]@{
                        Drive = $entry.Drive
                        Temperature = $counter[0].Temperature
                        ReadErrorsUncorrected = $counter[0].ReadErrorsUncorrected
                        WriteErrorsUncorrected = $counter[0].WriteErrorsUncorrected
                        Wear = $counter[0].Wear
                        PowerOnHours = $counter[0].PowerOnHours
                    }
                }
            }
            catch { }
        }
        ConvertTo-Json -Compress -InputObject @($rows)
        """;

    internal EventRecord Enrich(EventRecord record, CancellationToken cancellationToken)
    {
        if (record.Id != 207 || record.Version != 0 ||
            !record.Provider.Equals(Provider, StringComparison.OrdinalIgnoreCase) ||
            !record.Channel.Equals($"{Provider}/Operational", StringComparison.OrdinalIgnoreCase) ||
            !record.Fields.TryGetValue("DriveId", out var value) || !Guid.TryParse(value, out var drive) || drive == Guid.Empty)
            return record;

        var now = DateTimeOffset.UtcNow;
        if (now >= expires)
        {
            snapshots = Capture(cancellationToken);
            expires = DateTimeOffset.UtcNow + SnapshotLifetime;
        }

        var fields = new Dictionary<string, string>(record.Fields, StringComparer.OrdinalIgnoreCase)
        {
            ["EzlogStorageReliabilitySnapshot"] = snapshots.TryGetValue(drive, out var snapshot) ? snapshot
                : "Windows did not provide reliability counters for this exact drive."
        };
        return record with { Fields = fields };
    }

    private static IReadOnlyDictionary<Guid, string> Capture(CancellationToken cancellationToken)
    {
        var snapshots = new Dictionary<Guid, string>();
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Query })
            start.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = start };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(QueryTimeout);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!process.Start())
                return snapshots;

            var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var errors = process.StandardError.ReadToEndAsync(deadline.Token);
            var completion = process.WaitForExitAsync(deadline.Token);
            Task.WhenAll(output, errors, completion).GetAwaiter().GetResult();
            if (process.ExitCode == 0)
                ReadCounters(output.Result, snapshots);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            StopProbe(process);
        }
        catch (OperationCanceledException)
        {
            StopProbe(process);
            throw;
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or IOException or JsonException)
        {
            StopProbe(process);
        }
        return snapshots;
    }

    private static void StopProbe(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill();
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException)
        {
            // The subprocess can exit between HasExited and Kill.
        }
    }

    private static void ReadCounters(string output, Dictionary<Guid, string> snapshots)
    {
        using var document = JsonDocument.Parse(output);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            return;

        var measuredAt = DateTimeOffset.Now.ToString("g", CultureInfo.CurrentCulture);
        foreach (var row in document.RootElement.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("Drive", out var id) ||
                id.ValueKind != JsonValueKind.String || !Guid.TryParse(id.GetString(), out var drive) || drive == Guid.Empty)
                continue;

            var details = new List<string>();
            Add("Temperature", "Temperature", " °C");
            Add("ReadErrorsUncorrected", "Read errors (uncorrected)");
            Add("WriteErrorsUncorrected", "Write errors (uncorrected)");
            Add("Wear", "Wear", "%");
            Add("PowerOnHours", "Powered-on hours");
            if (details.Count != 0)
                snapshots.TryAdd(drive, $"{string.Join(", ", details)}. Checked {measuredAt}.");

            void Add(string name, string label, string unit = "")
            {
                if (row.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number &&
                    value.TryGetUInt64(out var number))
                    details.Add($"{label} {number:N0}{unit}");
            }
        }
    }
}
