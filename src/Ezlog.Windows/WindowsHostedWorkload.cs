using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security;
using Ezlog.Core;
using Microsoft.CSharp.RuntimeBinder;
using Microsoft.Win32;
using EventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

internal sealed class WindowsHostedWorkload
{
    private const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";
    private static readonly TimeSpan ProcessMatchTolerance = TimeSpan.FromSeconds(1);
    private readonly Dictionary<(uint Pid, DateTimeOffset Start, string Path), HostedWorkload> cache = [];

    internal EventRecord Enrich(EventRecord record, CancellationToken token)
    {
        if (record.Channel != "Application" || record.Version != 0 ||
            (record.Provider, record.Id) is not (("Application Error", 1000) or ("Application Hang", 1002)))
            return record;
        var path = Field(record, "AppPath", "ExeFileName");
        var executable = Basename(path ?? Field(record, "AppName"));
        if (executable is null || ProcessHost.DisplayName(executable) is null)
            return record;

        if (Field(record, "CommandLine") is { } recordedCommand && Parse(executable, recordedCommand, "The application event captured the command line.") is { } direct)
            return record with { HostedWorkload = direct };
        if (!TryNumber(Field(record, "ProcessId"), out var pid) || pid is 0 or > int.MaxValue ||
            !TryNumber(Field(record, "ProcessCreationTime", "AppStartTime", "StartTime"), out var fileTime) ||
            fileTime is 0 || fileTime > (ulong)DateTimeOffset.MaxValue.ToFileTime())
            return record with { HostedWorkload = Unknown("The application event lacks the process ID or start time needed to match a launch safely.") };

        var start = DateTimeOffset.FromFileTime((long)fileTime).ToUniversalTime();
        if (start > record.Timestamp || start.Year < 2000)
            return record;
        var key = ((uint)pid, start, (path ?? executable).ToUpperInvariant());
        if (cache.TryGetValue(key, out var saved))
            return record with { HostedWorkload = saved };

        token.ThrowIfCancellationRequested();
        var command = ReadLive(executable, (int)pid, start, token) ?? ReadLaunch(path, (uint)pid, start, token);
        var workload = command is { } found
            ? Parse(executable, found.Command, found.Source) ?? Unknown(found.Source + " The command did not identify a supported entry point.")
            : Unknown("No matching launch command was available from process creation logs or the live process.");
        if (cache.Count >= 128)
            cache.Clear();
        cache.Add(key, workload);
        return record with { HostedWorkload = workload };
    }

    private static HostedWorkload Unknown(string evidence) => new("Unknown workload", null, null, evidence);

    private static (string Command, string Source)? ReadLaunch(string? path, uint pid, DateTimeOffset start, CancellationToken token)
    {
        if (path is null)
            return null;

        var sysmon = ReadLaunchLog(SysmonChannel, "Microsoft-Windows-Sysmon", 1, "ProcessId",
            pid.ToString(CultureInfo.InvariantCulture), "Image", path, start, token);
        if (sysmon is not null)
            return (sysmon, "A Sysmon process creation record matched the process ID, start time and executable path.");
        var security = ReadLaunchLog("Security", "Microsoft-Windows-Security-Auditing", 4688, "NewProcessId",
            $"0x{pid:x}", "NewProcessName", path, start, token);
        return security is null ? null : (security,
            "A Windows Security process creation record matched the process ID, start time and executable path.");
    }

    private static string? ReadLaunchLog(string channel, string provider, int eventId, string pidField,
        string pid, string pathField, string path, DateTimeOffset start, CancellationToken token)
    {
        var selector = FormattableString.Invariant(
            $"*[System[Provider[@Name='{provider}'] and EventID={eventId} and TimeCreated[@SystemTime >= '{start.UtcDateTime.AddSeconds(-1):yyyy-MM-ddTHH:mm:ss.fffffffZ}' and @SystemTime <= '{start.UtcDateTime.AddSeconds(5):yyyy-MM-ddTHH:mm:ss.fffffffZ}']] and EventData[Data[@Name='{pidField}']='{pid}']]");
        try
        {
            using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, selector));
            string? found = null;
            for (var index = 0; index < 8; index++)
            {
                token.ThrowIfCancellationRequested();
                using var item = reader.ReadEvent(TimeSpan.FromMilliseconds(500));
                if (item is null)
                    return found;
                var (time, fields) = WindowsEventProjection.Decode(item.ToXml());
                if (channel == SysmonChannel && DateTimeOffset.TryParse(fields.GetValueOrDefault("UtcTime"),
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var sysmonStart))
                    time = sysmonStart;
                if (time is not { } observed || (observed - start).Duration() > ProcessMatchTolerance ||
                    !string.Equals(fields.GetValueOrDefault(pathField), path, StringComparison.OrdinalIgnoreCase) ||
                    fields.GetValueOrDefault("CommandLine") is not { Length: > 0 and <= 32768 } command)
                    continue;
                if (found is not null && !string.Equals(found, command, StringComparison.Ordinal))
                    return null;
                found = command;
            }
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or TimeoutException or SecurityException)
        {
            // These logs can be disabled or require a different Windows token.
        }
        return null;
    }

    private static (string Command, string Source)? ReadLive(string executable, int pid, DateTimeOffset start, CancellationToken token)
    {
        object? locator = null;
        object? service = null;
        object? row = null;
        object? properties = null;
        object? property = null;
        try
        {
            using var process = Process.GetProcessById(pid);
            if (process.HasExited || process.StartTime.ToUniversalTime() != start.UtcDateTime ||
                !string.Equals(process.ProcessName + ".exe", executable, StringComparison.OrdinalIgnoreCase))
                return null;
            if (Type.GetTypeFromProgID("WbemScripting.SWbemLocator") is not { } type ||
                Activator.CreateInstance(type) is not { } instance)
                return null;
            locator = instance;
            service = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            token.ThrowIfCancellationRequested();
            row = ((dynamic)service).Get(FormattableString.Invariant($"Win32_Process.Handle=\"{pid}\""), 0);
            properties = ((dynamic)row).Properties_;
            property = ((dynamic)properties).Item("CommandLine", 0);
            if (((dynamic)property).Value is string command && !process.HasExited)
                return (command, "Read the command line from the live process with the same process ID, start time and executable.");
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or Win32Exception or
            COMException or RuntimeBinderException or UnauthorizedAccessException)
        {
            // The process may have exited or may be protected.
        }
        finally
        {
            Release(property);
            Release(properties);
            Release(row);
            Release(service);
            Release(locator);
        }
        return null;
    }

    private static HostedWorkload? Parse(string executable, string command, string source)
    {
        if (command.Length is 0 or > 32768 || command.Contains('\0'))
            return null;
        var argv = CommandLineToArgv(command.TrimStart(), out var count);
        if (argv == IntPtr.Zero)
            return null;
        try
        {
            if (count < 2)
                return null;
            var executableArgument = Basename(Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv)));
            if (!string.Equals(executableArgument, executable, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(executableArgument + ".exe", executable, StringComparison.OrdinalIgnoreCase))
                return null;
            var arguments = new string[count - 1];
            for (var index = 1; index < count; index++)
                arguments[index - 1] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, index * IntPtr.Size)) ?? "";
            var workload = ProcessHost.Resolve(executable, arguments, source);
            if (workload?.ComAppId is not { } id)
                return workload;
            var registration = ReadRegistration(id);
            return registration is null
                ? workload with { Evidence = source + " The command identifies the COM application ID; no unambiguous registered name was available." }
                : workload with { Name = registration, Evidence = source + " The COM application ID matched this registered name." };
        }
        finally
        {
            LocalFree(argv);
        }
    }

    private static string? ReadRegistration(Guid id)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var classes = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, view);
                using var key = classes.OpenSubKey($@"AppID\{id:B}");
                if (key?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string name &&
                    name.Trim() is { Length: > 0 and <= 100 } label &&
                    label.All(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format) &&
                    label.IndexOfAny(['\\', '/', ':', '%', '@']) < 0 && !Guid.TryParse(label, out _))
                    names.Add(label);
            }
            catch (Exception error) when (error is SecurityException or UnauthorizedAccessException or IOException)
            {
                // A registration can be absent or protected.
            }
        }
        return names.Count == 1 ? names.Single() : null;
    }

    private static string? Field(EventRecord record, params string[] names) =>
        names.Select(name => record.Fields.GetValueOrDefault(name)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value))?.Trim();

    private static string? Basename(string? path) => path?.Split('\\', '/')[^1];

    private static bool TryNumber(string? value, out ulong number) =>
        value?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true
            ? ulong.TryParse(value.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out number)
            : ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out number);

    private static void Release(object? instance)
    {
        if (instance is not null && Marshal.IsComObject(instance))
            Marshal.ReleaseComObject(instance);
    }

    [DllImport("shell32.dll", EntryPoint = "CommandLineToArgvW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr CommandLineToArgv(string commandLine, out int argumentCount);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
