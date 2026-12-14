using System.Runtime.InteropServices;
using System.Globalization;
using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed class WindowsWerEvidence
{
    private const int ReportLimitPerStore = 256;
    private const int FilenameCharacterLimit = 32_768;
    private const int InsufficientBuffer = unchecked((int)0x8007007A);
    private Dictionary<(Guid Id, string Type), WerReportEvidence> matches = [];
    private readonly Dictionary<(Guid Id, string Path), (WerReportEvidence? Evidence, bool Denied)> storedReports = [];
    private DateTimeOffset expires;

    internal EventRecord Enrich(EventRecord record, CancellationToken cancellationToken)
    {
        if (record is not { Channel: "Application", Provider: "Windows Error Reporting", Id: 1001, Version: 0 } ||
            !record.Fields.TryGetValue("ReportId", out var value) || !Guid.TryParse(value, out var id) || id == Guid.Empty ||
            !record.Fields.TryGetValue("EventName", out var type))
            return record;

        if (DateTimeOffset.UtcNow >= expires)
        {
            matches = ReadStores(cancellationToken);
            storedReports.Clear();
            expires = DateTimeOffset.UtcNow.AddSeconds(30);
        }

        if (matches.TryGetValue((id, type.ToUpperInvariant()), out var evidence) && evidence.Created <= record.Timestamp)
            record = record with { WerEvidence = evidence };

        if (!type.Equals("AppTermFailureEvent", StringComparison.OrdinalIgnoreCase) || record.WerEvidence?.Application is not null ||
            !record.Fields.TryGetValue("StorePath", out var path))
            return record;

        if (!storedReports.TryGetValue((id, path), out var stored))
            storedReports[(id, path)] = stored = ReadStoredReport(path, id, type, cancellationToken);
        return record with
        {
            WerEvidence = stored.Evidence is { } exact && exact.Created <= record.Timestamp ? exact : record.WerEvidence,
            WerReportAccessDenied = stored.Denied
        };
    }

    private static (WerReportEvidence? Evidence, bool Denied) ReadStoredReport(string path, Guid reportId, string type,
        CancellationToken token)
    {
        const int reportLimit = 128 * 1024;
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            path = path[4..];
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft", "Windows", "WER");
        var store = new[] { Path.Combine(root, "ReportQueue"), Path.Combine(root, "ReportArchive") }
            .FirstOrDefault(candidate => path.StartsWith(candidate + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
        if (store is null)
            return default;

        var folderName = path[(store.Length + 1)..];
        if (folderName.Length is 0 or > 255 || !folderName.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-'))
            return default;
        var folder = Path.Combine(store, folderName);
        var file = Path.Combine(folder, "Report.wer");
        try
        {
            foreach (var item in new[] { root, store, folder, file })
                if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                    return default;
            using var stream = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (stream.Length > reportLimit)
                return default;
            using var reader = new StreamReader(stream);
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            while (reader.ReadLine() is { } line)
            {
                token.ThrowIfCancellationRequested();
                var separator = line.IndexOf('=');
                if (separator > 0 && line[..separator] is var key &&
                    key is "ReportIdentifier" or "EventType" or "EventTime" or "AppPath" or "AppName" &&
                    !fields.TryAdd(key, line[(separator + 1)..]))
                    return default;
            }
            if (!Guid.TryParse(fields.GetValueOrDefault("ReportIdentifier"), out var id) || id != reportId ||
                !type.Equals(fields.GetValueOrDefault("EventType"), StringComparison.OrdinalIgnoreCase) ||
                !long.TryParse(fields.GetValueOrDefault("EventTime"), NumberStyles.None, CultureInfo.InvariantCulture, out var time) ||
                time <= 0 || time > DateTimeOffset.MaxValue.ToFileTime())
                return default;

            var name = fields.GetValueOrDefault("AppPath")?.Split('\\', '/').LastOrDefault();
            if (string.IsNullOrWhiteSpace(name))
                name = fields.GetValueOrDefault("AppName");
            return (new(reportId, type, DateTimeOffset.FromFileTime(time).ToUniversalTime(),
                string.IsNullOrWhiteSpace(name) ? null : name, false), false);
        }
        catch (UnauthorizedAccessException)
        {
            return (null, true);
        }
        catch (IOException)
        {
            return default;
        }
    }

    private static Dictionary<(Guid, string), WerReportEvidence> ReadStores(CancellationToken cancellationToken)
    {
        var result = new Dictionary<(Guid, string), WerReportEvidence>();
        var ambiguous = new HashSet<(Guid, string)>();
        foreach (var store in Enum.GetValues<ReportStore>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (WerStoreOpen(store, out var handle) != 0 || handle == IntPtr.Zero)
                continue;

            try
            {
                for (var index = 0; index < ReportLimitPerStore; index++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var status = index == 0 ? WerStoreGetFirstReportKey(handle, out var key) : WerStoreGetNextReportKey(handle, out key);
                    if (status != 0 || key == IntPtr.Zero)
                        break;

                    try
                    {
                        if (ReadMetadata(handle, key) is { } report)
                        {
                            var identity = (report.ReportId, report.EventName.ToUpperInvariant());
                            if (!result.TryAdd(identity, report) && result[identity] != report)
                                ambiguous.Add(identity);
                        }
                    }
                    finally
                    {
                        WerFreeString(key);
                    }
                }
            }
            finally
            {
                WerStoreClose(handle);
            }
        }

        foreach (var identity in ambiguous)
            result.Remove(identity);
        return result;
    }

    private static WerReportEvidence? ReadMetadata(IntPtr handle, IntPtr key)
    {
        var metadata = new NativeMetadata();
        var status = WerStoreQueryReportMetadataV3(handle, key, ref metadata);
        var buffer = IntPtr.Zero;
        try
        {
            if (status is (InsufficientBuffer or 122) && metadata.FilenameLength is > 0 and <= FilenameCharacterLimit)
            {
                buffer = Marshal.AllocHGlobal(checked((int)metadata.FilenameLength * sizeof(char)));
                metadata.Filenames = buffer;
                status = WerStoreQueryReportMetadataV3(handle, key, ref metadata);
            }
            if (status != 0 || metadata.ReportId == Guid.Empty || string.IsNullOrWhiteSpace(metadata.Signature.EventName) ||
                metadata.CreationTime <= 0 || metadata.CreationTime > DateTimeOffset.MaxValue.ToFileTime())
                return null;

            var application = metadata.ApplicationPath?.Split('\\', '/').LastOrDefault();
            if (string.IsNullOrWhiteSpace(application))
                application = metadata.ApplicationName;

            var names = buffer != IntPtr.Zero && metadata.FilenameLength is > 0 and <= FilenameCharacterLimit
                ? Marshal.PtrToStringUni(buffer, (int)metadata.FilenameLength)
                : null;
            var hasDump = names?.Split('\0', StringSplitOptions.RemoveEmptyEntries)
                .Any(name => name.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase)) == true;
            return new(metadata.ReportId, metadata.Signature.EventName, DateTimeOffset.FromFileTime(metadata.CreationTime).ToUniversalTime(),
                string.IsNullOrWhiteSpace(application) ? null : application, hasDump);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
                Marshal.FreeHGlobal(buffer);
        }
    }

    private enum ReportStore
    {
        UserArchive, UserQueue, MachineArchive, MachineQueue
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeParameter
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Value;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeSignature
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 65)] public string EventName;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 10)] public NativeParameter[] Parameters;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeMetadata
    {
        public NativeSignature Signature;
        public Guid BucketId;
        public Guid ReportId;
        public long CreationTime;
        public ulong SizeInBytes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string CabId;
        public uint ReportStatus;
        public Guid ReportIntegratorId;
        public uint NumberOfFiles;
        public uint FilenameLength;
        public IntPtr Filenames;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string FriendlyEventName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string ApplicationName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string ApplicationPath;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 512)] public string Description;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string BucketIdString;
        public ulong LegacyBucketId;
    }

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern int WerStoreOpen(ReportStore store, out IntPtr handle);

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern void WerStoreClose(IntPtr handle);

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern int WerStoreGetFirstReportKey(IntPtr handle, out IntPtr key);

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern int WerStoreGetNextReportKey(IntPtr handle, out IntPtr key);

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern int WerStoreQueryReportMetadataV3(IntPtr handle, IntPtr key, ref NativeMetadata metadata);

    [DllImport("wer.dll", ExactSpelling = true)]
    private static extern void WerFreeString(IntPtr key);
}
