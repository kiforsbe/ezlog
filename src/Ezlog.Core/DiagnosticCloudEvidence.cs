using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

public sealed partial class DiagnosticCloudEvidence
{
    public const int MaximumUtf8Bytes = 64 * 1024;
    private const int OccurrenceLimit = 48;
    private const int ContextLimit = 20;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private DiagnosticCloudEvidence(string json, IReadOnlySet<string> references, int omittedRecords, int includedOccurrences)
    {
        Json = json;
        References = references;
        OmittedRecordCount = omittedRecords;
        IncludedOccurrenceCount = includedOccurrences;
    }

    public string Json { get; }
    public IReadOnlySet<string> References { get; }
    public int IncludedRecordCount => References.Count;
    public int OmittedRecordCount { get; }
    public int IncludedOccurrenceCount { get; }

    public static DiagnosticCloudEvidence Create(DiagnosticBundle bundle)
    {
        var aliases = new Aliases();
        var occurrences = Spread(bundle.Selected, OccurrenceLimit).ToArray();
        var context = Spread(bundle.Context, ContextLimit).ToArray();
        var findings = bundle.Findings.Take(16).ToArray();
        var records = bundle.Records.ToDictionary(item => item.Record.Key, StringComparer.Ordinal);
        var incidents = bundle.Selected.Concat(bundle.Context).ToDictionary(item => item.Key, StringComparer.Ordinal);
        var primary = occurrences.SelectMany(item => item.Records.Take(1));
        var explicitEvidence = findings.SelectMany(item => Spread(item.EvidenceRecords ?? [], 8));
        var captureEvidence = occurrences.SelectMany(item => item.Records.Take(4)).SelectMany(record =>
            Spread(record.GraphicsEvidence?.Records ?? [], 12));
        var related = findings.SelectMany(item => item.ContextKeys).Where(incidents.ContainsKey)
            .SelectMany(key => incidents[key].Records.Take(3));
        var inspected = bundle.Inspections.SelectMany(inspection => Spread(inspection.Records, 8))
            .DistinctBy(record => record.Key).ToArray();
        var candidates = primary.Concat(Spread(inspected, 48)).Concat(explicitEvidence).Concat(captureEvidence).Concat(related)
            .Concat(occurrences.SelectMany(item => Spread(item.Records, 5)))
            .Concat(context.SelectMany(item => Spread(item.Records, 4)))
            .DistinctBy(record => record.Key).Where(record => records.ContainsKey(record.Key))
            .Take(210).Select(record => Project(records[record.Key], aliases)).ToArray();

        var range = new { Start = bundle.Range.Start.UtcDateTime, End = bundle.Range.End.UtcDateTime };
        var loadedRange = bundle.LoadedRange is { } loaded
            ? new { Start = loaded.Start.UtcDateTime, End = loaded.End.UtcDateTime } : null;
        var coverage = bundle.Coverage.GroupBy(source => ByName(Channels, source.Channel), StringComparer.Ordinal)
            .Select(group => group.First()).Select(source => new
            {
                Source = ByName(Channels, source.Channel) ?? "Other monitored source",
                OldestAvailable = source.OldestAvailable?.UtcDateTime,
                Status = CoverageStatus(source.Limitation)
            }).ToArray();
        var system = ProjectSystem(bundle.SystemContext);
        var series = ProjectSeries(bundle, incidents);
        var sampleCount = candidates.Length;
        while (true)
        {
            var sample = candidates.AsSpan(0, sampleCount).ToArray();
            var references = sample.Select(item => item.Reference).ToFrozenSet(StringComparer.Ordinal);
            string[] References(IEnumerable<EventRecord> entries, int limit) => entries.Select(DiagnosticBundle.ReferenceTo)
                .Where(references.Contains).Distinct().Take(limit).ToArray();

            object Occurrence(Incident incident) => new
            {
                Timestamp = incident.Timestamp.UtcDateTime,
                Symptom = Symptom(incident),
                Entity = aliases.Get("entity", incident.EntityKey),
                Evidence = References(incident.Records, 5),
                RecordsInOccurrence = incident.Records.Count
            };

            var body = JsonSerializer.SerializeToUtf8Bytes(new
            {
                FormatVersion = 1,
                CollectedAt = bundle.CollectedAt.UtcDateTime,
                Range = range,
                LoadedRange = loadedRange,
                bundle.CollectionLimits,
                SourceCoverage = coverage,
                SystemAtCollection = system,
                AutomaticInspections = bundle.Inspections.Select(item => new
                {
                    item.Title, item.Result, Evidence = References(item.Records, 16), MatchedRecords = item.Records.Count
                }),
                SelectedIncidentCount = bundle.Selected.Count,
                Occurrences = occurrences.Select(Occurrence),
                NotShownIndividually = bundle.Selected.Count - occurrences.Length,
                RelevantContextCount = bundle.Context.Count,
                Context = context.Select(Occurrence),
                Series = series,
                LocalFindings = findings.Select(finding => new
                {
                    Finding = FindingName(finding.Title),
                    Basis = finding.Basis.ToString(),
                    Role = finding.Role.ToString(),
                    Support = finding.Role == FindingRole.PossibleCause ? DiagnosticAssessment.SupportFor(finding).ToString() : null,
                    Area = finding.Area?.ToString(),
                    finding.AffectedCount,
                    Evidence = References((finding.EvidenceRecords ?? []).Concat(finding.IncidentKeys.Concat(finding.ContextKeys)
                        .Where(incidents.ContainsKey).SelectMany(key => incidents[key].Records)), 8)
                }),
                OmittedFindingCount = bundle.Findings.Count - findings.Length,
                Records = sample.Select(record => record.CaptureEvidence is null ? record : record with
                {
                    CaptureEvidence = record.CaptureEvidence.Where(references.Contains).ToArray()
                }),
                OmittedRecordCount = bundle.Records.Count - references.Count,
                Scope = "Timestamps are UTC. The series summarizes all selected occurrences. Individual evidence may be sampled. " +
                    "Nearby timing alone is a clue. Raw messages, personal identifiers and binary attachments are excluded. " +
                    "Aliases match within this request. A graphics capture time may precede the report time."
            }, JsonOptions);
            if (body.Length <= MaximumUtf8Bytes)
                return new DiagnosticCloudEvidence(Encoding.UTF8.GetString(body), references,
                    bundle.Records.Count - references.Count, occurrences.Length);

            if (sampleCount == 0)
                throw new InvalidOperationException("The diagnostic selection exceeds the available cloud evidence size.");
            sampleCount = Math.Max(0, sampleCount - Math.Max(1, sampleCount / 8));
        }
    }

    private static CloudRecord Project(DiagnosticRecord item, Aliases aliases)
    {
        var record = item.Record;
        var channel = ByName(Channels, record.Channel);
        var provider = channel is null ? null : ByName(Providers, record.Provider);
        var facts = new Dictionary<string, object>(StringComparer.Ordinal);
        void Fact(string name, object? value)
        {
            if (value is not null)
                facts.Add(name, value);
        }

        string? Read(params string[] names) => EventCatalog.Field(record, names);
        void Codes(params string[] names)
        {
            foreach (var name in names)
                Fact(name, ErrorCode(Read(name)));
        }

        void Counters(params string[] names)
        {
            foreach (var name in names)
                if (ulong.TryParse(Read(name), NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                    Fact(name, value);
        }

        var interpretation = provider is null ? null : EventCatalog.Interpret(record);
        string[]? captureEvidence = null;
        if (EventCatalog.IsApplicationReport(record))
        {
            var reportType = ByName(ReportTypes, Read("EventName"));
            Fact("reportType", reportType);
            if (reportType == "LiveKernelEvent")
            {
                Fact("diagnosticCode", ErrorCode(Read("P1")));
                Fact("reasonParameter", ErrorCode(Read("P2")));
                if (record.GraphicsEvidence is { } graphics)
                {
                    Fact("approximateCaptureTime", graphics.CaptureHint.UtcDateTime);
                    Fact("captureEvidenceRecords", graphics.Records.Count);
                    Fact("captureEvidenceStatus", CoverageStatus(graphics.Limitation));
                    captureEvidence = Spread(graphics.Records, 12).Select(DiagnosticBundle.ReferenceTo).ToArray();
                    Fact("debuggerImageFamily", graphics.Dump?.Image?.ToLowerInvariant() switch
                    {
                        "nvlddmkm.sys" => "NVIDIA display driver",
                        "amdkmdag.sys" or "amdwddmg.sys" => "AMD display driver",
                        "igdkmd64.sys" or "igdkmdn64.sys" => "Intel display driver",
                        "dxgkrnl.sys" or "dxgmms2.sys" => "Windows DirectX graphics kernel",
                        null => null,
                        _ => "Other image (name redacted)"
                    });
                    Fact("debuggerProcess", aliases.Get("process", graphics.Dump?.Process));
                }
            }
            else if (reportType is "APPCRASH" or "StoreAgentInstallFailure1" or "CRASHPAD_LOG")
            {
                Fact("exceptionOrStatus", ErrorCode(Read(reportType == "APPCRASH" ? "P7" : reportType == "CRASHPAD_LOG" ? "P4" : "P2")));
                if (reportType == "APPCRASH")
                {
                    Fact("appVersion", VersionNumber(Read("P2")));
                    Fact("faultingModule", aliases.Get("module", Read("P4")));
                }
                if (reportType == "CRASHPAD_LOG" && EventCatalog.Equal(Read("P3")?.Split('|', 2)[0] ?? "", "OnLogonLaunchError"))
                    Fact("reportOperation", "Launch at sign-in");
            }
            if (record.WerEvidence is { } wer)
            {
                Fact("reportCreated", wer.Created.UtcDateTime);
                Fact("reportHasDumpReference", wer.HasDumpAttachment);
            }
            if (reportType == "AppTermFailureEvent")
            {
                Fact("affectedApp", aliases.Get("app", interpretation?.EntityName));
                Fact("savedReportAccess", record.WerReportAccessDenied ? "Access denied" : null);
            }
            if (reportType == "WindowsServicingFailureInfo")
            {
                if (Read("P2") is { } details && LeadingHResult().Match(details) is { Success: true } match)
                    Fact("servicingHResult", ErrorCode(match.Value));
                if (record.ServicingEvidence is { } servicing)
                {
                    Fact("cbsSession", aliases.Get("servicing-session", servicing.Session));
                    Fact("cbsErrorCode", ErrorCode(servicing.ErrorCode));
                    Fact("cbsTimestamp", servicing.Timestamp.UtcDateTime);
                    Fact("cbsExcerptCount", servicing.Excerpts.Count);
                }
            }
        }
        else if (channel == EventCatalog.AppxLog && provider == "Microsoft-Windows-AppXDeployment-Server" && record.Version == 0)
        {
            Codes("ErrorCode", "Error");
            Counters("DeploymentOperation", "ProcessCount");
            Fact("deploymentActivity", aliases.Get("deployment", Read("SystemActivityId")));
            Fact("package", aliases.Get("package", Read("ProcessingPackageFullName", "PackageFullName", "PackageMoniker")));
            Fact("requestingProcess", aliases.Get("process", Read("CallingProcess")));
            if (record.Id == 419)
                Fact("blockingApps", aliases.Get("package-list", Read("filename")));
            if (record.Id is 7017 or 7018)
            {
                Fact("blockedFile", aliases.Get("file", Read("FileName")));
                Fact("holdingProcess", aliases.Get("process", Read("ExecutableName", "ApplicationUserModelId")));
            }
            if (record.Id == 605 && Read("FailedDeploymentState") == "DynamicDependenciesInUse")
                Fact("failedDeploymentState", "Runtime dependency still in use");
            if (record.Id == 400)
                Fact("deploymentOutcome", "Package operation succeeded");
        }
        else if (EventCatalog.ApplicationKind(record) is "App crash" or "App hang")
        {
            Codes("ExceptionCode");
            Fact("appVersion", VersionNumber(Read("AppVersion")));
            Fact("moduleVersion", VersionNumber(Read("ModuleVersion")));
            Fact("faultingModule", aliases.Get("module", Read("ModuleName")));
            Fact("processHost", ProcessHost.DisplayName(Read("AppName")));
            if (record.HostedWorkload is { } workload)
            {
                Fact("workloadType", workload.Kind);
                Fact("hostedWorkload", aliases.Get("workload", workload.Name));
            }
        }
        else if (EventCatalog.ReadRuntimeFailure(record) is { } runtime)
        {
            Fact("runtimeVersion", VersionNumber(runtime.Version));
            Fact("runtimeHResult", ErrorCode(runtime.HResult));
            Fact("runtimeException", ByName(RuntimeExceptions, runtime.Exception));
        }
        else if (interpretation is { Category: not Categories.Other })
        {
            Codes("ErrorCode", "StatusCode", "Status", "Problem", "ProblemStatus", "ReasonCode");
            switch (interpretation.Category)
            {
                case Categories.Power:
                    Counters("BugcheckCode", "TargetState", "EffectiveState", "WakeFromState");
                    if (bool.TryParse(Read("LongPowerButtonPressDetected"), out var held))
                        Fact("longPowerButtonPressDetected", held);
                    break;
                case Categories.Network:
                    Codes("Dot11StatusCode", "CapabilityChangeReason");
                    Counters("Family", "PreviousCapability", "Capability");
                    break;
                case Categories.Memory:
                    Counters("SystemCommitCharge", "SystemCommitLimit", "NumPagesTested", "NumPagesUnTested", "NumBadPages");
                    break;
                case Categories.Hardware:
                    Codes("ClassCode", "PortType", "ValidBits");
                    break;
                case Categories.Printing:
                    Fact("spoolerError", EventCatalog.PrintProcessorError(record));
                    break;
                case Categories.Protection:
                    Codes("Error Code", "Action ID");
                    break;
            }
        }

        if (provider == "nvlddmkm" && channel == "System" && record.Id is 13 or 153)
        {
            var signal = IncidentAnalysis.DescribeGraphicsEvidence(record);
            if (signal is "NVIDIA driver recorded a graphics engine exception" or "NVIDIA driver logged an error")
                Fact("graphicsSignal", signal);
        }

        return new(item.Reference, record.Timestamp.UtcDateTime, channel, provider, record.Id, record.Version,
            interpretation?.Kind, facts, captureEvidence);
    }

    private static object? ProjectSeries(DiagnosticBundle bundle, IReadOnlyDictionary<string, Incident> incidents)
    {
        if (bundle.Statistics is not { } stats)
            return null;

        var bucketSize = Math.Max(TimeSpan.TicksPerMinute, (bundle.Range.End.UtcTicks - bundle.Range.Start.UtcTicks) / 24 + 1);
        var buckets = bundle.Selected.GroupBy(incident => Math.Clamp((incident.Timestamp.UtcTicks - bundle.Range.Start.UtcTicks) / bucketSize, 0, 23))
            .OrderBy(group => group.Key).Select(group => new
            {
                Start = new DateTime(Math.Min(bundle.Range.Start.UtcTicks + group.Key * bucketSize, DateTime.MaxValue.Ticks), DateTimeKind.Utc),
                Count = group.Count()
            }).ToArray();

        return new
        {
            stats.AffectedDays,
            First = stats.First?.UtcDateTime,
            Latest = stats.Latest?.UtcDateTime,
            BucketMinutes = bucketSize / (double)TimeSpan.TicksPerMinute,
            Buckets = buckets,
            RepeatedSignatures = stats.Signatures.Select(signature => signature.Count).OrderDescending().Take(12),
            Nearby = stats.Nearby.Take(12).Select(signal => new
            {
                Symptom = signal.Groups.SelectMany(group => group.Incidents).Select(Symptom).FirstOrDefault(),
                signal.Count, signal.Before, signal.After, signal.FullyCovered
            }),
            Comparison = stats.Comparison is { } comparison
                ? new { comparison.CurrentCount, comparison.PreviousCount, comparison.CurrentAffectedDays, comparison.PreviousAffectedDays }
                : null,
            Busiest = stats.Burst is { } burst ? new { Start = burst.First.UtcDateTime, End = burst.Last.UtcDateTime, burst.Count } : null,
            Recovery = new
            {
                Recorded = stats.Recovery.Completed.Count,
                Unresolved = stats.Recovery.Unknown,
                MedianSeconds = stats.Recovery.Median?.TotalSeconds,
                Cases = Spread(stats.Recovery.Completed, 12).Select(match => new
                {
                    Start = incidents.TryGetValue(match.StartKey, out var started) ? started.Timestamp.UtcDateTime : (DateTime?)null,
                    Outcome = incidents.TryGetValue(match.EndKey, out var ended) ? Symptom(ended) : null,
                    DurationSeconds = match.Duration.TotalSeconds
                })
            },
            Changes = Spread(stats.Changes, 12).Select(change => new
            {
                Timestamp = change.Timestamp.UtcDateTime,
                Before = change.BeforeKeys.Count,
                After = change.AfterKeys.Count,
                Change = incidents.TryGetValue(change.MarkerKey, out var marker) ? Symptom(marker) : null
            })
        };
    }

    // Kind is a fixed catalog label. The catalog Title and Description may contain arbitrary event data.
    private static string Symptom(Incident incident) => incident.Records.FirstOrDefault() is { } record &&
        ByName(Channels, record.Channel) is not null && ByName(Providers, record.Provider) is not null
            ? EventCatalog.Interpret(record).Kind : "Unclassified event";

    private static object ProjectSystem(IReadOnlyList<string> snapshots)
    {
        const string build = "Windows build at collection · ";
        const string display = "Graphics adapter at collection · ";
        return new
        {
            WindowsBuild = snapshots.Where(item => item.StartsWith(build, StringComparison.Ordinal))
                .Select(item => VersionNumber(item[build.Length..])).OfType<string>().FirstOrDefault(),
            DisplayDrivers = snapshots.Where(item => item.StartsWith(display, StringComparison.Ordinal)).Take(8).Select(item =>
            {
                var separator = item.LastIndexOf(" · driver ", StringComparison.Ordinal);
                return new
                {
                    Vendor = item.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) ? "NVIDIA"
                        : item.Contains("AMD", StringComparison.OrdinalIgnoreCase) ? "AMD"
                        : item.Contains("Intel", StringComparison.OrdinalIgnoreCase) ? "Intel" : "Other",
                    Version = separator < 0 ? null : VersionNumber(item[(separator + " · driver ".Length)..])
                };
            }).ToArray()
        };
    }

    private static string CoverageStatus(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "No recorded limitation";
        var reasons = new List<string>(4);
        if (value.Contains("denied access", StringComparison.OrdinalIgnoreCase))
            reasons.Add("access denied");
        if (value.Contains("disabled", StringComparison.OrdinalIgnoreCase))
            reasons.Add("source disabled");
        if (value.Contains("limit", StringComparison.OrdinalIgnoreCase))
            reasons.Add("collection limit reached");
        if (value.Contains("incomplete", StringComparison.OrdinalIgnoreCase) || value.Contains("missing", StringComparison.OrdinalIgnoreCase))
            reasons.Add("history incomplete");
        return reasons.Count > 0 ? string.Join(", ", reasons) : "Source availability limited";
    }

    private static string FindingName(string title) => title switch
    {
        "Possible failure in the NVIDIA graphics path" => "Graphics driver errors around original capture",
        "Possible display-driver timeout and reset" => "Separate display reset around original capture",
        "Possible internal graphics driver error" or "Internal graphics driver error" => "Internal DirectX driver error",
        "Possible problem with an app's graphics commands" => "Application graphics-command error",
        "Possible PCIe communication error at a display adapter" => "Corrected PCIe error at a graphics endpoint",
        "Possible graphics resume problem" => "Resume preceded the graphics issue",
        "Possible graphics interruption" => "Graphics interruption preceded app failure",
        "Possible system memory pressure" or "Windows recorded system commit pressure" => "Pressure on system committed memory",
        "Committed memory kept increasing" => "Increasing commit across the same process instance",
        "Required repair files were unavailable" => "Missing Windows repair content",
        EventCatalog.AppxInUseTitle => "App deployment blocked by a resource in use",
        "The storage device was unreachable" => "Storage path unreachable",
        "The storage operation timed out" => "Storage operation timed out",
        "Invalid memory access" or "A required file could not be found" or "A required folder could not be found"
            or "An updater could not find a file at sign-in" or "The app was denied access" or "The app could not allocate memory"
            or "The app ran out of stack space" or "An asynchronous Windows Runtime operation failed"
            or "A required Windows component was not registered" or "The drive reported a bad block"
            or "The same drive has had repeated I/O problems" or "Windows had lost access to this disk"
            or "Windows stopped with a system error" or "Windows recorded a power-button shutdown"
            or "Windows detected errors in tested memory" or "Crash-dump diagnostics were unavailable"
            or "Wi-Fi association failed" or "Wi-Fi security checks failed" or "Possible reconnect after waking"
            or "The configured DNS servers did not answer the lookup" or "Address assignment failed after a recent Wi-Fi association"
            or "Windows did not receive a network address" or "Possible driver-framework startup delay"
            or "The device started after a driver-framework startup delay" or "The same device later started"
            or "The same device still had a startup problem" or "Device went offline after its driver host failed"
            or "The print processor reported an error" or "The print filter pipeline stopped"
            or "App Control policy blocked the file" => title,
        _ when title.StartsWith("Recurring fault in ", StringComparison.Ordinal) => "Recurring fault at the same module and exception",
        _ when title.StartsWith("Possible fault involving ", StringComparison.Ordinal) => "Debugger identified the image where the fault surfaced",
        _ => "Local diagnostic finding"
    };

    private static IEnumerable<T> Spread<T>(IReadOnlyList<T> items, int maximum)
    {
        if (items.Count <= maximum)
            return items;

        return Enumerable.Range(0, maximum).Select(index => items[(int)((long)index * (items.Count - 1) / (maximum - 1))]);
    }

    private static string? ErrorCode(string? value)
    {
        if (value is null || !HexToken().IsMatch(value))
            return null;
        return value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? "0x" + value[2..].ToUpperInvariant() : value.ToUpperInvariant();
    }

    private static string? VersionNumber(string? value)
    {
        if (value is null || !NumericVersion().IsMatch(value))
            return null;
        if (value.Count(character => character == '.') == 3 && IPAddress.TryParse(value, out _))
            return null;
        return value;
    }

    private static string? ByName(string[] names, string? value) => names.FirstOrDefault(name =>
        string.Equals(name, value, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"\A(?:0[xX])?[0-9A-Fa-f]{1,8}\z", RegexOptions.CultureInvariant)]
    private static partial Regex HexToken();

    [GeneratedRegex(@"\A0[xX][0-9A-Fa-f]{8}\b", RegexOptions.CultureInvariant)]
    private static partial Regex LeadingHResult();

    [GeneratedRegex(@"\A[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}\z", RegexOptions.CultureInvariant)]
    private static partial Regex NumericVersion();

    private static readonly string[] Channels =
    [
        "Application", "System", "ezlog/Device", "Microsoft-Windows-WLAN-AutoConfig/Operational",
        "Microsoft-Windows-NetworkProfile/Operational", "Microsoft-Windows-Dhcp-Client/Admin", "Microsoft-Windows-NCSI/Operational",
        "Microsoft-Windows-WindowsUpdateClient/Operational", "Microsoft-Windows-AppXDeploymentServer/Operational",
        "Microsoft-Windows-Kernel-PnP/Configuration", "Microsoft-Windows-DeviceSetupManager/Admin",
        "Microsoft-Windows-StorageSpaces-Driver/Operational", "Microsoft-Windows-PrintService/Admin",
        "Microsoft-Windows-PrintService/Operational", "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-CodeIntegrity/Operational"
    ];

    private static readonly string[] Providers =
    [
        "Application Error", "Application Hang", "Windows Error Reporting", ".NET Runtime", "MsiInstaller", "Ezlog.USB",
        "Microsoft-Windows-Kernel-General", "Microsoft-Windows-Kernel-Power", "Microsoft-Windows-Power-Troubleshooter",
        "User32", "Microsoft-Windows-User32", "EventLog", "Microsoft-Windows-WER-SystemErrorReporting",
        "Microsoft-Windows-Resource-Exhaustion-Detector", "Display", "disk", "Ntfs", "Microsoft-Windows-Ntfs", "storahci",
        "stornvme", "storport", "Microsoft-Windows-StorPort", "volmgr", "Microsoft-Windows-volmgr",
        "Microsoft-Windows-MemoryDiagnostics-Results", "iaStorA", "iaStorAC", "iaStorAVC", "iaStorVD",
        "Microsoft-Windows-WindowsUpdateClient", "Microsoft-Windows-Kernel-PnP", "Microsoft-Windows-DriverFrameworks-UserMode",
        "Microsoft-Windows-DNS-Client", "Microsoft-Windows-WHEA-Logger", "Microsoft-Windows-WLAN-AutoConfig",
        "Microsoft-Windows-NetworkProfile", "Microsoft-Windows-Dhcp-Client", "Microsoft-Windows-NCSI",
        "Microsoft-Windows-AppXDeployment-Server", "Microsoft-Windows-DeviceSetupManager", "Microsoft-Windows-StorageSpaces-Driver",
        "Microsoft-Windows-PrintService", "Microsoft-Windows-Windows Defender", "Microsoft-Windows-CodeIntegrity", "nvlddmkm"
    ];

    private static readonly string[] ReportTypes =
    [
        "APPCRASH", "BEX", "BEX64", "CLR20R3", "MOAPPCRASH", "APPHANGB1", "APPHANGXPROC", "APPHANGTRANSIENT", "APPHANG", "MOAPPHANG",
        "LiveKernelEvent", "StoreAgentInstallFailure1", "WindowsServicingFailureInfo", "RADAR_PRE_LEAK_64", "RADAR_PRE_LEAK_32",
        "AppTermFailureEvent", "CRASHPAD_LOG"
    ];

    private static readonly string[] RuntimeExceptions =
    [
        "System.IO.FileNotFoundException", "System.IO.DirectoryNotFoundException", "System.UnauthorizedAccessException",
        "System.OutOfMemoryException", "System.StackOverflowException", "System.NullReferenceException", "System.IO.IOException",
        "System.ArgumentException", "System.InvalidOperationException", "System.AccessViolationException", "System.TypeInitializationException"
    ];

    private sealed record CloudRecord(string Reference, DateTime Timestamp, string? Channel, string? Provider,
        int EventId, byte SchemaVersion, string? Symptom, IReadOnlyDictionary<string, object> Facts, string[]? CaptureEvidence);

    private sealed class Aliases
    {
        private readonly Dictionary<string, string> assigned = new(StringComparer.OrdinalIgnoreCase);

        internal string? Get(string kind, string? value)
        {
            if (string.IsNullOrEmpty(value))
                return null;
            var key = kind + ":" + value;
            if (assigned.TryGetValue(key, out var label))
                return label;
            label = FormattableString.Invariant($"{kind}-{assigned.Count + 1}");
            assigned.Add(key, label);
            return label;
        }
    }
}
