using System.Text;
using System.Text.Json;
using Ezlog.Core;

internal static class DiagnosticCloudEvidenceChecks
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 15, 0, 0, TimeSpan.FromHours(1));
    private const string PrivateText = "zyxPRIVATE987 https://account.example/path C:\\Users\\SensitiveName sk-secret-token";

    internal static void Run()
    {
        RedactionAndProvenance();
        LargeSelection();
    }

    private static void RedactionAndProvenance()
    {
        var historical = Record(7, Now.AddDays(-4), "System", "nvlddmkm", 13,
            ("param3", $"Graphics Engine Exception {PrivateText}"));
        var first = Record(1, Now, "Application", "Windows Error Reporting", 1001,
            ("EventName", "LiveKernelEvent"), ("P1", "141"), ("AttachedFiles", PrivateText)) with
        {
            GraphicsEvidence = new(historical.Timestamp, [historical], PrivateText)
            {
                Dump = new("nvlddmkm.sys", PrivateText)
            },
            WerEvidence = new(Guid.Parse("9B564226-5E85-4DEA-8B51-F43B92BF2889"), "LiveKernelEvent", Now, PrivateText, true)
        };
        var second = first with { RecordId = 2, Timestamp = Now.AddMinutes(1), GraphicsEvidence = null };
        var successful = Record(8, Now.AddMinutes(2), "System", "Display", 4101, ("param1", PrivateText));
        var unknown = Record(9, Now.AddMinutes(3), PrivateText, PrivateText, 9019);
        var servicing = Record(10, Now.AddMinutes(4), "Application", "Windows Error Reporting", 1001,
            ("EventName", "WindowsServicingFailureInfo"), ("P2", $"0x800F0915 {PrivateText}")) with
        {
            ServicingEvidence = new(Now.AddMinutes(4), "63831748_64830774", "0x800F0915", PrivateText)
            {
                Excerpts = [PrivateText]
            }
        };

        var range = new DateRange(Now.AddMinutes(-1), Now.AddMinutes(5));
        var targets = new[] { Incident(first), Incident(second) };
        var context = new[] { Incident(successful), Incident(unknown), Incident(servicing) };
        var finding = new CauseFinding("Possible failure in the NVIDIA graphics path", CauseBasis.Corroborated, SymptomArea.Display,
            PrivateText, 1, [targets[0].Key], [context[0].Key]) { EvidenceRecords = [historical, unknown] };
        var app = Record(11, Now.AddMinutes(2), "Application", "Application Error", 1000, ("AppVersion", "192.168.10.13"));
        var appxChannel = "Microsoft-Windows-AppXDeploymentServer/Operational";
        var appxProvider = "Microsoft-Windows-AppXDeployment-Server";
        var activity = "{2b169081-02d5-28a5-b359-0165deba5201}";
        var deployment = Record(20, Now, appxChannel, appxProvider, 401, ("SystemActivityId", activity),
            ("ErrorCode", "0x80073D02"), ("CallingProcess", PrivateText), ("DeploymentOperation", "2"));
        var namedFile = Record(21, Now, appxChannel, appxProvider, 7017, ("SystemActivityId", activity),
            ("FileName", PrivateText), ("ExecutableName", PrivateText));
        var bundle = DiagnosticBundle.Create(targets, [.. targets, .. context, Incident(app)], [finding], range, range,
            [new("System", Now.AddDays(-30), null), new("Application", null, $"Windows denied access. {PrivateText}"), new(PrivateText, null, PrivateText)],
            [$"Graphics adapter at collection · NVIDIA {PrivateText} · driver 31.0.15.6109", "Windows build at collection · 10.0.26100.0", PrivateText],
            null, Now, [new("App package deployment history", "Windows returned two records for the exact deployment activity.", [deployment, namedFile])]);

        var payload = DiagnosticCloudEvidence.Create(bundle);
        using var document = JsonDocument.Parse(payload.Json);
        var root = document.RootElement;
        var selected = root.GetProperty("occurrences").EnumerateArray().ToArray();
        Check(selected.Length == 2 && selected[0].GetProperty("entity").GetString() == selected[1].GetProperty("entity").GetString(),
            "same identity has the same opaque alias across occurrences");
        var records = root.GetProperty("records").EnumerateArray().ToArray();
        var references = records.Select(item => item.GetProperty("reference").GetString()!).ToHashSet(StringComparer.Ordinal);
        Check(payload.References.SetEquals(references) && references.Contains(DiagnosticBundleReference(bundle, historical)),
            "reference allowlist contains exactly the serialized evidence, including historical support");
        var linkedCapture = records.Single(item => item.GetProperty("reference").GetString() == DiagnosticBundleReference(bundle, first));
        Check(linkedCapture.GetProperty("captureEvidence")[0].GetString() == DiagnosticBundleReference(bundle, historical),
            "capture links to its own historical supporting record");
        Check(payload.Json.Contains("NVIDIA driver recorded a graphics engine exception", StringComparison.Ordinal) &&
            payload.Json.Contains("800F0915", StringComparison.Ordinal) && payload.Json.Contains("31.0.15.6109", StringComparison.Ordinal) &&
            payload.Json.Contains("10.0.26100.0", StringComparison.Ordinal), "capture clues and useful bounded facts survive projection");
        Check(payload.Json.Contains("access denied", StringComparison.Ordinal) && root.GetProperty("occurrences")[0].GetProperty("timestamp").GetString()!.EndsWith('Z'),
            "limited coverage and UTC-only timestamps are explicit");
        var check = root.GetProperty("automaticInspections")[0];
        var deploymentFacts = records.Single(item => item.GetProperty("reference").GetString() == DiagnosticBundleReference(bundle, deployment))
            .GetProperty("facts");
        var fileFacts = records.Single(item => item.GetProperty("reference").GetString() == DiagnosticBundleReference(bundle, namedFile))
            .GetProperty("facts");
        Check(check.GetProperty("evidence").GetArrayLength() == 2 && fileFacts.TryGetProperty("blockedFile", out _) &&
            deploymentFacts.GetProperty("deploymentActivity").GetString() == fileFacts.GetProperty("deploymentActivity").GetString(),
            "automatic inspection links hashed references and retains the association between each deployment and its blocker");
        foreach (var secret in new[] { "zyxPRIVATE987", "SensitiveName", "sk-secret-token", "account.example", "9B564226", "63831748", "nvlddmkm.sys", "192.168.10.13", "2b169081", "<Event", "EventRecordId" })
            Check(!payload.Json.Contains(secret, StringComparison.OrdinalIgnoreCase), $"unexpected private value {secret}");
    }

    private static void LargeSelection()
    {
        var incidents = Enumerable.Range(1, 2000).Select(index => Incident(Record(index, Now.AddHours(index),
            "Application", "Application Error", 1000, ("ExceptionCode", "C0000005"), ("ModuleName", PrivateText)))).ToArray();
        var range = new DateRange(Now, Now.AddHours(2001));
        var stats = IncidentStatistics.Build(incidents, range, Categories.Apps, null, TimeZoneInfo.Utc);
        var bundle = DiagnosticBundle.Create(incidents, incidents, [], range, range, [], [], stats, Now);
        var payload = DiagnosticCloudEvidence.Create(bundle);
        using var document = JsonDocument.Parse(payload.Json);
        var root = document.RootElement;
        var buckets = root.GetProperty("series").GetProperty("buckets").EnumerateArray();
        Check(Encoding.UTF8.GetByteCount(payload.Json) <= 64 * 1024 && payload.IncludedRecordCount < incidents.Length &&
            payload.OmittedRecordCount == incidents.Length - payload.IncludedRecordCount, "size limit and omitted counts agree");
        Check(buckets.Sum(item => item.GetProperty("count").GetInt32()) == incidents.Length &&
            payload.References.Contains(DiagnosticBundleReference(bundle, incidents[0].Records[0])) &&
            payload.References.Contains(DiagnosticBundleReference(bundle, incidents[^1].Records[0])),
            "series retains the full-range aggregate and evidence for the oldest and newest occurrences");
    }

    private static EventRecord Record(long number, DateTimeOffset time, string channel, string provider, int id,
        params (string Key, string Value)[] fields) => new(channel, provider, id, 0, number, time,
            fields.ToDictionary(field => field.Key, field => field.Value), PrivateText, $"<Event>{PrivateText}</Event>", PrivateText);

    private static Incident Incident(EventRecord record) => new(record.Key, record.Timestamp,
        record.Provider == "Application Error" ? Categories.Apps : record.Channel == PrivateText ? Categories.Other : Categories.Display,
        PrivateText, PrivateText, PrivateText, PrivateText, PrivateText, [record]);

    private static string DiagnosticBundleReference(DiagnosticBundle bundle, EventRecord record) =>
        bundle.Records.Single(item => item.Record.Key == record.Key).Reference;

    private static void Check(bool success, string detail)
    {
        if (!success)
            throw new InvalidOperationException(detail);
    }
}
