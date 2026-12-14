using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    internal const string SavedDiagnosticReport = "Saved diagnostic report processed";

    internal static bool IsGraphicsWindowsReport(EventRecord record) =>
        Equal(Field(record, "EventName") ?? "", "LiveKernelEvent") &&
        HexCode(Field(record, "P1")) is "0x117" or "0x141" or "0x142" or "0x193" or "0x1A8" or "0x1B8";

    internal static bool IsQueuedWindowsReport(EventRecord record) =>
        Field(record, "StorePath")?.Contains(@"\WER\ReportQueue\", StringComparison.OrdinalIgnoreCase) == true;

    internal static Incident ReportingActivity(EventRecord record, EventRecord? original)
    {
        var graphics = IsGraphicsWindowsReport(record);
        var capture = graphics ? original?.Timestamp ?? record.GraphicsEvidence?.CaptureHint ??
            GraphicsReportEvidence.ReadCaptureHint(record, TimeZoneInfo.Local) : null;
        var subject = graphics ? "graphics" : "diagnostic";
        var summary = IsQueuedWindowsReport(record)
            ? $"Windows processed a saved {subject} report in its queue for sending diagnostics to Microsoft."
            : $"Windows wrote another log entry for a saved {subject} report.";
        if (capture is { } time)
            summary += $" The graphics diagnostic was captured {(original is null ? "around " : "")}{time.LocalDateTime:g}.";
        var reportedProblem = graphics ? null : WindowsReport(record);
        return Make(record, Categories.WindowsReporting, SavedDiagnosticReport, "Windows processed a saved diagnostic report",
            Describe(summary, ("Upload status", "This Windows record does not confirm an upload to Microsoft."),
                ("Graphics diagnostic code", graphics ? HexCode(Field(record, "P1")) : null),
                ("Original report", reportedProblem?.Title),
                ("Original graphics record", original is null ? null : "Matched the same diagnostic file in the Windows kernel log.")),
            "wer:graphics-reporting", "Windows Error Reporting") with { OriginalGraphicsCaptureKey = original?.Key };
    }

    internal static string? ReportApplicationKind(string? type) => type?.ToUpperInvariant() switch
    {
        "APPCRASH" or "BEX" or "BEX64" or "CLR20R3" or "MOAPPCRASH" => "App crash",
        "APPHANGB1" or "APPHANGXPROC" or "APPHANGTRANSIENT" or "APPHANG" or "MOAPPHANG" => "App hang",
        _ => null
    };

    private static Incident WindowsReport(EventRecord record)
    {
        var type = Field(record, "EventName");
        var first = Field(record, "P1");
        var second = Field(record, "P2");
        var fourth = Field(record, "P4");
        var storedApp = DisplayLabel(FileName(record.WerEvidence?.Application));
        var incident = ReportApplicationKind(type) is { } appKind ? AppProblemReport(record, type!, appKind) : type?.ToUpperInvariant() switch
        {
            "LIVEKERNELEVENT" => LiveKernelReport(record, first),
            "STOREAGENTINSTALLFAILURE1" => StoreReport(record, first, second),
            "WINDOWSSERVICINGFAILUREINFO" => ServicingReport(record, second),
            "RADAR_PRE_LEAK_64" or "RADAR_PRE_LEAK_32" => MemoryReport(record, first, second),
            "APPTERMFAILUREEVENT" => AppTerminationReport(record, storedApp),
            "CRASHPAD_LOG" => AppDiagnosticReport(record, first, second, Field(record, "P3"), fourth),
            _ => Make(record, Categories.Apps, "Application report",
                $"Windows Error Reporting · {DisplayLabel(type) ?? "event 1001"}",
                Describe("This report type has no plain-language translation yet.", ("Report type", DisplayLabel(type))),
                Identity("wer", DisplayLabel(type)), DisplayLabel(type))
        };
        return record.WerEvidence is { } metadata
            ? incident with
            {
                Description = Describe(incident.Description,
                    ("Application from matching Windows report", Equal(type ?? "", "AppTermFailureEvent") ? null : storedApp),
                    ("Report created", metadata.Created.LocalDateTime.ToString("g")),
                    ("Stored report attachment", metadata.HasDumpAttachment ? "Lists a diagnostic dump" : null))
            }
            : incident;
    }

    private static Incident AppTerminationReport(EventRecord record, string? storedApp)
    {
        var app = DisplayLabel(FileName(Field(record, "AppPath", "AppName"))) ?? storedApp;
        var help = record.WerReportAccessDenied && app is null
            ? "Windows denied access to the saved report. Reopen ezlog as administrator to retry this check. The report may still have no app name."
            : null;
        return Make(record, Categories.Apps, "Application report",
            app is null ? "Windows could not end an unidentified app" : $"Windows could not end {app}",
            Describe(app is null ? "The event log did not identify the app." : $"Windows reported a problem trying to end {app}.",
                ("Affected app", app), ("Saved report access", help)),
            Identity("wer:apptermfailureevent", app) ?? "wer:apptermfailureevent", app);
    }

    private static Incident LiveKernelReport(EventRecord record, string? value)
    {
        var code = HexCode(value);
        var (category, kind, title, explanation) = code switch
        {
            "0x141" => (Categories.Display, "Graphics engine timeout", "Graphics engine timed out",
                "A graphics engine took too long to respond. Windows captured diagnostic data while it was running."),
            "0x117" => (Categories.Display, "Graphics driver timeout", "Graphics driver timed out",
                "Windows detected a display driver timeout and captured diagnostic data."),
            "0x142" => (Categories.Display, "App graphics access blocked", "Windows blocked an app's access to the GPU",
                "Windows captured a diagnostic after blocking an app from using graphics hardware during timeout recovery."),
            "0x193" => (Categories.Display, "Graphics diagnostic", "Windows captured a graphics diagnostic",
                "The DirectX graphics kernel saved diagnostic data while Windows was running. The capture code identifies the reporting component. The cause depends on the surrounding evidence."),
            "0x1A8" or "0x1B8" => (Categories.Display, "Black screen diagnostic", "Windows captured a black screen diagnostic",
                "The graphics stack saved diagnostic data for a black screen."),
            _ => (Categories.Hardware, "Kernel diagnostic", "Windows kernel diagnostic",
                "The core of Windows captured diagnostic data while it was running.")
        };
        var capture = record.GraphicsEvidence?.CaptureHint;
        return Make(record, category, kind, code is null ? title : $"{title} ({code})",
            Describe(explanation, ("Diagnostic code", code), ("Approximate capture time", capture?.LocalDateTime.ToString("g")),
                ("Image named in local dump analysis", record.GraphicsEvidence?.Dump?.Image),
                ("Process present in the dump", record.GraphicsEvidence?.Dump?.Process)),
            Identity("live-kernel", code),
            code is null ? "Kernel diagnostic" : $"{kind} ({code})");
    }

    private static Incident AppProblemReport(EventRecord record, string type, string appKind)
    {
        var first = Field(record, "P1");
        var hasPackage = type.StartsWith("MoApp", StringComparison.OrdinalIgnoreCase);
        var name = DisplayLabel(hasPackage ? first?.Split('_', 2)[0] : FileName(first));
        var host = ProcessHost.DisplayName(name);
        var hang = appKind == "App hang";
        var title = hang ? "App hang report" : name is null ? "App crash report" : "Crash report";
        var plainAppCrash = Equal(type, "APPCRASH");
        return Make(record, Categories.Apps, "Application report", name is null ? title : $"{title} for {host ?? name}",
            Describe(hang
                    ? "The report describes an app that stopped responding."
                    : "The report describes an app that closed unexpectedly.",
                ("Report type", type),
                ("Host executable", host is null ? null : name),
                ("App version", plainAppCrash ? Field(record, "P2") : null),
                ("Faulting module", plainAppCrash ? DisplayLabel(FileName(Field(record, "P4"))) : null),
                ("Exception code", plainAppCrash ? HexCode(Field(record, "P7")) : null)),
            Identity(hasPackage ? "wer-package" : "wer-app", name), host ?? name);
    }

    private static Incident StoreReport(EventRecord record, string? operation, string? value)
    {
        var code = HexCode(value);
        var update = operation?.StartsWith("Update;", StringComparison.OrdinalIgnoreCase) == true;
        var action = update ? "update" : "install or update";
        var title = code == "0x80073D02" ? $"Store app {action} blocked by files in use" : $"Store app {action} failed";
        var explanation = code == "0x80073D02"
            ? "Windows could not change the app package because some of its files or resources were in use."
            : "The Microsoft Store reported an unsuccessful app deployment operation.";
        return Make(record, Categories.Updates, "Store deployment failed", title,
            Describe(explanation, ("Error code", code)), Identity("store-deployment", code),
            code is null ? "Store deployment" : $"Store deployment ({code})");
    }

    private static Incident ServicingReport(EventRecord record, string? error)
    {
        var match = ServicingErrorCode().Match(error ?? "");
        var code = match.Success ? HexCode(match.Value) : null;
        var missingFiles = code == "0x800F0915";
        return Make(record, Categories.Updates, "Windows servicing failed",
            missingFiles ? "Windows repair files could not be found" : "Windows servicing failed",
            Describe(missingFiles
                    ? "Windows could not find the files needed to repair its system components."
                    : "Windows reported an unsuccessful operation on its system components.",
                ("Error code", code), ("Windows reported", DisplayLabel(error)),
                ("Matching CBS session", record.ServicingEvidence?.Session),
                ("CBS error recorded", record.ServicingEvidence?.Timestamp.LocalDateTime.ToString("g")),
                ("CBS package", record.ServicingEvidence?.Component)),
            Identity("windows-servicing", code), code is null ? "Windows servicing" : $"Windows servicing ({code})");
    }

    private static Incident MemoryReport(EventRecord record, string? executable, string? version)
    {
        var name = DisplayLabel(FileName(executable));
        return Make(record, Categories.Memory, "Possible memory leak",
            name is null ? "Possible app memory leak" : $"Possible memory leak in {name}",
            Describe("Windows flagged a pattern suggesting that an app may be holding on to memory.",
                ("App version", DisplayLabel(version))), Identity("wer-memory", name), name);
    }

    private static Incident AppDiagnosticReport(EventRecord record, string? executable, string? version,
        string? operation, string? value)
    {
        var name = DisplayLabel(FileName(executable));
        var atSignIn = Equal(operation?.Split('|', 2)[0] ?? "", "OnLogonLaunchError");
        var title = name is null ? "App diagnostic report" : $"Diagnostic report from {name}";
        if (atSignIn && name is not null)
            title = $"{name} failed to start at sign-in";
        var code = HexCode(value);
        return Make(record, Categories.Apps, "Application report", title,
            Describe(atSignIn && code == "0x80070002" ? "The app's reporter says sign-in launch failed because a file was missing."
                : atSignIn ? "The app's reporter logged a launch failure during Windows sign-in."
                    : "The app submitted its own diagnostic report.",
                ("Version", DisplayLabel(version)), ("Reported operation", DisplayLabel(operation)), ("Error code", code)),
            Identity("wer-app", name), name);
    }

    private static string? HexCode(string? value, string format = "X")
    {
        if (value?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true)
            value = value[2..];
        return uint.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var parsed)
            ? $"0x{parsed.ToString(format, CultureInfo.InvariantCulture)}"
            : null;
    }

    private static string? DisplayLabel(string? value, int limit = 200)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        using var reader = new StringReader(value);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            line = line.Trim();
            if (line.Length > 0)
                return line.Length <= limit ? line : $"{line[..(limit - 3)]}…";
        }
        return null;
    }

    [GeneratedRegex(@"\b0x[0-9a-f]{8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServicingErrorCode();
}
