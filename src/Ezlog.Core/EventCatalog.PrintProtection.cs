using System.Globalization;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    private const string PrintProvider = "Microsoft-Windows-PrintService";
    private const string DefenderProvider = "Microsoft-Windows-Windows Defender";
    private const string CodeIntegrityProvider = "Microsoft-Windows-CodeIntegrity";

    internal static bool IsPrintRecord(EventRecord record) =>
        record.Version == 0 && Equal(record.Provider, PrintProvider) &&
        (record.Id == 372 && Equal(record.Channel, PrintProvider + "/Admin") ||
            record.Id is 307 or 824 or 842 && Equal(record.Channel, PrintProvider + "/Operational"));

    internal static bool IsDefenderDetectionRecord(EventRecord record) =>
        record.Version == 0 && record.Id is >= 1116 and <= 1119 &&
        Equal(record.Provider, DefenderProvider) && Equal(record.Channel, DefenderProvider + "/Operational");

    internal static bool IsAppControlDecision(EventRecord record) =>
        record.Id is 3076 or 3077 && record.Version <= 5 && IsCodeIntegrityOperational(record);

    internal static bool IsAppControlSignature(EventRecord record) =>
        record.Id == 3089 && record.Version <= 3 && IsCodeIntegrityOperational(record);

    private static bool IsCodeIntegrityOperational(EventRecord record) =>
        Equal(record.Provider, CodeIntegrityProvider) && Equal(record.Channel, CodeIntegrityProvider + "/Operational");

    private static Incident? PrintOrProtectionEvent(EventRecord record)
    {
        if (IsPrintRecord(record))
            return PrintEvent(record);
        if (IsDefenderDetectionRecord(record))
            return DefenderEvent(record);
        if (IsAppControlDecision(record))
            return AppControlDecision(record);
        if (IsAppControlSignature(record))
            return Make(record, Categories.Protection, "App Control signature information", "App Control signature information",
                Describe("Windows logged signature details for an App Control evaluation.", SignatureDetails(record)));
        return null;
    }

    private static Incident PrintEvent(EventRecord record)
    {
        var printer = PrintQueue(record);
        var (kind, title, explanation) = record.Id switch
        {
            307 => ("Print job processed", "Spooler reported a completed print job",
                "The spooler reported completion. Whether paper came out remains unconfirmed."),
            372 => ("Print job failed", "Print spooler reported a failed job",
                "The spooler reported that a document failed to print."),
            824 => ("Print job failed", "Print filter pipeline stopped",
                "Windows terminated the print filter pipeline after a fatal error for this job."),
            _ when PrintProcessorError(record) is > 0 => ("Print processor failed", "Print processor returned an error",
                "The spooler logged a Win32 error from the print processor."),
            _ => ("Print processor activity", "Spooler recorded print processor activity",
                "The spooler sent this job through a print processor.")
        };
        return Make(record, Categories.Printing, kind, title, Describe(explanation,
                ("Queue", DisplayLabel(printer)), ("Job ID", PrintJobNumber(record)?.ToString(CultureInfo.InvariantCulture)),
                ("Pages reported by the spooler", record.Id == 307 ? Field(record, "Param8") : null),
                ("Win32 error code", PrintProcessorError(record)?.ToString(CultureInfo.InvariantCulture)),
                ("Print processor message", record.Id == 372 ? DisplayLabel(Field(record, "Param11")) : null),
                ("Pipeline error", record.Id == 824 ? DisplayLabel(Field(record, "ErrorInfo")) : null),
                ("Print processor", record.Id == 842 ? DisplayLabel(Field(record, "Processor")) : null),
                ("Driver", record.Id == 842 ? DisplayLabel(Field(record, "Driver")) : null)),
            Identity("printer", printer), DisplayLabel(printer));
    }

    internal static (string Queue, uint Job)? PrintJobIdentity(EventRecord record) =>
        PrintQueue(record) is { } queue && PrintJobNumber(record) is { } job
            ? (queue.ToUpperInvariant(), job) : null;

    private static string? PrintQueue(EventRecord record) => record.Id switch
    {
        307 => Field(record, "Param5"),
        372 => Field(record, "Param3"),
        824 => Field(record, "PrintQueue"),
        842 => Field(record, "Printer"),
        _ => null
    };

    private static uint? PrintJobNumber(EventRecord record)
    {
        // Event 372 describes the document rather than recording its print job number.
        var value = record.Id switch
        {
            307 => Field(record, "Param1"),
            824 or 842 => Field(record, "JobId"),
            _ => null
        };
        return uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number > 0
            ? number : null;
    }

    internal static uint? PrintProcessorError(EventRecord record) => record.Id switch
    {
        372 => ReadProtectionNumber(Field(record, "Param10")),
        842 => ReadProtectionNumber(Field(record, "Error")),
        _ => null
    };

    private static Incident DefenderEvent(EventRecord record)
    {
        var (kind, title, explanation) = DefenderOutcome(record);
        var detection = DefenderDetectionId(record)?.ToString("D");
        var threat = DisplayLabel(Field(record, "Threat Name"));
        return Make(record, Categories.Protection, kind, title, Describe(explanation,
                ("Detection", threat), ("Detection ID", detection), ("Resource", DisplayLabel(Field(record, "Path"))),
                ("Reported action", DisplayLabel(Field(record, "Action Name")) ?? DefenderAction(record)),
                ("Action ID", Field(record, "Action ID")), ("HRESULT", Field(record, "Error Code")),
                ("Provider details", DisplayLabel(Field(record, "Error Description"))),
                ("Additional actions", DisplayLabel(Field(record, "Additional Actions String")))),
            Identity("defender", detection), threat);
    }

    internal static (string Kind, string Title, string Explanation) DefenderOutcome(EventRecord record)
    {
        if (record.Id == 1116)
            return ("Protection detection", "Microsoft Defender detected a threat",
                "Microsoft Defender reported a detection. A separate action record can show the outcome.");
        if (record.Id is 1118 or 1119)
            return ("Protection action failed", "Microsoft Defender reported an action failure",
                record.Id == 1119 ? "Defender reported a critical error during its action for this detection."
                    : "Defender reported a noncritical error during its action for this detection.");
        if (DefenderDetectionId(record) is null)
            return ("Protection action reported", "Microsoft Defender reported an action",
                "The action record lacks a valid detection identifier, so its connection to a specific detection remains uncertain.");
        if (Field(record, "Error Code") is { } result && ReadProtectionNumber(result) != 0)
            return ("Protection action outcome unclear", "Microsoft Defender recorded an unclear action outcome",
                "The action record carries a nonzero or unreadable result code. The resource outcome remains uncertain.");

        return DefenderAction(record) switch
        {
            "Clean" => ("Protection action taken", "Microsoft Defender cleaned a resource",
                "Defender reported that it cleaned the resource in this detection."),
            "Quarantine" => ("Protection action taken", "Microsoft Defender quarantined a resource",
                "Defender reported that it quarantined the resource in this detection."),
            "Remove" => ("Protection action taken", "Microsoft Defender removed a resource",
                "Defender reported that it removed the resource in this detection."),
            "Block" => ("Protection action taken", "Microsoft Defender blocked a resource",
                "Defender reported that it prevented the resource in this detection from executing."),
            "Allow" => ("Protection action reported", "Microsoft Defender allowed a resource",
                "Defender reported that it allowed the detected resource."),
            "No action" or "None" => ("Protection action reported", "Microsoft Defender recorded no remediation",
                "Defender reported no action for this detection."),
            _ => ("Protection action reported", "Microsoft Defender reported an action",
                "The recorded action leaves the resource outcome uncertain.")
        };
    }

    private static string? DefenderAction(EventRecord record)
    {
        var actionName = Field(record, "Action Name")?.ToUpperInvariant() switch
        {
            "CLEAN" => "Clean",
            "QUARANTINE" => "Quarantine",
            "REMOVE" => "Remove",
            "ALLOW" => "Allow",
            "NO ACTION" or "NOACTION" => "No action",
            "BLOCK" => "Block",
            "IGNORE" => "Allow",
            "NONE" => "None",
            _ => null
        };
        var actionId = ReadProtectionNumber(Field(record, "Action ID"));
        var actionById = actionId switch
        {
            1 => "Clean",
            2 => "Quarantine",
            3 => "Remove",
            6 => "Allow",
            9 => "No action",
            10 => "Block",
            11 => "None",
            _ => null
        };
        return actionName is null ? actionById
            : actionId is not null && actionName != actionById ? null : actionName;
    }

    internal static Guid? DefenderDetectionId(EventRecord record) =>
        ReadProtectionId(Field(record, "Detection ID"));

    internal static Guid? AppControlActivityId(EventRecord record) =>
        ReadProtectionId(Field(record, "SystemActivityId"));

    private static Guid? ReadProtectionId(string? value) =>
        Guid.TryParse(value, out var id) && id != Guid.Empty ? id : null;

    private static uint? ReadProtectionNumber(string? value)
    {
        var hex = value?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true;
        if (hex)
            value = value![2..];
        if (uint.TryParse(value, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            return number;
        return null;
    }

    private static Incident AppControlDecision(EventRecord record)
    {
        var file = Field(record, "File Name");
        var name = DisplayLabel(FileName(file));
        var enforced = record.Id == 3077;
        var kind = enforced ? "Execution blocked" : "Execution audit";
        var policy = DisplayLabel(Field(record, "PolicyName"));
        return Make(record, Categories.Protection, kind,
            enforced ? "App Control blocked a file from loading" : "App Control recorded a possible policy block",
            Describe(enforced ? "An enforced App Control policy prevented a file from loading."
                    : "An audit policy recorded that it would have blocked the file if enforced.",
                ("File", DisplayLabel(file)), ("Loading process", DisplayLabel(Field(record, "Process Name"))),
                ("Policy", policy), ("Policy ID", Field(record, "PolicyGUID", "PolicyID")),
                ("Requested signing level", Field(record, "Requested Signing Level")),
                ("Validated signing level", Field(record, "Validated Signing Level")), ("Status", Field(record, "Status"))),
            Identity("policy", Field(record, "PolicyGUID", "PolicyID")), name ?? policy);
    }

    private static (string Label, string? Value)[] SignatureDetails(EventRecord signature) =>
    [
        ("Signatures detected", Field(signature, "TotalSignatureCount")),
        ("Signature index", Field(signature, "Signature")),
        ("Publisher", DisplayLabel(Field(signature, "PublisherName"))),
        ("Issuer", DisplayLabel(Field(signature, "IssuerName"))),
        ("Signature signing level", Field(signature, "ValidatedSigningLevel")),
        ("Signature verification result", Field(signature, "VerificationError"))
    ];

    private static string DescribePrintOrProtectionEvidence(string description, IReadOnlyList<EventRecord> records)
    {
        foreach (var record in records.Skip(1))
        {
            if (IsPrintRecord(records[0]) && IsPrintRecord(record))
                description += Environment.NewLine + PrintEvent(record).Description;
            else if (IsAppControlDecision(records[0]) && IsAppControlSignature(record))
                description += Environment.NewLine + Describe("Signature evidence for the same App Control activity.",
                    SignatureDetails(record));
            else if (IsDefenderDetectionRecord(records[0]) && IsDefenderDetectionRecord(record))
                description += Environment.NewLine + Describe(DefenderOutcome(record).Explanation,
                    ("Detection", DisplayLabel(Field(record, "Threat Name"))),
                    ("Reported action", DisplayLabel(Field(record, "Action Name")) ?? DefenderAction(record)),
                    ("HRESULT", Field(record, "Error Code")));
        }
        return description;
    }
}
