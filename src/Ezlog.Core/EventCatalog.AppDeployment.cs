using System.Globalization;
using System.Text.RegularExpressions;

namespace Ezlog.Core;

internal static partial class EventCatalog
{
    internal const string AppxLog = "Microsoft-Windows-AppXDeploymentServer/Operational";
    internal const string AppxFailureKind = "App package deployment failed";
    internal const string AppxInUseTitle = "An app package was in use";
    internal const string RuntimeFailureKind = ".NET app failure";

    internal static bool IsAppxFailure(EventRecord record) =>
        IsAppxRecord(record) && record.Id is 401 or 404;

    internal static bool IsAppxUsageDiagnostic(EventRecord record) =>
        IsAppxRecord(record) && record.Id is 419 or 605 or 664 or 7017 or 7018;

    internal static bool IsAppxUsageEvidence(EventRecord record) => IsAppxUsageDiagnostic(record) && record.Id switch
    {
        419 or 664 => HexCode(Field(record, "Error")) == "0x80073D02",
        605 => HexCode(Field(record, "ErrorCode")) == "0x80073D02"
            && Field(record, "FailedDeploymentState") == "DynamicDependenciesInUse",
        7017 or 7018 => Field(record, "FileName") is not null,
        _ => false
    };

    private static bool IsAppxRecord(EventRecord record) => record.Version == 0 &&
        Equal(record.Channel, AppxLog) && Equal(record.Provider, "Microsoft-Windows-AppXDeployment-Server");

    internal static Guid? AppxActivity(EventRecord record) =>
        Guid.TryParse(Field(record, "SystemActivityId"), out var activity) && activity != Guid.Empty ? activity : null;

    private static bool IsRuntimeFailure(EventRecord record) =>
        Equal(record.Channel, "Application") && Equal(record.Provider, ".NET Runtime")
        && record.Version == 0 && record.Id == 1026;

    private static Incident? AppDeploymentEvent(EventRecord record)
    {
        if (IsRuntimeFailure(record))
        {
            var data = ReadRuntimeFailure(record);
            return Make(record, Categories.Apps, RuntimeFailureKind,
                data?.App is { } app ? $"{app} closed after a .NET error" : ".NET runtime reported a process failure",
                Describe(".NET recorded an unhandled failure in this process.",
                    ("Exception", data?.Exception), ("HRESULT", data?.HResult), (".NET version", data?.Version)),
                Identity("app", data?.App), data?.App);
        }

        if (!IsAppxFailure(record))
            return null;

        var package = Field(record, "PackageFullName");
        var packageName = package?.Split('_', 2)[0];
        var name = DisplayLabel(PackageLabels.FriendlyName(packageName, record.InstalledPackageDisplayName));
        var code = HexCode(Field(record, "ErrorCode"));
        return Make(record, Categories.Updates, AppxFailureKind, TitleWithName(AppxFailureKind, name),
            Describe(AppxReason(record)?.Why ?? "Windows could not finish deploying this app package.",
                ("Package", package), ("Error code", code), ("Deployment detail", DisplayLabel(Field(record, "SummaryError")))),
            Identity("appx", packageName), name);
    }

    internal static string? RuntimeJoinKey(EventRecord record)
    {
        var runtime = ReadRuntimeFailure(record);
        if (runtime?.App is { } app && uint.TryParse(Field(record, "ExecutionProcessId"), NumberStyles.None,
                CultureInfo.InvariantCulture, out var process) && process != 0)
            return FormattableString.Invariant($"{app.ToUpperInvariant()}|{process}");

        if (ApplicationKind(record) != "App crash" || HexCode(Field(record, "ExceptionCode")) != "0xE0434352" ||
            FileName(Field(record, "AppName", "AppPath")) is not { Length: > 0 } name ||
            Field(record, "ProcessId") is not { } raw)
            return null;

        var valid = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(raw.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out process)
            : uint.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out process);
        return valid && process != 0 ? FormattableString.Invariant($"{name.ToUpperInvariant()}|{process}") : null;
    }

    internal static (Guid Activity, string Package, string Code)? AppxJoinKey(EventRecord record) =>
        IsAppxFailure(record) && AppxActivity(record) is { } activity &&
        Field(record, "PackageFullName") is { Length: > 0 } package && HexCode(Field(record, "ErrorCode")) is { } code
            ? (activity, package.ToUpperInvariant(), code)
            : null;

    internal static (string Title, string Why)? AppxReason(EventRecord record)
    {
        if (!IsAppxFailure(record))
            return null;

        // A generic installation failure can contain a more specific HRESULT in the same deployment record.
        var code = HexCode(Field(record, "ErrorCode"));
        if (code == "0x80073CF9" && Field(record, "SummaryError") is { } summary)
        {
            var inner = ServicingErrorCode().Matches(summary).Select(match => HexCode(match.Value))
                .Where(value => value != code).Distinct().Take(2).ToArray();
            if (inner.Length == 1)
                code = inner[0];
        }

        return code switch
        {
            "0x80073D02" => (AppxInUseTitle, "Windows blocked the deployment because an app package or a resource it uses was still in use."),
            "0x80073CF0" => ("Windows could not open the package", "App deployment could not open the package file. The deployment detail may identify the file or explain the access failure."),
            "0x80073CF3" => ("Package validation failed", "Windows reported a dependency, conflict, or validation problem. The deployment detail may identify the unmet requirement."),
            "0x80073CF4" => ("Too little space to deploy the package", "App deployment reported insufficient disk space."),
            "0x80073CF6" => ("Package registration failed", "Windows could not register the app package. The deployment detail may identify the registration step."),
            "0x80073D06" => ("A newer package is already installed", "Windows blocked this deployment because a newer version is installed."),
            "0x80070005" => ("Access to a deployment resource was denied", "Windows reported an access-denied error during package deployment."),
            _ => null
        };
    }

    internal static RuntimeFailure? ReadRuntimeFailure(EventRecord record)
    {
        if (!IsRuntimeFailure(record) || Field(record, "param1") is not { } body)
            return null;

        var app = FileName(DisplayLabel(RuntimeApp().Match(body).Groups[1].Value));
        var exception = RuntimeException().Match(body);
        var type = exception.Success ? exception.Groups[1].Value : null;
        var version = DisplayLabel(RuntimeVersion().Match(body).Groups[1].Value);
        return new(app, type, HexCode(exception.Groups[2].Value), version);
    }

    internal sealed record RuntimeFailure(string? App, string? Exception, string? HResult, string? Version);

    [GeneratedRegex(@"^Application:[ \t]*([^\r\n]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex RuntimeApp();

    [GeneratedRegex(@"^Exception Info:[ \t]*([A-Za-z_][A-Za-z0-9._+`]{0,199})(?:[ \t]+\((0x[0-9A-Fa-f]{8})\))?",
        RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex RuntimeException();

    [GeneratedRegex(@"^(?:\.NET Version|Framework Version):[ \t]*([^\r\n]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex RuntimeVersion();
}
