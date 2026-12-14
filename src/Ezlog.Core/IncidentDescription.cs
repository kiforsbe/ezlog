namespace Ezlog.Core;

public sealed record IncidentDescription(string Summary, string? Affected, string Preview, IReadOnlyList<string> Details)
{
    public static string Headline(Incident incident)
    {
        if (incident.Kind == "Disk operation retried")
            return incident.EntityName is { } disk
                ? $"Windows retried an operation on {disk}" : "Windows retried a disk operation";

        if (incident.Kind == "Windows record" && incident.Records.FirstOrDefault()?.Message is { } message &&
            message.Split(['\r', '\n'], 2, StringSplitOptions.TrimEntries)[0] is { Length: > 0 } firstLine)
            return firstLine.Length <= 120 ? firstLine : firstLine[..117].TrimEnd() + "…";

        return incident.Title;
    }

    public static IncidentDescription Create(Incident incident)
    {
        var lines = incident.Description.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var summary = lines.FirstOrDefault() ?? incident.Kind;
        var details = lines.Skip(1).ToArray();
        var affected = incident.EntityName;
        var context = affected is not null && !IsEarlierGraphicsCapture(incident) &&
            !Headline(incident).Contains(affected, StringComparison.OrdinalIgnoreCase)
            ? affected : null;
        var clue = incident.Kind switch
        {
            "App crash" => details.FirstOrDefault(line => line.StartsWith("Faulting module:", StringComparison.Ordinal))
                ?? details.FirstOrDefault(line => line.StartsWith("Exception code:", StringComparison.Ordinal))
                ?? details.FirstOrDefault() ?? "The app stopped unexpectedly.",
            "App hang" => summary,
            "Wi-Fi disconnected" or "Wi-Fi connection failed" => details.FirstOrDefault(line =>
                line.StartsWith("Reported reason:", StringComparison.Ordinal)) ?? summary,
            "USB connected" or "USB disconnected" => "Detected while ezlog was open.",
            _ => summary
        };
        var preview = context is null ? clue : $"{context} · {clue}";
        return new(summary, affected, preview, details);
    }

    public static bool IsEarlierGraphicsCapture(Incident incident) => IncidentAnalysis.IsDelayedGraphicsReport(incident);

    public static Uri? MicrosoftUpdateLink(Incident incident) =>
        incident.Records.Select(EventCatalog.MicrosoftUpdateLink).OfType<Uri>().FirstOrDefault();
}
