namespace Ezlog.Core;

public sealed record IncidentDescription(string Summary, string? Affected, string Preview, IReadOnlyList<string> Details)
{
    public static IncidentDescription Create(Incident incident)
    {
        var lines = incident.Description.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var summary = lines.FirstOrDefault() ?? incident.Kind;
        var details = lines.Skip(1).ToArray();
        var affected = incident.EntityName;
        var context = affected is not null && !incident.Title.Contains(affected, StringComparison.OrdinalIgnoreCase)
            ? affected : null;
        var clue = incident.Kind switch
        {
            "App crash" => details.FirstOrDefault(line => line.StartsWith("Faulting module:", StringComparison.Ordinal))
                ?? details.FirstOrDefault(line => line.StartsWith("Exception code:", StringComparison.Ordinal))
                ?? details.FirstOrDefault() ?? "The app stopped unexpectedly.",
            "App hang" => "The app stopped responding to Windows.",
            "Wi-Fi disconnected" or "Wi-Fi connection failed" => details.FirstOrDefault(line =>
                line.StartsWith("Reported reason:", StringComparison.Ordinal)) ?? summary,
            "USB connected" or "USB disconnected" => "Detected while ezlog was open.",
            _ => summary
        };
        var preview = context is null ? clue : $"{context} · {clue}";
        return new(summary, affected, preview, details);
    }
}
