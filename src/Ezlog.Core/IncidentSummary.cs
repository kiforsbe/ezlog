using System.Globalization;
using System.Text;

namespace Ezlog.Core;

public static class IncidentSummary
{
    public static string Create(Incident incident)
    {
        var primary = incident.Records.FirstOrDefault();
        var summary = new StringBuilder("ezlog incident summary");
        summary.AppendLine().Append("Observed at: ").Append(FormatTime(incident.Timestamp));
        if (primary is null)
        {
            return summary.ToString();
        }

        var interpreted = EventCatalog.Interpret(primary);
        summary.AppendLine().Append("Type: ").Append(interpreted.Kind);
        foreach (var record in incident.Records)
        {
            var known = EventCatalog.Interpret(record).Category != Categories.Other || EventCatalog.IsBootBoundary(record);
            summary.AppendLine().Append("Source: ");
            if (known)
            {
                summary.Append(record.Provider).Append(" · ").Append(record.Channel).Append(" · ");
            }

            summary.Append("event ").Append(record.Id.ToString(CultureInfo.InvariantCulture))
                .Append(", record ").Append(record.RecordId.ToString(CultureInfo.InvariantCulture))
                .Append(" · ").Append(FormatTime(record.Timestamp));
        }

        return summary.ToString();
    }

    private static string FormatTime(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}
