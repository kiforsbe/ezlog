using System.Globalization;
using System.Runtime.InteropServices;
using Ezlog.Core;

namespace Ezlog.Windows;

internal static class WindowsUpdateHistory
{
    private const int HistoryLimit = 300;

    internal static IReadOnlyList<EventRecord> Enrich(IEnumerable<EventRecord> records, CancellationToken token)
    {
        var candidates = records.Where(record => record.Provider == "Microsoft-Windows-WindowsUpdateClient" &&
                record.Id is 19 or 20 or 43 && record.Version <= 1)
            .Select(record => (Record: record, Key: Identity(record.Fields.GetValueOrDefault("updateGuid"),
                record.Fields.GetValueOrDefault("updateRevisionNumber"))))
            .ToArray();
        if (candidates.Length == 0)
            return [];

        var remaining = candidates.Select(item => item.Key).OfType<(Guid, uint)>().ToHashSet();
        var matches = new Dictionary<(Guid, uint), WindowsUpdateDetails>();
        if (remaining.Count > 0)
            ReadHistory(remaining, matches, token);
        var missing = new WindowsUpdateDetails(null, null);
        return candidates.Select(item => item.Record with
        {
            UpdateDetails = item.Key is { } key ? matches.GetValueOrDefault(key, missing) : missing
        }).ToArray();
    }

    private static void ReadHistory(HashSet<(Guid, uint)> remaining,
        Dictionary<(Guid, uint), WindowsUpdateDetails> matches, CancellationToken token)
    {
        try
        {
            if (Type.GetTypeFromProgID("Microsoft.Update.Session") is not { } type)
                return;
            dynamic? session = null;
            dynamic? searcher = null;
            dynamic? history = null;
            try
            {
                session = Activator.CreateInstance(type)!;
                searcher = session.CreateUpdateSearcher();
                var count = Math.Min(HistoryLimit, (int)searcher.GetTotalHistoryCount());
                if (count <= 0)
                    return;
                history = searcher.QueryHistory(0, count);
                for (var index = 0; index < count && remaining.Count > 0; index++)
                {
                    token.ThrowIfCancellationRequested();
                    dynamic? entry = null;
                    dynamic? identity = null;
                    try
                    {
                        entry = history.Item(index);
                        identity = entry.UpdateIdentity;
                        var key = Identity((string)identity.UpdateID,
                            ((int)identity.RevisionNumber).ToString(CultureInfo.InvariantCulture));
                        if (key is null || !remaining.Contains(key.Value))
                            continue;
                        var description = entry.Description is string rawDescription
                            ? string.Join(" ", rawDescription.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                            : null;
                        var support = MicrosoftSupport(entry.SupportUrl as string);
                        support ??= matches.GetValueOrDefault(key.Value)?.SupportUrl;
                        if (string.IsNullOrWhiteSpace(description) && support is null)
                            continue;
                        matches[key.Value] = new(description is { Length: > 2000 } ? description[..1997] + "…" : description, support);
                        if (!string.IsNullOrWhiteSpace(description))
                            remaining.Remove(key.Value);
                    }
                    finally
                    {
                        Release(identity);
                        Release(entry);
                    }
                }
            }
            finally
            {
                Release(history);
                Release(searcher);
                Release(session);
            }
        }
        catch (COMException)
        {
            // Windows Update history can be unavailable. Keep any metadata collected so far.
        }
    }

    private static (Guid, uint)? Identity(string? id, string? revision) =>
        Guid.TryParse(id, out var guid) && guid != Guid.Empty &&
        uint.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? (guid, number) : null;

    private static Uri? MicrosoftSupport(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 &&
        uri.IsDefaultPort && uri.IdnHost is ("support.microsoft.com" or "learn.microsoft.com" or "catalog.update.microsoft.com" or
            "www.catalog.update.microsoft.com" or "www.microsoft.com") ? uri : null;

    private static void Release(object? instance)
    {
        if (instance is not null && Marshal.IsComObject(instance))
            Marshal.ReleaseComObject(instance);
    }
}
