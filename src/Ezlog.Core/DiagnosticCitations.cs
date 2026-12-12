using System.Text.RegularExpressions;

namespace Ezlog.Core;

public sealed partial class DiagnosticCitations(DiagnosticBundle bundle, IReadOnlySet<string> sharedReferences)
{
    private readonly Dictionary<string, DiagnosticRecord> originals = bundle.Records
        .Where(item => sharedReferences.Contains(item.Reference))
        .ToDictionary(item => item.Reference, StringComparer.Ordinal);

    public IEnumerable<DiagnosticRecord> ForCause(DiagnosticRankedCause cause) =>
        Resolve(cause.EvidenceReferences.Concat(ReferencesIn(cause.Title)).Concat(ReferencesIn(cause.Explanation)));

    public IEnumerable<DiagnosticRecord> ForText(string text) => Resolve(ReferencesIn(text));

    public static string NumberReferences(string text, IReadOnlyDictionary<string, int> numbers) =>
        EvidenceReference().Replace(text, match => numbers.TryGetValue(match.Value, out var number)
            ? $"[{number}]" : match.Value);

    private IEnumerable<DiagnosticRecord> Resolve(IEnumerable<string> references)
    {
        foreach (var reference in references.Distinct(StringComparer.Ordinal))
            if (originals.TryGetValue(reference, out var item))
                yield return item;
    }

    internal static IEnumerable<string> ReferencesIn(string text) =>
        EvidenceReference().Matches(text).Select(match => match.Value);

    [GeneratedRegex(@"\bE-[A-F0-9]{24}\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex EvidenceReference();
}
