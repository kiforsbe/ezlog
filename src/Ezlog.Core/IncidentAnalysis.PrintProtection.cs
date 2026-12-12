namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static IEnumerable<Observation> PrintAndProtectionCauses(Incident item)
    {
        if (item.Records.FirstOrDefault() is not { } primary)
            yield break;

        if (EventCatalog.IsPrintRecord(primary))
        {
            foreach (var record in item.Records.Where(EventCatalog.IsPrintRecord))
            {
                var matchingEvidence = record.Key != primary.Key;
                var basis = matchingEvidence ? CauseBasis.Corroborated : CauseBasis.Recorded;
                var scope = matchingEvidence ? "for the same queue and job " : "";
                if (EventCatalog.PrintProcessorError(record) is > 0 and { } code)
                    yield return new("The print processor reported an error", basis, null,
                        $"The spooler recorded Win32 error {code} {scope}from the print processor.", item.Key, [],
                        matchingEvidence ? [record] : [], FindingRole.RecordedOutcome);
                if (record.Id == 824)
                    yield return new("The print filter pipeline stopped", basis, null,
                        $"Windows terminated the print filter pipeline {scope}after a fatal error.", item.Key, [],
                        matchingEvidence ? [record] : [], FindingRole.RecordedOutcome);
            }
            yield break;
        }

        if (primary.Id == 3077 && EventCatalog.IsAppControlDecision(primary))
        {
            var signatures = item.Records.Where(EventCatalog.IsAppControlSignature).ToArray();
            yield return new("App Control policy blocked the file", CauseBasis.Recorded, SymptomArea.App,
                signatures.Length == 0 ? "An enforced Windows policy prevented this file from loading."
                    : "An enforced Windows policy prevented this file from loading. Signature details come from the same policy evaluation.",
                item.Key, [], signatures);
        }

        if (EventCatalog.IsDefenderDetectionRecord(primary) && EventCatalog.DefenderDetectionId(primary) is not null)
        {
            var history = item.Records.Skip(1).Where(EventCatalog.IsDefenderDetectionRecord).ToArray();
            var outcome = EventCatalog.DefenderOutcome(primary);
            if (outcome.Kind is "Protection action taken" or "Protection action failed")
                yield return new(outcome.Title, CauseBasis.Recorded, null, outcome.Explanation, item.Key, [],
                    history, FindingRole.RecordedOutcome);

            foreach (var previous in history.Where(record => record.Id == 1117))
            {
                var previousOutcome = EventCatalog.DefenderOutcome(previous);
                if (previousOutcome.Kind == "Protection action taken" && previousOutcome.Title != outcome.Title)
                    yield return new(previousOutcome.Title, CauseBasis.Recorded, null,
                        "An earlier action record has the same Defender detection ID. " + previousOutcome.Explanation,
                        item.Key, [], [previous], FindingRole.RecordedOutcome);
            }
        }
    }
}
