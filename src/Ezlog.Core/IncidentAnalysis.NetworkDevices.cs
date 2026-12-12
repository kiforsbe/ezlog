namespace Ezlog.Core;

public static partial class IncidentAnalysis
{
    private static IEnumerable<Observation> NetworkDeviceCauses(Incident incident)
    {
        if (incident.Records.FirstOrDefault() is not { } primary)
            yield break;

        if (EventCatalog.IsWlanOutcome(primary) && primary.Id == 8002 || EventCatalog.IsWlanStage(primary))
        {
            foreach (var stage in incident.Records.Where(record => EventCatalog.IsWlanStage(record) && record.Id is 11002 or 11006))
            {
                var association = stage.Id == 11002;
                var title = association ? "Wi-Fi association failed" : "Wi-Fi security checks failed";
                var reason = EventCatalog.WlanStageReason(stage);
                var why = association ? "Windows recorded a failure while joining the wireless access point."
                    : "Windows recorded a failure while completing wireless security checks.";
                if (reason is not null)
                    why += $" Windows reported {reason}";
                var matched = stage.Key != primary.Key;
                if (matched)
                    why += " The failure stage and final result share an adapter and connection ID.";
                yield return new(title, matched ? CauseBasis.Corroborated : CauseBasis.Recorded, SymptomArea.Network,
                    why, incident.Key, [], [stage], FindingRole.RecordedOutcome);
            }
        }

        if (EventCatalog.IsDnsTimeout(primary))
        {
            yield return new("The configured DNS servers did not answer the lookup", CauseBasis.Recorded, SymptomArea.Network,
                "Windows sent a name lookup and timed out waiting for a response. The record leaves open whether the resolver or the network path to it was unavailable.",
                incident.Key, [], [primary], FindingRole.RecordedOutcome);
        }

        if (EventCatalog.IsDhcpFailure(primary))
        {
            var association = incident.Records.Skip(1).FirstOrDefault(EventCatalog.IsWlanStage);
            yield return association is null
                ? new("Windows did not receive a network address", CauseBasis.Recorded, SymptomArea.Network,
                    "Windows failed to acquire an address from DHCP and reported that it would retry. This event leaves the cause of the failed address request unresolved.",
                    incident.Key, [], [primary], FindingRole.RecordedOutcome)
                : new("Address assignment failed after a recent Wi-Fi association", CauseBasis.Corroborated, SymptomArea.Network,
                    "The same hardware address appears in an earlier successful Wi-Fi association and the failed DHCP request. Windows reached the wireless access point before it recorded trouble acquiring an address.",
                    incident.Key, [], [primary, association], FindingRole.RecordedOutcome);
        }

        if (EventCatalog.IsUmdfInterruption(primary) && primary.Id == 10111 &&
            incident.Records.Skip(1).FirstOrDefault(EventCatalog.IsUmdfInterruption) is { } host)
        {
            yield return new("Device went offline after its driver host failed", CauseBasis.Corroborated, null,
                "The device outage and the stopped driver host share the same host lifetime ID. The host record includes its exit code and status when Windows supplied them.",
                incident.Key, [], [host, primary]);
        }

        if (!EventCatalog.IsPnpDriverLoadFailure(primary))
            yield break;

        var boot = incident.Records.Skip(1).FirstOrDefault(EventCatalog.IsBootBoundary);
        var retry = incident.Records.Skip(1).FirstOrDefault(EventCatalog.IsUmdfStartupRetry);
        var outcome = incident.Records.Skip(1).FirstOrDefault(EventCatalog.IsPnpStartOutcome);
        if (outcome?.Id == 411)
        {
            yield return new("The same device still had a startup problem", CauseBasis.Corroborated, null,
                "After the driver load warning, Windows recorded that this exact device instance still had trouble starting. The later record contains the Device Manager problem code and driver status when available.",
                incident.Key, [], [primary, outcome], FindingRole.RecordedOutcome);
        }
        else if (boot is not null && retry is not null)
        {
            yield return outcome is not null
                ? new("The device started after a driver-framework startup delay", CauseBasis.Corroborated, null,
                    "The driver load warning appeared during boot alongside Windows' driver-framework retry. Windows later started the same device instance. This supports a temporary startup timing issue.",
                    incident.Key, [], [boot, retry, primary, outcome], MaximumSupport: FindingSupport.Moderate)
                : new("Possible driver-framework startup delay", CauseBasis.Corroborated, null,
                    "The driver load warning appeared during boot alongside Windows' driver-framework retry. The available history leaves the same device's startup outcome unresolved.",
                    incident.Key, [], [boot, retry, primary], MaximumSupport: FindingSupport.Moderate);
        }
        else if (outcome is not null)
        {
            yield return new("The same device later started", CauseBasis.Corroborated, null,
                "After the load warning, Windows successfully started this exact device instance. The two records establish the outcome and leave the reason for the first failure unresolved.",
                incident.Key, [], [primary, outcome], FindingRole.RecordedOutcome);
        }
    }
}
