using System.Globalization;

namespace Ezlog.Core;

public static partial class IncidentBuilder
{
    private static void JoinNetworkDeviceEvidence(EventRecord[] source, Dictionary<string, List<EventRecord>> evidence,
        HashSet<string> attached)
    {
        var bootRecords = source.Where(EventCatalog.IsBootBoundary).ToArray();
        var bootTimes = bootRecords.Select(record => record.Timestamp).ToArray();
        var stages = source.Where(EventCatalog.IsWlanStage).ToArray();
        JoinWlanStages();
        JoinProfileAdapters();
        JoinDhcpAdapters();
        JoinPnpStartup();
        JoinUmdfInterruptions();

        foreach (var record in stages.Where(record => record.Id == 11001)
            .Concat(source.Where(record => EventCatalog.IsProfileBridge(record) || EventCatalog.IsUmdfStartupRetry(record))))
        {
            attached.Add(record.Key);
        }

        void JoinWlanStages()
        {
            var outcomes = source.Where(EventCatalog.IsWlanOutcome).Where(record => WlanAttempt(record) is not null)
                .ToLookup(record => WlanAttempt(record)!.Value);
            foreach (var stage in stages)
            {
                if (WlanAttempt(stage) is not { } identity)
                    continue;

                var matching = outcomes[identity].Where(record => record.Id == (stage.Id == 11001 ? 8001 : 8002) &&
                    record.Timestamp >= stage.Timestamp && Within(record, stage, TimeSpan.FromSeconds(30))).Take(2).ToArray();
                if (matching.Length == 1)
                    AddEvidence(matching[0], stage, evidence, attached);
            }
        }

        void JoinProfileAdapters()
        {
            var bridges = source.Where(EventCatalog.IsProfileBridge).ToLookup(record => EventCatalog.NetworkGuid(record, "ProfileGuid"));
            var assessments = source.Where(EventCatalog.IsNetworkReachability).ToLookup(record => EventCatalog.NetworkGuid(record, "InterfaceGuid"));
            foreach (var transition in source.Where(EventCatalog.IsProfileTransition))
            {
                if (EventCatalog.NetworkGuid(transition, "Guid") is not { } profile)
                    continue;

                var matches = bridges[profile].Where(record => Within(transition, record, TimeSpan.FromSeconds(5)))
                    .Select(record => (Record: record, Adapter: EventCatalog.NetworkGuid(record, "InterfaceGuid")))
                    .Where(match => match.Adapter is not null).GroupBy(match => match.Adapter).Take(2).ToArray();
                if (matches.Length != 1)
                    continue;

                var bridge = matches[0].MinBy(match => (match.Record.Timestamp - transition.Timestamp).Duration()).Record;
                AddContext(transition, bridge);
                var nearbyAssessment = assessments[matches[0].Key].Where(record => Within(transition, record, TimeSpan.FromSeconds(30)))
                    .Take(2).ToArray();
                if (nearbyAssessment.Length == 1)
                    AddContext(transition, nearbyAssessment[0]);
            }
        }

        void JoinDhcpAdapters()
        {
            var associations = stages.Where(record => record.Id == 11001)
                .ToLookup(record => EventCatalog.NetworkMac(record, "LocalMac"), StringComparer.Ordinal);
            foreach (var timeout in source.Where(EventCatalog.IsDhcpFailure))
            {
                if (EventCatalog.DhcpMac(timeout) is not { } mac)
                    continue;

                var matches = associations[mac].Where(record => record.Timestamp <= timeout.Timestamp &&
                    Within(timeout, record, TimeSpan.FromMinutes(2))).GroupBy(record => EventCatalog.NetworkGuid(record, "DeviceGuid"))
                    .Take(2).ToArray();
                if (matches.Length == 1 && matches[0].Key is not null)
                    AddContext(timeout, matches[0].Last());
            }
        }

        void JoinPnpStartup()
        {
            var retries = source.Where(EventCatalog.IsUmdfStartupRetry).ToArray();
            var starts = source.Where(EventCatalog.IsPnpStartOutcome)
                .ToLookup(record => EventCatalog.Field(record, "DeviceInstanceId"), StringComparer.OrdinalIgnoreCase);
            var warnings = source.Where(EventCatalog.IsPnpDriverLoadFailure)
                .ToLookup(record => EventCatalog.Field(record, "DriverName"), StringComparer.OrdinalIgnoreCase);
            foreach (var warning in warnings.SelectMany(group => group))
            {
                if (EventCatalog.IsUmdfReflectorLoadFailure(warning) && BootIndex(warning) is >= 0 and var bootIndex &&
                    Within(warning, bootRecords[bootIndex], TimeSpan.FromMinutes(2)))
                {
                    var retry = retries.Where(record => Within(warning, record, TimeSpan.FromSeconds(30)))
                        .MinBy(record => (record.Timestamp - warning.Timestamp).Duration());
                    if (retry is not null)
                    {
                        AddContext(warning, bootRecords[bootIndex]);
                        AddContext(warning, retry);
                    }
                }

                if (EventCatalog.Field(warning, "DriverName") is not { } device)
                    continue;

                var nextWarning = warnings[device].FirstOrDefault(record => record.Timestamp > warning.Timestamp);
                var outcome = starts[device].Where(record => record.Timestamp > warning.Timestamp &&
                    (nextWarning is null || record.Timestamp < nextWarning.Timestamp) &&
                    Within(warning, record, TimeSpan.FromMinutes(2))).Take(2).ToArray();
                if (outcome.Length > 0 && (outcome.Length == 1 || outcome[0].Timestamp < outcome[1].Timestamp))
                    AddContext(warning, outcome[0]);
            }
        }

        void JoinUmdfInterruptions()
        {
            var interruptions = source.Where(EventCatalog.IsUmdfInterruption).ToArray();
            var hosts = interruptions.Where(record => record.Id == 10110)
                .ToLookup(record => EventCatalog.NetworkGuid(record, "LifetimeId"));
            foreach (var device in interruptions.Where(record => record.Id == 10111))
            {
                if (EventCatalog.NetworkGuid(device, "LifetimeId") is not { } lifetime)
                    continue;

                var matching = hosts[lifetime].Where(record => Within(device, record, TimeSpan.FromSeconds(5))).Take(2).ToArray();
                if (matching.Length == 1)
                {
                    AddContext(device, matching[0]);
                    attached.Add(matching[0].Key);
                }
            }
        }

        int BootIndex(EventRecord record)
        {
            var position = Array.BinarySearch(bootTimes, record.Timestamp);
            return position >= 0 ? position : ~position - 1;
        }

        bool Within(EventRecord left, EventRecord right, TimeSpan window) =>
            (left.Timestamp - right.Timestamp).Duration() <= window && BootIndex(left) == BootIndex(right) &&
            (!EventCatalog.Equal(left.Channel, right.Channel) || left.Generation == right.Generation);

        void AddContext(EventRecord primary, EventRecord supporting)
        {
            if (!evidence.TryGetValue(primary.Key, out var records))
            {
                records = [];
                evidence.Add(primary.Key, records);
            }

            records.Add(supporting);
        }
    }

    private static (Guid Interface, ulong Connection)? WlanAttempt(EventRecord record)
    {
        if (EventCatalog.NetworkGuid(record, EventCatalog.IsWlanOutcome(record) ? "InterfaceGuid" : "DeviceGuid") is not { } adapter ||
            EventCatalog.Field(record, "ConnectionId") is not { } pointer)
        {
            return null;
        }

        var parsed = pointer.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? ulong.TryParse(pointer.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var connection)
            : ulong.TryParse(pointer, NumberStyles.None, CultureInfo.InvariantCulture, out connection);
        return parsed && connection != 0 ? (adapter, connection) : null;
    }
}
