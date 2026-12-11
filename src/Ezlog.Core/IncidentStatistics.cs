using System.Globalization;

namespace Ezlog.Core;

public sealed record StatisticContributor(string? EntityKey, string Label, int Count, DateTimeOffset Latest,
    IReadOnlyList<string> IncidentKeys);

public sealed record StatisticBucket(DateRange Range, string Label, int Count, IReadOnlyList<string> IncidentKeys);

public sealed record NearbyMatch(string IncidentKey, string NearbyIncidentKey, TimeSpan Offset);

public sealed record NearbyEvidenceGroup(IReadOnlyList<Incident> Incidents, IReadOnlyList<NearbyMatch> Matches);

public sealed record NearbyStatistic(string Kind, int Count, int Before, int After,
    IReadOnlyList<NearbyMatch> Matches, int? FullyCovered, IReadOnlyList<NearbyEvidenceGroup> Groups);

public sealed record StatisticSignature(string Label, int Count, IReadOnlyList<string> IncidentKeys);

public sealed record RecoveryMatch(string StartKey, string EndKey, TimeSpan Duration, string Kind, string Outcome);

public sealed record RecoveryStatistic(IReadOnlyList<RecoveryMatch> Completed, int Unknown,
    TimeSpan? Median, TimeSpan? Longest);

public sealed record StatisticComparison(DateRange CurrentRange, DateRange PreviousRange,
    int CurrentCount, int PreviousCount, int CurrentAffectedDays, int PreviousAffectedDays,
    IReadOnlyList<string> CurrentIncidentKeys, IReadOnlyList<string> PreviousIncidentKeys);

public sealed record StatisticBurst(TimeSpan Window, DateTimeOffset First, DateTimeOffset Last,
    int Count, IReadOnlyList<string> IncidentKeys);

public sealed record StatisticChange(string MarkerKey, string Label, DateTimeOffset Timestamp,
    DateRange BeforeRange, DateRange AfterRange, IReadOnlyList<string> BeforeKeys, IReadOnlyList<string> AfterKeys);

public sealed record StatisticsReport(
    int Count,
    int AffectedDays,
    DateTimeOffset? First,
    DateTimeOffset? Latest,
    IReadOnlyList<string> IncidentKeys,
    IReadOnlyList<StatisticContributor> Contributors,
    IReadOnlyList<StatisticBucket> Buckets,
    IReadOnlyList<NearbyStatistic> Nearby,
    IReadOnlyList<StatisticSignature> Signatures,
    RecoveryStatistic Recovery,
    StatisticComparison? Comparison,
    StatisticBurst? Burst,
    IReadOnlyList<StatisticChange> Changes,
    IReadOnlyList<TimelineBurst> EventGroups);

public static class IncidentStatistics
{
    public static readonly TimeSpan NearbyWindow = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan BurstWindow = TimeSpan.FromMinutes(15);

    public static StatisticsReport Build(IReadOnlyList<Incident> incidents, DateRange range, string category,
        string? entityKey, TimeZoneInfo timeZone, string? kind = null, IReadOnlyList<SourceCoverage>? coverage = null,
        DateRange? loadedRange = null, bool unknownEntity = false, IReadOnlySet<IncidentSeverity>? severities = null)
    {
        var all = incidents.DistinctBy(item => item.Key, StringComparer.OrdinalIgnoreCase)
            .OrderBy(item => item.Timestamp).ToArray();
        bool InEntity(Incident item) =>
            (string.IsNullOrEmpty(category) || EventCatalog.Equal(item.Category, category)) &&
            (!unknownEntity || item.EntityKey is null) &&
            (entityKey is null || StringComparer.OrdinalIgnoreCase.Equals(item.EntityKey, entityKey));
        var scope = all.Where(InEntity).ToArray();
        var classified = scope.Where(item => kind is null || EventCatalog.Equal(item.Kind, kind)).ToArray();
        var series = severities is null ? classified : classified.Where(item => IncidentSeverityClassifier.Matches(item, severities)).ToArray();
        var selected = series.Where(item => range.Contains(item.Timestamp)).ToArray();
        var windowContext = new CoverageWindow(coverage, loadedRange);
        var channels = SeriesChannels(category, kind, entityKey, classified);
        var eventGroups = GroupEvents(selected, timeZone);
        return new StatisticsReport(
            selected.Length,
            AffectedDays(selected, timeZone),
            selected.Length > 0 ? selected[0].Timestamp : null,
            selected.Length > 0 ? selected[^1].Timestamp : null,
            Keys(selected),
            Contributors(selected),
            Buckets(selected, range, timeZone),
            Nearby(all, selected, windowContext, eventGroups, timeZone),
            Signatures(selected),
            Recovery(scope.Where(item => range.Contains(item.Timestamp)).ToArray(), selected, all, windowContext),
            Comparison(series, selected, range, channels, timeZone, windowContext),
            Burst(selected),
            Changes(all, series, range, channels, windowContext),
            eventGroups.Where(group => group.Incidents.Count > 1).ToArray());
    }

    private static IReadOnlyList<TimelineBurst> GroupEvents(IEnumerable<Incident> events, TimeZoneInfo zone) =>
        TimelineBurst.Group(events.OrderByDescending(item => item.Timestamp)
            .ThenBy(item => item.Key, StringComparer.Ordinal).ToArray(), zone);

    private static IReadOnlyList<StatisticContributor> Contributors(Incident[] selected) =>
        selected.GroupBy(item => item.EntityKey, StringComparer.OrdinalIgnoreCase)
            .Select(group => new StatisticContributor(group.Key, group.Last().EntityName ?? "Unknown", group.Count(),
                group.Last().Timestamp, Keys(group)))
            .OrderByDescending(item => item.Count).ThenByDescending(item => item.Latest)
            .ThenBy(item => item.Label, StringComparer.CurrentCultureIgnoreCase).ToArray();

    private static IReadOnlyList<StatisticBucket> Buckets(Incident[] selected, DateRange range, TimeZoneInfo zone)
    {
        if (range.End <= range.Start)
        {
            return [];
        }

        var span = range.End - range.Start;
        var useHours = span <= TimeSpan.FromHours(48);
        var useMonths = span > TimeSpan.FromDays(92);
        var useYears = span > TimeSpan.FromDays(366 * 3);
        var result = new List<StatisticBucket>();
        var position = 0;
        var start = range.Start;
        while (start < range.End)
        {
            var local = TimeZoneInfo.ConvertTime(start, zone);
            var date = local.Date;
            DateTimeOffset boundary;
            if (useHours)
            {
                var elapsed = TimeSpan.FromTicks(local.Ticks % TimeSpan.TicksPerHour);
                boundary = Shift(start, TimeSpan.FromHours(1) - elapsed);
            }
            else
            {
                var next = useYears
                    ? (date.Year == 9999 ? DateTime.MaxValue : new DateTime(date.Year + 1, 1, 1))
                    : useMonths
                        ? (date.Year == 9999 && date.Month == 12 ? DateTime.MaxValue : new DateTime(date.Year, date.Month, 1).AddMonths(1))
                        : (date == DateTime.MaxValue.Date ? DateTime.MaxValue : date.AddDays(1));
                boundary = LocalBoundary(next, zone);
            }

            var end = boundary > start ? Min(boundary, range.End) : range.End;
            var first = position;
            while (position < selected.Length && selected[position].Timestamp < end)
            {
                position++;
            }

            var label = local.ToString(useHours ? "ddd HH:mm" : useYears ? "yyyy" : useMonths ? "MMM yyyy" : "ddd d",
                CultureInfo.CurrentCulture);
            result.Add(new(new(start, end), label, position - first, Keys(selected[first..position])));
            start = end;
        }

        if (useHours)
        {
            var repeated = result.GroupBy(item => item.Label).Where(group => group.Count() > 1)
                .Select(group => group.Key).ToHashSet(StringComparer.Ordinal);
            for (var index = 0; index < result.Count; index++)
            {
                var bucket = result[index];
                if (repeated.Contains(bucket.Label))
                {
                    var offset = TimeZoneInfo.ConvertTime(bucket.Range.Start, zone).ToString("zzz", CultureInfo.InvariantCulture);
                    result[index] = bucket with { Label = $"{bucket.Label} ({offset})" };
                }
            }
        }

        return result;
    }

    private static DateTimeOffset LocalBoundary(DateTime local, TimeZoneInfo zone)
    {
        if (local == DateTime.MaxValue)
        {
            return DateTimeOffset.MaxValue;
        }

        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        while (zone.IsInvalidTime(local))
        {
            local = local.AddMinutes(1);
        }

        var offset = zone.IsAmbiguousTime(local) ? zone.GetAmbiguousTimeOffsets(local).Max() : zone.GetUtcOffset(local);
        return new(local, offset);
    }

    private static IReadOnlyList<NearbyStatistic> Nearby(Incident[] all, Incident[] selected, CoverageWindow coverage,
        IReadOnlyList<TimelineBurst> eventGroups, TimeZoneInfo zone)
    {
        var candidates = all.Where(IsNearbyCandidate).Where(item => !IncidentAnalysis.IsDelayedGraphicsReport(item)).ToArray();
        var targets = selected.Where(item => !IncidentAnalysis.IsDelayedGraphicsReport(item)).ToArray();
        var matches = new Dictionary<string, List<NearbyMatch>>(StringComparer.Ordinal);
        var channels = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var first = 0;
        foreach (var target in targets)
        {
            var lower = Shift(target.Timestamp, -NearbyWindow);
            var upper = Shift(target.Timestamp, NearbyWindow);
            while (first < candidates.Length && candidates[first].Timestamp < lower)
            {
                first++;
            }

            for (var index = first; index < candidates.Length && candidates[index].Timestamp <= upper; index++)
            {
                var neighbor = candidates[index];
                if (EventCatalog.Equal(target.Key, neighbor.Key) ||
                    neighbor.Records.Any(record => target.Records.Any(own => EventCatalog.Equal(own.Key, record.Key))))
                {
                    continue;
                }

                if (!matches.TryGetValue(neighbor.Kind, out var group))
                {
                    group = [];
                    matches.Add(neighbor.Kind, group);
                    channels.Add(neighbor.Kind, new(StringComparer.OrdinalIgnoreCase));
                }

                group.Add(new(target.Key, neighbor.Key, neighbor.Timestamp - target.Timestamp));
                if (neighbor.Records.FirstOrDefault() is { } primary)
                {
                    channels[neighbor.Kind].Add(primary.Channel);
                }
            }
        }

        if (matches.Count == 0)
            return [];

        var sourceGroups = GroupKeyByIncident(eventGroups);
        var neighborGroups = GroupKeyByIncident(GroupEvents(all, zone));
        var incidentsByKey = all.ToDictionary(item => item.Key);
        return matches.Select(entry =>
        {
            var group = entry.Value.GroupBy(match => match.IncidentKey).ToArray();
            return new NearbyStatistic(entry.Key, group.Length,
                group.Count(items => items.Any(item => item.Offset < TimeSpan.Zero)),
                group.Count(items => items.Any(item => item.Offset > TimeSpan.Zero)),
                entry.Value,
                coverage.IsKnown
                    ? targets.Count(item => coverage.Covers(new(Shift(item.Timestamp, -NearbyWindow),
                        Shift(item.Timestamp, NearbyWindow + TimeSpan.FromTicks(1))), channels[entry.Key]))
                    : null,
                entry.Value.GroupBy(match => (sourceGroups[match.IncidentKey], neighborGroups[match.NearbyIncidentKey]))
                    .Select(items =>
                    {
                        var pairs = items.OrderBy(match => match.Offset.Duration()).ToArray();
                        var events = pairs.SelectMany(match => new[] { match.IncidentKey, match.NearbyIncidentKey })
                            .Distinct().Select(key => incidentsByKey[key]).OrderBy(item => item.Timestamp).ToArray();
                        return new NearbyEvidenceGroup(events, pairs);
                    })
                    .OrderByDescending(items => items.Incidents[^1].Timestamp).ToArray());
        }).OrderByDescending(item => item.Count).ThenBy(item => item.Kind, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static Dictionary<string, string> GroupKeyByIncident(IReadOnlyList<TimelineBurst> groups) =>
        groups.SelectMany(group => group.Incidents.Select(item => (item.Key, GroupKey: group.Key)))
            .ToDictionary(item => item.Key, item => item.GroupKey);

    private static bool IsNearbyCandidate(Incident item) => item.Kind is
        "Graphics driver recovery" or "Graphics engine timeout" or "Graphics driver timeout" or "Graphics diagnostic" or
        "Low virtual memory" or "Disk operation retried" or "Disk unexpectedly removed" or
        "File system error" or "Storage reset" or "Wi-Fi disconnected" or "Wi-Fi connection failed" or "Network disconnected" or
        "Wi-Fi association failed" or "Wi-Fi security failed" or EventCatalog.DnsLookupTimeout or EventCatalog.DhcpAddressUnavailable or
        "Internet reachability changed" or "Unexpected restart" or "Stop error" or "Sleep started" or "Resumed from sleep" or
        "Standby started" or "Standby ended" or "Wake details" or "Update installed" or "Update failed" or
        "Device driver interrupted" or "Device driver problem" or "Uncorrected hardware error" or "Corrected hardware error";

    private static IReadOnlyList<StatisticSignature> Signatures(Incident[] selected)
    {
        return selected.Select(item => (Event: item, Label: Signature(item)))
            .Where(item => item.Label is not null).GroupBy(item => item.Label!, StringComparer.OrdinalIgnoreCase)
            .Select(group => new StatisticSignature(group.Key, group.Count(), group.Select(item => item.Event.Key).ToArray()))
            .OrderByDescending(item => item.Count).ThenBy(item => item.Label, StringComparer.CurrentCultureIgnoreCase).ToArray();

        static string? Signature(Incident incident)
        {
            var primary = incident.Records.FirstOrDefault();
            if (primary is null)
            {
                return null;
            }

            (string Label, string? Value)[] known = incident.Kind switch
            {
                "App crash" => [("App version", EventCatalog.Field(primary, "AppVersion")),
                    ("Faulting module", EventCatalog.Field(primary, "ModuleName")),
                    ("Exception code", EventCatalog.Field(primary, "ExceptionCode"))],
                "App hang" => [("App version", EventCatalog.Field(primary, "AppVersion")), ("Hang type", EventCatalog.Field(primary, "HangType"))],
                "Wi-Fi disconnected" or "Wi-Fi connection failed" =>
                    [("Reason", EventCatalog.Field(primary, "Reason", "FailureReason")), ("Code", EventCatalog.Field(primary, "ReasonCode"))],
                "Update failed" => [("Error code", EventCatalog.Field(primary, "errorCode"))],
                "Protection action taken" or "Protection action failed" => [("Action", EventCatalog.Field(primary, "Action Name")),
                    ("Error code", EventCatalog.Field(primary, "Error Code"))],
                _ => []
            };
            var details = known.Where(item => item.Value is not null).Select(item => $"{item.Label}: {item.Value}").ToArray();
            return details.Length == 0 ? null : $"{incident.Kind} · {string.Join(" · ", details)}";
        }
    }

    private static RecoveryStatistic Recovery(Incident[] endpoints, Incident[] selected, Incident[] all,
        CoverageWindow coverage)
    {
        var selectedKeys = selected.Select(item => item.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var open = new Dictionary<(string Entity, string Family), Incident>();
        var ambiguous = new HashSet<(string Entity, string Family)>();
        var completed = new List<RecoveryMatch>();
        var bootBoundaries = all.SelectMany(item => item.Records.Where(EventCatalog.IsBootBoundary)
                .Select(record => record.Timestamp)
                .DefaultIfEmpty(item.Kind == "Unexpected restart" ? item.Timestamp : DateTimeOffset.MinValue))
            .Where(timestamp => timestamp != DateTimeOffset.MinValue).Distinct().Order().ToArray();
        var unknown = 0;
        foreach (var item in endpoints)
        {
            if (item.Kind == "Wake details" && selectedKeys.Contains(item.Key))
            {
                var record = item.Records.FirstOrDefault();
                if (record is not null && ReadEmbeddedTime(record, "SleepTime") is { } sleep &&
                    ReadEmbeddedTime(record, "WakeTime") is { } wake && wake > sleep && wake <= item.Timestamp &&
                    !CrossesBoot(bootBoundaries, sleep, wake))
                {
                    completed.Add(new(item.Key, item.Key, wake - sleep, "Sleep session", item.Kind));
                }
                else
                {
                    unknown++;
                }
                continue;
            }

            if (Transition(item.Kind) is not { } transition)
            {
                continue;
            }

            if (item.EntityKey is null)
            {
                if (transition.Start && selectedKeys.Contains(item.Key))
                {
                    unknown++;
                }
                continue;
            }

            var identity = (item.EntityKey.ToUpperInvariant(), transition.Family);
            if (transition.Start)
            {
                if (!open.TryAdd(identity, item))
                {
                    ambiguous.Add(identity);
                    if (selectedKeys.Contains(item.Key))
                    {
                        unknown++;
                    }
                }
                continue;
            }

            if (!open.Remove(identity, out var start))
            {
                continue;
            }

            var unsure = ambiguous.Remove(identity) || item.Timestamp <= start.Timestamp ||
                CrossesBoot(bootBoundaries, start.Timestamp, item.Timestamp) ||
                !TransitionCoverage(start, item, coverage);
            if (selectedKeys.Contains(start.Key))
            {
                if (unsure)
                {
                    unknown++;
                }
                else
                {
                    completed.Add(new(start.Key, item.Key, item.Timestamp - start.Timestamp, transition.Family, item.Kind));
                }
            }
        }

        unknown += open.Values.Count(item => selectedKeys.Contains(item.Key));
        var durations = completed.Select(item => item.Duration).Order().ToArray();
        var middle = durations.Length / 2;
        var median = durations.Length == 0 ? (TimeSpan?)null : durations.Length % 2 == 1
            ? durations[middle] : TimeSpan.FromTicks(durations[middle - 1].Ticks +
                (durations[middle].Ticks - durations[middle - 1].Ticks) / 2);
        return new(completed, unknown, median, durations.Length > 0 ? durations[^1] : null);
    }

    private static bool CrossesBoot(DateTimeOffset[] boundaries, DateTimeOffset start, DateTimeOffset end)
    {
        var match = Array.BinarySearch(boundaries, start);
        var next = match >= 0 ? match + 1 : ~match;
        return next < boundaries.Length && boundaries[next] <= end;
    }

    private static bool TransitionCoverage(Incident start, Incident end, CoverageWindow coverage)
    {
        var first = start.Records.FirstOrDefault();
        var last = end.Records.FirstOrDefault();
        if (first is null || last is null)
        {
            return false;
        }

        if (EventCatalog.Equal(first.Channel, last.Channel) &&
            !StringComparer.Ordinal.Equals(first.Generation, last.Generation))
        {
            return false;
        }

        return !coverage.IsKnown || coverage.Covers(new(start.Timestamp, Shift(end.Timestamp, TimeSpan.FromTicks(1))),
            [first.Channel, last.Channel]);
    }

    private static DateTimeOffset? ReadEmbeddedTime(EventRecord record, string name) =>
        DateTimeOffset.TryParse(EventCatalog.Field(record, name), CultureInfo.InvariantCulture,
            DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal, out var value) ? value : null;

    private static (string Family, bool Start)? Transition(string kind) => kind switch
    {
        "USB disconnected" => ("USB return", true),
        "USB connected" => ("USB return", false),
        "Wi-Fi disconnected" => ("Wi-Fi recovery", true),
        "Wi-Fi connected" => ("Wi-Fi recovery", false),
        "Network disconnected" => ("Network profile recovery", true),
        "Network connected" => ("Network profile recovery", false),
        "Standby started" => ("Standby session", true),
        "Standby ended" => ("Standby session", false),
        "Update started" => ("Update attempt", true),
        "Update installed" or "Update failed" => ("Update attempt", false),
        "Protection detection" => ("Protection action", true),
        "Protection action taken" or "Protection action failed" => ("Protection action", false),
        _ => null
    };

    private static StatisticComparison? Comparison(Incident[] series, Incident[] selected, DateRange current,
        string[] channels, TimeZoneInfo zone, CoverageWindow coverage)
    {
        var duration = current.End - current.Start;
        if (duration <= TimeSpan.Zero)
        {
            return null;
        }

        var prior = new DateRange(Shift(current.Start, -duration), current.Start);
        if (prior.End - prior.Start != duration || !coverage.Covers(new(prior.Start, current.End), channels))
        {
            return null;
        }

        var previous = series.Where(item => prior.Contains(item.Timestamp)).ToArray();
        return new(current, prior, selected.Length, previous.Length, AffectedDays(selected, zone),
            AffectedDays(previous, zone), Keys(selected), Keys(previous));
    }

    private static StatisticBurst? Burst(Incident[] selected)
    {
        var first = 0;
        var bestFirst = 0;
        var bestCount = 0;
        for (var last = 0; last < selected.Length; last++)
        {
            while (selected[last].Timestamp - selected[first].Timestamp >= BurstWindow)
            {
                first++;
            }

            if (last - first + 1 >= bestCount)
            {
                bestFirst = first;
                bestCount = last - first + 1;
            }
        }

        return bestCount < 2 ? null : new(BurstWindow, selected[bestFirst].Timestamp,
            selected[bestFirst + bestCount - 1].Timestamp, bestCount, Keys(selected[bestFirst..(bestFirst + bestCount)]));
    }

    private static IReadOnlyList<StatisticChange> Changes(Incident[] all, Incident[] series, DateRange scope,
        string[] channels, CoverageWindow coverage)
    {
        var result = new List<StatisticChange>();
        var minimum = TimeSpan.FromHours(1);
        foreach (var marker in all.Where(item => scope.Contains(item.Timestamp) &&
                     item.Kind is "Update installed" or "Unexpected restart").Reverse().Take(8))
        {
            var beforeSpan = marker.Timestamp - scope.Start;
            var afterSpan = scope.End - marker.Timestamp;
            var interval = beforeSpan < afterSpan ? beforeSpan : afterSpan;
            interval = interval < TimeSpan.FromDays(1) ? interval : TimeSpan.FromDays(1);
            if (interval < minimum)
            {
                continue;
            }

            var before = new DateRange(marker.Timestamp.Subtract(interval), marker.Timestamp);
            var after = new DateRange(marker.Timestamp, marker.Timestamp.Add(interval));
            if (coverage.Covers(new(before.Start, after.End), channels))
            {
                result.Add(new(marker.Key, marker.Title, marker.Timestamp, before, after,
                    Keys(series.Where(item => item.Key != marker.Key && before.Contains(item.Timestamp))),
                    Keys(series.Where(item => item.Key != marker.Key && after.Contains(item.Timestamp)))));
            }
        }

        return result;
    }

    private static string[] SeriesChannels(string category, string? kind, string? entity, Incident[] series)
    {
        if (EventCatalog.Equal(category, Categories.Apps))
        {
            return ["Application"];
        }

        if (EventCatalog.Equal(category, Categories.Devices) && (kind is "USB connected" or "USB disconnected" ||
            series.Length > 0 && series.All(item => item.Kind is "USB connected" or "USB disconnected") && entity is not null))
        {
            return ["ezlog/Device"];
        }

        if (EventCatalog.Equal(category, Categories.Devices))
        {
            if (kind is not null && EventCatalog.Equal(kind, EventCatalog.DeviceSoftwareInstalled) ||
                entity is not null && series.Length > 0 && series.All(item => item.Kind == EventCatalog.DeviceSoftwareInstalled))
            {
                return [EventCatalog.DeviceSetupLog];
            }

            string[] required = ["System", "Microsoft-Windows-Kernel-PnP/Configuration", "ezlog/Device"];
            return series.Any(item => item.Kind == EventCatalog.DeviceSoftwareInstalled)
                ? [..required, EventCatalog.DeviceSetupLog]
                : required;
        }

        if (EventCatalog.Equal(category, Categories.Network))
        {
            if (kind == EventCatalog.DnsLookupTimeout || entity?.StartsWith("dns-name:", StringComparison.OrdinalIgnoreCase) == true)
                return ["System"];
            if (kind == EventCatalog.DhcpAddressUnavailable || entity?.StartsWith("dhcp-adapter:", StringComparison.OrdinalIgnoreCase) == true)
                return [EventCatalog.DhcpLog];
            if (kind is "Wi-Fi connected" or "Wi-Fi disconnected" or "Wi-Fi connection failed" or "Wi-Fi association failed" or "Wi-Fi security failed" ||
                entity?.StartsWith("wlan:", StringComparison.OrdinalIgnoreCase) == true)
                return ["Microsoft-Windows-WLAN-AutoConfig/Operational"];
            if (kind is "Network connected" or "Network disconnected" || entity?.StartsWith("network-profile:", StringComparison.OrdinalIgnoreCase) == true)
                return ["Microsoft-Windows-NetworkProfile/Operational"];
            if (kind == "Internet reachability changed" || entity?.StartsWith("ncsi:", StringComparison.OrdinalIgnoreCase) == true)
                return ["Microsoft-Windows-NCSI/Operational"];

            string[] required = ["System", "Microsoft-Windows-WLAN-AutoConfig/Operational", "Microsoft-Windows-NetworkProfile/Operational",
                "Microsoft-Windows-NCSI/Operational"];
            return series.Any(item => item.Kind == EventCatalog.DhcpAddressUnavailable) ? [..required, EventCatalog.DhcpLog] : required;
        }

        if (EventCatalog.Equal(category, Categories.Updates))
        {
            if (kind == EventCatalog.AppxFailureKind || entity?.StartsWith("appx:", StringComparison.OrdinalIgnoreCase) == true)
                return [EventCatalog.AppxLog];

            string[] required = ["System", "Microsoft-Windows-WindowsUpdateClient/Operational", "Application"];
            return series.Any(item => item.Kind == EventCatalog.AppxFailureKind) ? [..required, EventCatalog.AppxLog] : required;
        }

        return category switch
        {
            Categories.Display or Categories.Memory or Categories.Hardware => ["System", "Application"],
            Categories.Storage or Categories.Power => ["System"],
            Categories.Printing => ["Microsoft-Windows-PrintService/Admin", "Microsoft-Windows-PrintService/Operational"],
            Categories.Protection => ["Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-CodeIntegrity/Operational"],
            _ => []
        };
    }

    private static string[] Keys(IEnumerable<Incident> incidents) => incidents.Select(item => item.Key).ToArray();
    private static int AffectedDays(IEnumerable<Incident> incidents, TimeZoneInfo zone) =>
        incidents.Select(item => TimeZoneInfo.ConvertTime(item.Timestamp, zone).Date).Distinct().Count();
    private static DateTimeOffset Min(DateTimeOffset first, DateTimeOffset second) => first < second ? first : second;
    private static DateTimeOffset Shift(DateTimeOffset time, TimeSpan shift) =>
        new(Math.Clamp(time.UtcTicks + shift.Ticks, DateTimeOffset.MinValue.UtcTicks, DateTimeOffset.MaxValue.UtcTicks),
            TimeSpan.Zero);

    private sealed class CoverageWindow(IReadOnlyList<SourceCoverage>? sources, DateRange? loadedRange)
    {
        private readonly ILookup<string, SourceCoverage> _sources =
            (sources ?? []).ToLookup(source => source.Channel, StringComparer.OrdinalIgnoreCase);

        public bool IsKnown => sources is not null && loadedRange is not null;

        public bool Covers(DateRange range, IReadOnlyCollection<string> channels)
        {
            if (loadedRange is not { } loaded || range.Start < loaded.Start || range.End > loaded.End || channels.Count == 0)
            {
                return false;
            }

            return channels.All(channel => _sources[channel].Any() && _sources[channel].All(source =>
                string.IsNullOrWhiteSpace(source.Limitation) && source.OldestAvailable is { } start && start <= range.Start));
        }
    }
}
