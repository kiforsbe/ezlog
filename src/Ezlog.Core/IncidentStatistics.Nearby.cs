using System.Collections;

namespace Ezlog.Core;

public static partial class IncidentStatistics
{
    private static IReadOnlyList<NearbyStatistic> Nearby(Incident[] all, Incident[] selected, CoverageWindow coverage,
        IReadOnlyList<TimelineBurst> eventGroups, TimeZoneInfo zone, CancellationToken token)
    {
        var candidatesByKind = all.Where(item => IsNearbyCandidate(item) && !IncidentAnalysis.IsDelayedGraphicsReport(item))
            .GroupBy(item => item.Kind).ToArray();
        var targets = selected.Where(item => item.Category != Categories.WindowsReporting &&
            !IncidentAnalysis.IsDelayedGraphicsReport(item)).ToArray();
        if (targets.Length == 0 || candidatesByKind.Length == 0)
            return [];

        var boots = BootBoundaries(all);
        var sourceGroups = GroupKeyByIncident(eventGroups);
        var neighborGroups = GroupKeyByIncident(GroupEvents(all, zone));
        var result = new List<NearbyStatistic>();
        foreach (var kind in candidatesByKind)
        {
            token.ThrowIfCancellationRequested();
            var candidates = kind.ToArray();
            var timestamps = candidates.Select(item => item.Timestamp).ToArray();
            var byIncident = candidates.Select((item, index) => (item.Key, Index: index))
                .ToDictionary(item => item.Key, item => item.Index, StringComparer.OrdinalIgnoreCase);
            var byRecord = candidates.SelectMany((item, index) => item.Records.Select(record => (record.Key, Index: index)))
                .ToLookup(item => item.Key, item => item.Index, StringComparer.OrdinalIgnoreCase);
            var runs = new MatchRuns(candidates);
            var excluded = new List<int>();
            var total = 0;
            var before = 0;
            var after = 0;
            foreach (var target in targets)
            {
                token.ThrowIfCancellationRequested();
                var middle = LowerBound(timestamps, target.Timestamp);
                var afterMiddle = LowerBound(timestamps, target.Timestamp, inclusive: false);
                var boot = LowerBound(boots, target.Timestamp, inclusive: false);
                var first = LowerBound(timestamps, Shift(target.Timestamp, -NearbyWindow));
                var end = LowerBound(timestamps, Shift(target.Timestamp, NearbyWindow), inclusive: false);
                if (boot > 0)
                    first = Math.Max(first, LowerBound(timestamps, boots[boot - 1]));
                if (boot < boots.Length)
                    end = Math.Min(end, LowerBound(timestamps, boots[boot]));
                if (first >= end)
                    continue;

                // Remove the target itself and any incidents backed by the same Windows record.
                excluded.Clear();
                if (byIncident.TryGetValue(target.Key, out var own) && own >= first && own < end)
                    excluded.Add(own);
                foreach (var record in target.Records)
                    foreach (var index in byRecord[record.Key])
                        if (index >= first && index < end)
                            excluded.Add(index);

                excluded.Sort();
                var hasBefore = false;
                var hasAfter = false;
                var countBefore = runs.Count;
                foreach (var index in excluded)
                {
                    if (index < first)
                        continue;
                    Add(first, index);
                    first = index + 1;
                }
                Add(first, end);

                if (runs.Count != countBefore)
                    total++;
                if (hasBefore)
                    before++;
                if (hasAfter)
                    after++;

                void Add(int from, int to)
                {
                    if (from >= to)
                        return;
                    runs.Add(target, from, to);
                    hasBefore |= from < middle;
                    hasAfter |= to > afterMiddle;
                }
            }

            if (total == 0)
                continue;

            var (matchedTargets, matchedNeighbors) = runs.Members(token);
            var channels = matchedNeighbors.Select(item => item.Records.FirstOrDefault()?.Channel)
                .OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            var (groups, hasMoreGroups) = runs.GroupPreview(sourceGroups, neighborGroups, timestamps, token);
            int? fullyCovered = coverage.IsKnown
                ? targets.Count(item => coverage.Covers(new(Shift(item.Timestamp, -NearbyWindow),
                    Shift(item.Timestamp, NearbyWindow + TimeSpan.FromTicks(1))), channels))
                : null;
            result.Add(new NearbyStatistic(kind.Key, total, before, after, runs, fullyCovered, groups,
                Keys(matchedTargets.Concat(matchedNeighbors).DistinctBy(item => item.Key)), hasMoreGroups));
        }

        return result.OrderByDescending(item => item.Count).ThenBy(item => item.Kind, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static int LowerBound(DateTimeOffset[] sorted, DateTimeOffset time, bool inclusive = true)
    {
        var first = 0;
        var end = sorted.Length;
        while (first < end)
        {
            var middle = first + (end - first) / 2;
            if (sorted[middle] < time || (!inclusive && sorted[middle] == time))
                first = middle + 1;
            else
                end = middle;
        }
        return first;
    }

    // A dense window stores ranges of candidate indices, with holes only for shared evidence.
    // Enumerate the original pairs on demand for the diagnostic bundle format.
    private sealed class MatchRuns(Incident[] candidates) : IReadOnlyList<NearbyMatch>
    {
        private readonly List<Run> runs = [];
        public int Count { get; private set; }

        internal void Add(Incident target, int first, int end)
        {
            runs.Add(new(target, first, end, Count));
            Count += end - first;
        }

        internal (Incident[] Targets, Incident[] Neighbors) Members(CancellationToken token)
        {
            var targets = new List<Incident>();
            foreach (var run in runs)
            {
                token.ThrowIfCancellationRequested();
                if (targets.Count == 0 || targets[^1].Key != run.Target.Key)
                    targets.Add(run.Target);
            }
            var neighbors = new List<Incident>();
            var end = 0;
            foreach (var run in runs.OrderBy(run => run.First))
            {
                token.ThrowIfCancellationRequested();
                for (var index = Math.Max(end, run.First); index < run.End; index++)
                    neighbors.Add(candidates[index]);
                end = Math.Max(end, run.End);
            }
            return (targets.ToArray(), neighbors.ToArray());
        }

        internal (NearbyEvidenceGroup[] Groups, bool HasMore) GroupPreview(Dictionary<string, string> sourceGroups,
            Dictionary<string, string> neighborGroups, DateTimeOffset[] timestamps, CancellationToken token)
        {
            const int previewLimit = 20;
            // Filtering an ordered Timeline burst to eligible candidates preserves its contiguous span.
            var groupKeys = candidates.Select(item => neighborGroups[item.Key]).ToArray();
            var bounds = groupKeys.Select((key, index) => (key, index)).GroupBy(item => item.key)
                .ToDictionary(group => group.Key, group => (First: group.First().index, End: group.Last().index + 1));
            // Merge each run's burst groups from newest to oldest and stop at the preview limit.
            var newest = new PriorityQueue<(int Run, int Last), (long Time, int Run, int Candidate)>();
            for (var index = 0; index < runs.Count; index++)
            {
                token.ThrowIfCancellationRequested();
                Enqueue(index, runs[index].End - 1);
            }

            var preview = new Dictionary<(string Source, string Neighbor), MatchRuns>();
            var hasMore = false;
            while (newest.TryDequeue(out var entry, out _))
            {
                token.ThrowIfCancellationRequested();
                var run = runs[entry.Run];
                var neighbor = groupKeys[entry.Last];
                var key = (sourceGroups[run.Target.Key], neighbor);
                if (!preview.ContainsKey(key))
                {
                    if (preview.Count == previewLimit)
                    {
                        hasMore = true;
                        break;
                    }
                    preview.Add(key, new MatchRuns(candidates));
                }

                var previous = bounds[neighbor].First - 1;
                if (previous >= run.First)
                    Enqueue(entry.Run, previous);
            }

            // Recover all contributing ranges for the displayed groups, including older members.
            var selected = preview.ToLookup(item => item.Key.Source);
            foreach (var run in runs)
            {
                token.ThrowIfCancellationRequested();
                foreach (var item in selected[sourceGroups[run.Target.Key]])
                {
                    var (first, end) = bounds[item.Key.Neighbor];
                    first = Math.Max(first, run.First);
                    end = Math.Min(end, run.End);
                    if (first < end)
                        item.Value.Add(run.Target, first, end);
                }
            }
            return (preview.Values.Select(group =>
            {
                var (sources, neighbors) = group.Members(token);
                return new NearbyEvidenceGroup(sources.Concat(neighbors).DistinctBy(item => item.Key)
                        .OrderBy(item => item.Timestamp).ToArray(), group.Closest(timestamps, token),
                    group.Count, sources.Length, neighbors.Length);
            }).ToArray(), hasMore);

            void Enqueue(int runIndex, int last)
            {
                var latest = Math.Max(runs[runIndex].Target.Timestamp.UtcTicks, candidates[last].Timestamp.UtcTicks);
                newest.Enqueue((runIndex, last), (-latest, runIndex, last));
            }
        }

        private NearbyMatch Closest(DateTimeOffset[] timestamps, CancellationToken token)
        {
            var best = TimeSpan.MaxValue;
            Run bestRun = default;
            var bestIndex = 0;
            foreach (var run in runs)
            {
                token.ThrowIfCancellationRequested();
                var middle = LowerBound(timestamps, run.Target.Timestamp);
                var index = Math.Clamp(middle, run.First, run.End - 1);
                if (index > run.First && (timestamps[index - 1] - run.Target.Timestamp).Duration() <=
                    (timestamps[index] - run.Target.Timestamp).Duration())
                    index = Math.Max(run.First, LowerBound(timestamps, timestamps[index - 1]));
                var distance = (timestamps[index] - run.Target.Timestamp).Duration();
                if (distance < best)
                {
                    best = distance;
                    bestRun = run;
                    bestIndex = index;
                }
            }
            return Match(bestRun, bestIndex);
        }

        public NearbyMatch this[int index]
        {
            get
            {
                ArgumentOutOfRangeException.ThrowIfNegative(index);
                ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
                var first = 0;
                var end = runs.Count;
                while (first + 1 < end)
                {
                    var middle = first + (end - first) / 2;
                    if (runs[middle].Position <= index)
                        first = middle;
                    else
                        end = middle;
                }
                var run = runs[first];
                return Match(run, run.First + index - run.Position);
            }
        }

        public IEnumerator<NearbyMatch> GetEnumerator()
        {
            foreach (var run in runs)
                for (var index = run.First; index < run.End; index++)
                    yield return Match(run, index);
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

        private NearbyMatch Match(Run run, int index) =>
            new(run.Target.Key, candidates[index].Key, candidates[index].Timestamp - run.Target.Timestamp);

        private readonly record struct Run(Incident Target, int First, int End, int Position);
    }
}
