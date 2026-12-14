using System.ComponentModel;
using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private static readonly StatisticGroup[] StatisticGroups =
    [
        new(Categories.Apps, "App crashes", "App crash"),
        new(Categories.Apps, "App hangs", "App hang"),
        new(Categories.Apps, "Application reports", "Application report"),
        new(Categories.Apps, ".NET app failures", ".NET app failure"),
        new(Categories.Devices, "Device activity"),
        new(Categories.Network, "Network activity"),
        new(Categories.Updates, "Windows updates"),
        new(Categories.Storage, "Storage activity"),
        new(Categories.Power, "Power and restarts"),
        new(Categories.Display, "Display"),
        new(Categories.WindowsReporting, "Windows reporting"),
        new(Categories.Memory, "Memory"),
        new(Categories.Printing, "Printing"),
        new(Categories.Protection, "Protection"),
        new(Categories.Hardware, "Hardware"),
        new(Categories.Markers, "Markers"),
        new(Categories.Other, "Other Windows records")
    ];

    private readonly HashSet<string> expandedGroups = new(StringComparer.Ordinal);
    private StatisticRowKey? statisticsSelection;
    private StatisticRowKey? renderedStatisticsSelection;
    private bool syncingStatistics;
    private CancellationTokenSource? statisticsRequest;
    private StatisticDetailQuery? statisticsQuery;
    private bool statisticsRefreshPending;

    private sealed record StatisticDetailQuery(StatisticRowKey Key, IReadOnlySet<IncidentSeverity>? Severities);

    private void SelectStatistics(string category, string entity, string kind)
    {
        var group = StatisticGroups.FirstOrDefault(item => item.Category == category && item.Kind == kind)
            ?? StatisticGroups.FirstOrDefault(item => item.Category == category && item.Kind is null);
        if (group is null)
            return;

        NavigateTo(DashboardPage.Statistics, () =>
        {
            expandedGroups.Add(group.Label);
            statisticsSelection = new StatisticRowKey(group.Label, entity, false, false);
        });
    }

    private void RefreshStatistics(bool rebuildDetail = true)
    {
        var active = incidents.Where(item => range.Contains(item.Timestamp) && MatchesEventFilters(item)).ToArray();
        var projected = new List<StatisticRow>();
        foreach (var group in StatisticGroups)
        {
            var inGroup = active.Where(item => item.Category == group.Category &&
                (group.Kind is null || item.Kind == group.Kind)).ToArray();
            if (inGroup.Length == 0)
                continue;

            var children = inGroup.GroupBy(item => item.EntityKey, StringComparer.OrdinalIgnoreCase)
                .Select(items => new
                {
                    Entity = items.Key,
                    Label = items.First().EntityName ?? "Unknown",
                    Count = items.Count(),
                    Latest = items.Max(item => item.Timestamp)
                })
                .OrderByDescending(item => item.Count).ThenByDescending(item => item.Latest)
                .ThenBy(item => item.Label, StringComparer.CurrentCultureIgnoreCase).ToArray();
            var expanded = expandedGroups.Contains(group.Label);
            var contributors = string.Join("  ·  ", children.Take(2).Select(item => $"{item.Label} ({item.Count:N0})"));
            if (children.Length > 2)
                contributors += $"  ·  +{children.Length - 2} more";
            projected.Add(new StatisticRow(new StatisticRowKey(group.Label, null, false, true), group.Category, group.Kind,
                group.Label, expanded ? $"Latest {LocalStamp(inGroup[0].Timestamp)}" : contributors,
                inGroup.Length, expanded, children.Length > 0));
            if (expanded)
            {
                foreach (var item in children)
                {
                    projected.Add(new StatisticRow(new StatisticRowKey(group.Label, item.Entity, item.Entity is null, false),
                        group.Category, group.Kind, item.Label, $"Latest {LocalStamp(item.Latest)}", item.Count, false, false));
                }
            }
        }

        syncingStatistics = true;
        try
        {
            var wanted = projected.Select(row => row.Key).ToHashSet();
            for (var index = statisticRows.Count - 1; index >= 0; index--)
            {
                if (!wanted.Contains(statisticRows[index].Key))
                    statisticRows.RemoveAt(index);
            }
            for (var index = 0; index < projected.Count; index++)
            {
                var next = projected[index];
                if (index >= statisticRows.Count || statisticRows[index].Key != next.Key)
                {
                    var existing = -1;
                    for (var later = index + 1; later < statisticRows.Count; later++)
                    {
                        if (statisticRows[later].Key == next.Key)
                        {
                            existing = later;
                            break;
                        }
                    }
                    if (existing < 0)
                        statisticRows.Insert(index, next);
                    else
                    {
                        var prior = statisticRows[existing];
                        statisticRows.RemoveAt(existing);
                        statisticRows.Insert(index, prior);
                    }
                }
                statisticRows[index].Update(next);
            }

            StatisticRow? selected = null;
            if (statisticsSelection is { } key)
            {
                selected = statisticRows.FirstOrDefault(row => row.Key == key)
                    ?? statisticRows.FirstOrDefault(row => row.Key.GroupLabel == key.GroupLabel && row.Key.IsGroup);
            }
            selected ??= statisticRows.FirstOrDefault();
            if (!ReferenceEquals(StatisticsList.SelectedItem, selected))
                StatisticsList.SelectedItem = selected;
            statisticsSelection = selected?.Key;
        }
        finally
        {
            syncingStatistics = false;
        }

        if (rebuildDetail || renderedStatisticsSelection != statisticsSelection)
            LoadStatisticsDetail(StatisticsList.SelectedItem as StatisticRow);
    }

    private void Disclosure_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string group })
            return;
        if (!expandedGroups.Add(group))
            expandedGroups.Remove(group);
        RefreshStatistics(rebuildDetail: false);
    }

    private void StatisticsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (syncingStatistics)
            return;
        var current = StatisticsList.SelectedItem as StatisticRow;
        statisticsSelection = current?.Key;
        LoadStatisticsDetail(current);
    }

    private async void LoadStatisticsDetail(StatisticRow? row)
    {
        var query = row is null ? null : new StatisticDetailQuery(row.Key, selectedSeverities);
        if (query is not null && query == statisticsQuery && statisticsRequest is not null)
        {
            // Let the active selection finish during live bursts, then calculate the latest snapshot once.
            statisticsRefreshPending = true;
            return;
        }

        CancelStatisticsDetail();
        if (row is null)
        {
            renderedStatisticsSelection = null;
            StatisticsDetail.Children.Clear();
            StatisticsDetail.Children.Add(Heading("Event statistics", title: true));
            StatisticsDetail.Children.Add(Text("No matching events are available for this range.", secondary: true));
            return;
        }

        var snapshot = incidents;
        var activeRange = range;
        var severities = selectedSeverities;
        var sourceCoverage = CurrentCoverage();
        var available = loadedRange;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        statisticsRequest = request;
        statisticsQuery = query;
        try
        {
            var analysis = await Task.Run(() =>
            {
                var report = IncidentStatistics.Build(snapshot, activeRange, row.Category,
                    row.Key.EntityKey, TimeZoneInfo.Local, row.Kind, sourceCoverage, available, row.Key.UnknownEntity,
                    severities, request.Token);
                var keys = report.IncidentKeys.ToHashSet(StringComparer.Ordinal);
                var selected = snapshot.Where(item => keys.Contains(item.Key)).ToArray();
                return (Report: report, Selected: selected,
                    Findings: IncidentAnalysis.Analyze(snapshot, selected, activeRange, request.Token));
            }, request.Token);
            if (ReferenceEquals(statisticsRequest, request) && !request.IsCancellationRequested)
                RenderStatistics(row, analysis.Report, analysis.Selected, snapshot, analysis.Findings);
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            if (!ReferenceEquals(statisticsRequest, request) || request.IsCancellationRequested)
                return;
            StatisticsDetail.Children.Clear();
            StatisticsDetail.Children.Add(Text("Statistics could not be calculated for this selection."));
        }
        finally
        {
            if (ReferenceEquals(statisticsRequest, request))
            {
                statisticsRequest = null;
                statisticsQuery = null;
                if (statisticsRefreshPending && !lifetime.IsCancellationRequested)
                    LoadStatisticsDetail(StatisticsList.SelectedItem as StatisticRow);
            }
        }
    }

    private void CancelStatisticsDetail()
    {
        statisticsRequest?.Cancel();
        statisticsRequest = null;
        statisticsQuery = null;
        statisticsRefreshPending = false;
    }

    private void RenderStatistics(StatisticRow row, StatisticsReport result, IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings)
    {
        var sameSelection = renderedStatisticsSelection == row.Key;
        var scrollOffset = sameSelection ? StatisticsDetailScroll.VerticalOffset : 0;
        renderedStatisticsSelection = row.Key;
        var target = StatisticsDetail;
        target.Children.Clear();
        var title = row.Key.IsGroup ? row.Label : row.Kind switch
        {
            "App crash" => $"{row.Label} crashes",
            "App hang" => $"{row.Label} hangs",
            _ => $"{row.Label} · {row.Key.GroupLabel}"
        };
        var eventNoun = row.Kind switch
        {
            "App crash" => result.Count == 1 ? "crash" : "crashes",
            "App hang" => result.Count == 1 ? "hang" : "hangs",
            _ => result.Count == 1 ? "event" : "events"
        };
        target.Children.Add(EventHeading(title, row.Category, row.Kind, IncidentSeverity.Routine));
        target.Children.Add(Text($"{result.Count:N0} {eventNoun} across "
            + $"{result.AffectedDays:N0} {(result.AffectedDays == 1 ? "day" : "days")}"));
        if (result.First is { } first && result.Latest is { } last)
            target.Children.Add(Text($"First {LocalStamp(first)}  ·  Latest {LocalStamp(last)}", secondary: true));
        var timeline = IconButton("Open in Timeline", "\uE823");
        timeline.Click += (_, _) =>
            OpenTimeline(new DrillFilter(title, row.Category, row.Key.EntityKey,
                Kind: row.Kind, UnknownEntity: row.Key.UnknownEntity));

        if (row.Category == Categories.WindowsReporting)
            target.Children.Add(timeline);
        else
        {
            AddDiagnosticActions(target, selected, snapshot, findings, range, result, timeline);
            AddAutomaticDiagnosis(target, selected, snapshot, findings, range);
        }
        AddEventGroups(target, result);
        if (result.Buckets.Count > 0)
        {
            target.Children.Add(Heading("Events over time"));
            target.Children.Add(Chart(result.Buckets, row));
        }
        if (result.Burst is { Count: > 1 } burst)
        {
            target.Children.Add(Action($"Busiest {FormatDuration(burst.Window)}: {burst.Count} events from {LocalStamp(burst.First)}",
                (_, _) => DrillTo(burst.IncidentKeys, "Busiest interval")));
        }
        if (result.Comparison is { } comparison)
        {
            target.Children.Add(Heading("Compared with the previous period"));
            target.Children.Add(Action($"{comparison.CurrentCount:N0} this period · {comparison.PreviousCount:N0} in the previous equal-length period",
                (_, _) => DrillTo(comparison.PreviousIncidentKeys, "Previous period", comparison.PreviousRange)));
        }

        AddNearby(target, result, eventNoun);
        AddRecovery(target, result);
        AddSignatures(target, result);
        AddChanges(target, result);
        StatisticsDetailScroll.ChangeView(null, scrollOffset, null, true);
    }

    private void AddEventGroups(StackPanel target, StatisticsReport result)
    {
        if (result.EventGroups.Count == 0)
            return;

        var count = result.EventGroups.Sum(group => group.Incidents.Count);
        var groups = result.EventGroups.Count;
        var expander = new Expander
        {
            Header = Text($"{count:N0} events in {groups:N0} short {(groups == 1 ? "burst" : "bursts")}"),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        expander.Expanding += (_, _) =>
        {
            if (expander.Content is not null)
                return;
            var content = new StackPanel { Spacing = 8 };
            foreach (var group in result.EventGroups.Take(12))
            {
                var latest = group.Incidents[0];
                var earliest = group.Incidents[^1];
                var dates = $"{earliest.Timestamp.ToLocalTime():ddd d MMM, HH:mm:ss}–{latest.Timestamp.ToLocalTime():HH:mm:ss}";
                content.Children.Add(EventAction(latest, $"{group.Incidents.Count:N0} events · {dates}", (_, _) =>
                    DrillTo(group.Incidents.Select(item => item.Key), IncidentDescription.Headline(latest))));
            }
            if (groups > 12)
                content.Children.Add(Action("Open all events in bursts", (_, _) =>
                    DrillTo(result.EventGroups.SelectMany(group => group.Incidents).Select(item => item.Key), "Events in bursts")));
            expander.Content = content;
        };
        target.Children.Add(expander);
    }

    private ScrollViewer Chart(IReadOnlyList<StatisticBucket> buckets, StatisticRow row)
    {
        var max = Math.Max(1, buckets.Max(bucket => bucket.Count));
        var columns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var width = buckets.Count <= 8 ? 64 : 56;
        foreach (var bucket in buckets)
        {
            var display = new StackPanel { Width = width - 10, Spacing = 4 };
            var height = 88 * (double)bucket.Count / max;
            var area = new Grid { Height = 108 };
            var plot = new StackPanel { VerticalAlignment = VerticalAlignment.Bottom, Spacing = 2 };
            var value = Text(bucket.Count.ToString("N0"), secondary: bucket.Count == 0);
            value.TextAlignment = TextAlignment.Center;
            plot.Children.Add(value);
            var bar = new Border
            {
                Background = AccentBrush(),
                Height = height,
                CornerRadius = new CornerRadius(3, 3, 0, 0),
                Margin = new Thickness(5, 0, 5, 0)
            };
            plot.Children.Add(bar);
            area.Children.Add(plot);
            display.Children.Add(area);
            var label = Text(bucket.Label, secondary: true);
            label.FontSize = 11;
            label.TextAlignment = TextAlignment.Center;
            display.Children.Add(label);
            var button = new Button
            {
                Content = display,
                Padding = new Thickness(4),
                VerticalAlignment = VerticalAlignment.Top,
                Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
                BorderThickness = new Thickness(0)
            };
            var accessibleLabel = $"{bucket.Label}, {bucket.Count:N0} {(bucket.Count == 1 ? "event" : "events")}";
            AutomationProperties.SetName(button, accessibleLabel);
            ToolTipService.SetToolTip(button, $"{LocalStamp(bucket.Range.Start)} – {LocalStamp(bucket.Range.End)}  ·  {accessibleLabel}");
            button.Click += (_, _) => DrillTo(bucket.IncidentKeys, $"{row.Label}: {bucket.Label}", bucket.Range);
            columns.Children.Add(button);
        }
        return new ScrollViewer
        {
            Content = columns,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollMode = ScrollMode.Enabled,
            VerticalScrollMode = ScrollMode.Disabled
        };
    }

    private void AddNearby(StackPanel target, StatisticsReport result, string eventNoun)
    {
        target.Children.Add(Heading("What else happened nearby"));
        target.Children.Add(Text("Within 5 minutes of an event. Timing alone can't establish a cause.", secondary: true));
        if (result.Nearby.Count == 0)
        {
            target.Children.Add(Text("No matching nearby events in the available records.", secondary: true));
            return;
        }

        foreach (var nearby in result.Nearby)
        {
            var frequency = result.Count == 1 ? "near the selected event" : $"near {nearby.Count:N0} of {result.Count:N0} {eventNoun}";
            var expander = new Expander
            {
                Header = Text($"{nearby.Kind} · {frequency}"),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            expander.Expanding += (_, _) =>
            {
                if (expander.Content is not null)
                    return;
                var detail = new StackPanel { Spacing = 8 };
                detail.Children.Add(Text($"Seen before {nearby.Before:N0} and after {nearby.After:N0} of the selected events.", secondary: true));
                if (nearby.FullyCovered is { } covered && covered < result.Count)
                    detail.Children.Add(Text($"Windows history covers the full window around {covered:N0} of {result.Count:N0} {eventNoun}.", secondary: true));
                foreach (var group in nearby.Groups)
                {
                    var match = group.Closest;
                    var selected = group.Incidents.First(item => item.Key == match.IncidentKey);
                    var neighbor = group.Incidents.First(item => item.Key == match.NearbyIncidentKey);
                    var selectedCount = group.SelectedCount;
                    var label = group.PairCount == 1
                        ? $"{DescribeOffset(match.Offset)} · {LocalStamp(selected.Timestamp)}"
                        : $"{group.NearbyCount:N0} occurrences · near {selectedCount:N0} {(selectedCount == 1 ? "event" : "events")}"
                            + $" · closest {DescribeOffset(match.Offset)} · {LocalStamp(group.Incidents[0].Timestamp)}";
                    detail.Children.Add(EventAction(neighbor, label, (_, _) =>
                        DrillTo(group.Incidents.Select(item => item.Key), "Nearby events",
                            new DateRange(group.Incidents[0].Timestamp, group.Incidents[^1].Timestamp.AddTicks(1)), neighbor.Key)));
                }
                if (nearby.HasMoreGroups)
                {
                    detail.Children.Add(Action("See all matching events", (_, _) =>
                        DrillTo(nearby.IncidentKeys,
                            nearby.Kind, new DateRange(range.Start - NearbyWindow, range.End + NearbyWindow))));
                }
                expander.Content = detail;
            };
            target.Children.Add(expander);
        }
    }

    private void AddRecovery(StackPanel target, StatisticsReport result)
    {
        var recovery = result.Recovery;
        if (recovery.Completed.Count == 0 && recovery.Unknown == 0)
            return;
        target.Children.Add(Heading("How long did recovery take?"));
        target.Children.Add(Text($"{recovery.Completed.Count} completed sequences · {recovery.Unknown} without a confirmed outcome", secondary: true));
        if (recovery.Median is { } median && recovery.Longest is { } longest)
            target.Children.Add(Text($"Median {FormatDuration(median)} · Longest {FormatDuration(longest)}"));
        foreach (var family in recovery.Completed.GroupBy(match => (match.Kind, match.Outcome)))
        {
            var matches = family.ToArray();
            var outcome = family.Key.Outcome;
            var familyLabel = string.IsNullOrWhiteSpace(outcome) || outcome == family.Key.Kind ? family.Key.Kind
                : $"{family.Key.Kind} · {outcome}";
            target.Children.Add(Action($"{familyLabel} ({matches.Length:N0})", (_, _) =>
                DrillTo(matches.SelectMany(match => new[] { match.StartKey, match.EndKey }), familyLabel)));
        }
    }

    private void AddSignatures(StackPanel target, StatisticsReport result)
    {
        if (result.Signatures.Count == 0)
            return;
        var content = new StackPanel { Spacing = 8 };
        foreach (var signature in result.Signatures)
            content.Children.Add(Action($"{signature.Label} ({signature.Count:N0})", (_, _) =>
                DrillTo(signature.IncidentKeys, "Matching details")));
        target.Children.Add(new Expander
        {
            Header = "Versions, error codes, and other shared details",
            Content = content,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        });
    }

    private void AddChanges(StackPanel target, StatisticsReport result)
    {
        if (result.Changes.Count == 0)
            return;
        target.Children.Add(Heading("Before and after recorded changes"));
        target.Children.Add(Text("Equal time windows around a recent update or restart.", secondary: true));
        foreach (var change in result.Changes.Take(4))
        {
            target.Children.Add(Action($"{change.Label} · {change.BeforeKeys.Count} before · {change.AfterKeys.Count} after",
                (_, _) => DrillTo(change.BeforeKeys.Concat(change.AfterKeys).Append(change.MarkerKey), "Around the recorded change",
                    new DateRange(change.BeforeRange.Start, change.AfterRange.End), change.MarkerKey)));
        }
    }

    private void DrillTo(IEnumerable<string> keys, string label, DateRange? interval = null, string? select = null) =>
        OpenTimeline(new DrillFilter(label, null, null, keys.ToHashSet(StringComparer.Ordinal), interval), select);

    private static DateTimeOffset Min(DateTimeOffset left, DateTimeOffset right) => left < right ? left : right;

    private static DateTimeOffset Max(DateTimeOffset left, DateTimeOffset right) => left > right ? left : right;

    private static Brush AccentBrush() =>
        Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var brush) && brush is Brush fill
            ? fill : new SolidColorBrush(Microsoft.UI.Colors.DodgerBlue);

    private sealed record StatisticGroup(string Category, string Label, string? Kind = null);
}

public readonly record struct StatisticRowKey(string GroupLabel, string? EntityKey, bool UnknownEntity, bool IsGroup);

public sealed class StatisticRow : INotifyPropertyChanged
{
    internal StatisticRow(StatisticRowKey key, string category, string? kind, string label,
        string preview, int count, bool expanded, bool hasChildren)
    {
        Key = key;
        Category = category;
        Kind = kind;
        Label = label;
        Preview = preview;
        Count = count;
        Expanded = expanded;
        HasChildren = hasChildren;
    }

    public StatisticRowKey Key { get; }
    public string Category { get; }
    public string? Kind { get; }
    public string Label { get; }
    public string Preview { get; private set; }
    public int Count { get; private set; }
    public bool Expanded { get; private set; }
    public bool HasChildren { get; private set; }
    public string CountText => Count.ToString("N0");
    public string AccessibleName => $"{Label}, {CountText} events, {Preview}";
    public string Chevron => Expanded ? "\uE70D" : "\uE76C";
    public string DisclosureName => $"{(Expanded ? "Collapse" : "Expand")} {Label}";
    public string DisclosureTag => Key.GroupLabel;
    public Visibility PreviewVisibility => Preview.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    public Visibility DisclosureVisibility => Key.IsGroup && HasChildren ? Visibility.Visible : Visibility.Collapsed;
    public global::Windows.UI.Text.FontWeight Weight => Key.IsGroup
        ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal;

    public event PropertyChangedEventHandler? PropertyChanged;

    internal void Update(StatisticRow next)
    {
        if (Preview != next.Preview)
        {
            Preview = next.Preview;
            Changed(nameof(Preview));
            Changed(nameof(PreviewVisibility));
            Changed(nameof(AccessibleName));
        }
        if (Count != next.Count)
        {
            Count = next.Count;
            Changed(nameof(CountText));
            Changed(nameof(AccessibleName));
        }
        if (Expanded != next.Expanded)
        {
            Expanded = next.Expanded;
            Changed(nameof(Chevron));
            Changed(nameof(DisclosureName));
        }
    }

    private void Changed(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
