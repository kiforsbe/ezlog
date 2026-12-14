using System.ComponentModel;
using System.Runtime.CompilerServices;
using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using global::Windows.ApplicationModel.DataTransfer;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private const int PageSize = 250;
    private int rowLimit = PageSize;
    private string? pendingTimelineKey;
    private string? shownDetailKey;
    private string? shownDetailFingerprint;
    private bool updatingTimeline;
    private readonly HashSet<string> expandedRecords = new(StringComparer.Ordinal);
    private readonly HashSet<string> expandedBursts = new(StringComparer.Ordinal);

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!ready || syncingControls)
            return;

        searchTimer?.Stop();
        searchTimer?.Start();
    }

    private void ClearFilter_Click(object sender, RoutedEventArgs e)
    {
        NavigateTo(DashboardPage.Timeline, () =>
        {
            drill = null;
            rowLimit = PageSize;
        });
    }

    private void ApplyDashboardFilter()
    {
        FilterChip.Content = drill is { } current ? $"{current.Label} ×" : null;
        if (!showingStatistics && drill?.Interval is { } interval)
        {
            CustomRangeText.Visibility = Visibility.Visible;
            CustomRangeText.Content = $"{LocalStamp(interval.Start)} – {LocalStamp(interval.End)}";
            CustomRangeText.IsEnabled = false;
        }
        else
        {
            CustomRangeText.Visibility = acceptedRangeIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
            CustomRangeText.Content = $"{LocalStamp(range.Start)} – {LocalStamp(range.End)}";
            CustomRangeText.IsEnabled = true;
        }
        FilterChip.Visibility = showingStatistics || drill is null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ResetTimelineControls()
    {
        syncingControls = true;
        SearchBox.Text = "";
        syncingControls = false;
        searchTimer?.Stop();
        rowLimit = PageSize;
    }

    private void ResetTimelinePage()
    {
        rowLimit = PageSize;
        if (!showingStatistics)
            RefreshTimeline();
    }

    private void LoadOlder_Click(object sender, RoutedEventArgs e)
    {
        rowLimit += PageSize;
        RefreshTimeline();
    }

    private void OpenTimeline(DrillFilter filter, string? select = null)
    {
        NavigateTo(DashboardPage.Timeline, () =>
        {
            ResetTimelineControls();
            if (filter.Category is { } category && selectedTopics is { } existingTopics && !existingTopics.Contains(category))
            {
                syncingControls = true;
                setTopicFilter(existingTopics.Append(category).ToHashSet());
                syncingControls = false;
            }
            if (filter.Keys is { } keys && (selectedTopics is not null || selectedSeverities is not null))
            {
                var linked = incidents.Where(item => keys.Contains(item.Key)).ToArray();
                syncingControls = true;
                if (selectedTopics is { } topics && linked.Any(item => !topics.Contains(item.Category)))
                    setTopicFilter(topics.Concat(linked.Select(item => item.Category)).ToHashSet());
                if (selectedSeverities is { } severities && linked.Any(item => !IncidentSeverityClassifier.Matches(item, severities)))
                    setSeverityFilter(null);
                syncingControls = false;
            }
            drill = filter;
            pendingTimelineKey = select;
        });
    }

    private IEnumerable<Incident> TimelineResults()
    {
        var date = drill?.Interval ?? range;
        var category = drill?.Category;
        var search = SearchBox.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var incident in incidents)
        {
            if (!date.Contains(incident.Timestamp)
                || (category is not null && incident.Category != category)
                || !MatchesEventFilters(incident)
                || (drill?.EntityKey is { } entity && !StringComparer.OrdinalIgnoreCase.Equals(incident.EntityKey, entity))
                || (drill?.Keys is { } keys && !keys.Contains(incident.Key))
                || (drill?.Kind is { } kind && incident.Kind != kind)
                || (drill?.UnknownEntity == true && incident.EntityKey is not null)
                || search.Any(query => !MatchesSearch(incident, query)))
            {
                continue;
            }

            yield return incident;
        }
    }

    private static bool MatchesSearch(Incident incident, string query) =>
        IncidentDescription.Headline(incident).Contains(query, StringComparison.OrdinalIgnoreCase)
        || incident.Title.Contains(query, StringComparison.OrdinalIgnoreCase)
        || incident.Kind.Contains(query, StringComparison.OrdinalIgnoreCase)
        || incident.Category.Contains(query, StringComparison.OrdinalIgnoreCase)
        || incident.EntityName?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
        || incident.Description.Contains(query, StringComparison.OrdinalIgnoreCase)
        || incident.Records.Any(record => record.Id.ToString() == query
            || record.Provider.Contains(query, StringComparison.OrdinalIgnoreCase));

    private void RefreshTimeline()
    {
        var results = TimelineResults().ToArray();
        var bursts = TimelineBurst.Group(results, TimeZoneInfo.Local);
        var earlierMatches = TimelineBurst.WithEarlierMatches(results);
        var selectedKey = pendingTimelineKey ?? (TimelineList.SelectedItem as TimelineRow)?.Incident.Key;
        var focusResult = pendingTimelineKey is not null;
        pendingTimelineKey = null;
        if (selectedKey is { } focusKey)
        {
            for (var index = 0; index < bursts.Count; index++)
            {
                var burst = bursts[index];
                if (!burst.Incidents.Any(incident => incident.Key == focusKey))
                    continue;

                rowLimit = Math.Max(rowLimit, index + 1);
                if (burst.Incidents[0].Key != focusKey)
                    expandedBursts.Add(burst.Key);
                break;
            }
        }

        var page = new List<(Incident Incident, TimelineBurst? Burst, bool Child)>();
        foreach (var burst in bursts.Take(rowLimit))
        {
            page.Add((burst.Incidents[0], burst.Incidents.Count > 1 ? burst : null, false));
            if (burst.Incidents.Count > 1 && expandedBursts.Contains(burst.Key))
                page.AddRange(burst.Incidents.Skip(1).Select(incident => (incident, (TimelineBurst?)null, true)));
        }
        var keys = page.Select(row => row.Incident.Key).ToHashSet(StringComparer.Ordinal);
        updatingTimeline = true;
        try
        {
            for (var index = timelineRows.Count - 1; index >= 0; index--)
            {
                if (!keys.Contains(timelineRows[index].Incident.Key))
                    timelineRows.RemoveAt(index);
            }

            DateTime? day = null;
            for (var index = 0; index < page.Count; index++)
            {
                var (incident, burst, child) = page[index];
                var date = incident.Timestamp.LocalDateTime.Date;
                var showDay = day != date;
                day = date;
                if (index >= timelineRows.Count || timelineRows[index].Incident.Key != incident.Key)
                {
                    var existing = -1;
                    for (var later = index + 1; later < timelineRows.Count; later++)
                    {
                        if (timelineRows[later].Incident.Key != incident.Key)
                            continue;
                        existing = later;
                        break;
                    }
                    if (existing < 0)
                        timelineRows.Insert(index, new TimelineRow(incident, DayLabel(incident.Timestamp)));
                    else
                    {
                        var prior = timelineRows[existing];
                        timelineRows.RemoveAt(existing);
                        timelineRows.Insert(index, prior);
                    }
                }
                timelineRows[index].Update(incident, DayLabel(incident.Timestamp), showDay, burst, child,
                    burst is not null && expandedBursts.Contains(burst.Key), earlierMatches.Contains(incident.Key));
            }

            if (selectedKey is not null && timelineRows.FirstOrDefault(row => row.Incident.Key == selectedKey) is { } selected)
            {
                if (!ReferenceEquals(TimelineList.SelectedItem, selected))
                    TimelineList.SelectedItem = selected;
                if (focusResult)
                    TimelineList.ScrollIntoView(selected);
            }
        }
        finally
        {
            updatingTimeline = false;
        }

        TimelineCount.Text = results.Length == 0 ? (reading ? "Loading events…" : "No recorded events in this view")
            : $"{results.Length:N0} {(results.Length == 1 ? "event" : "events")}";
        LoadOlderButton.Visibility = bursts.Count > rowLimit ? Visibility.Visible : Visibility.Collapsed;
        if (TimelineList.SelectedItem is TimelineRow active)
            ShowTimelineDetail(active.Incident);
        else
            ShowTimelinePlaceholder();
    }

    private void TimelineBurst_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: TimelineRow { Burst: { } burst } })
            return;

        if (!expandedBursts.Add(burst.Key))
        {
            expandedBursts.Remove(burst.Key);
            if (TimelineList.SelectedItem is TimelineRow selected &&
                burst.Incidents.Any(incident => incident.Key == selected.Incident.Key))
            {
                pendingTimelineKey = burst.Incidents[0].Key;
            }
        }
        RefreshTimeline();
    }

    private void TimelineList_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is TimelineRow row)
            ShowTimelineDetail(row.Incident);
    }

    private void TimelineList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!updatingTimeline && TimelineList.SelectedItem is TimelineRow row)
            ShowTimelineDetail(row.Incident);
    }

    private void ShowTimelinePlaceholder()
    {
        if (shownDetailKey is null && TimelineDetail.Children.Count > 0)
            return;

        shownDetailKey = null;
        shownDetailFingerprint = null;
        expandedRecords.Clear();
        TimelineDetail.Children.Clear();
        TimelineDetail.Children.Add(Heading("Event details", title: true));
        TimelineDetail.Children.Add(Text("Select an event to see what Windows recorded.", secondary: true));
    }

    private void ShowTimelineDetail(Incident incident)
    {
        var detailRange = drill?.Interval ?? range;
        var reportingActivity = incident.Category == Categories.WindowsReporting;
        var nearby = incidents.Where(item => item.Key != incident.Key
                && item.Category != Categories.WindowsReporting
                && (item.Timestamp - incident.Timestamp).Duration() <= NearbyWindow)
            .OrderBy(item => (item.Timestamp - incident.Timestamp).Duration()).ToArray();
        var recurrence = incident.EntityKey is null
            ? 0
            : incidents.Count(item => item.Category == incident.Category && item.Kind == incident.Kind
                && StringComparer.OrdinalIgnoreCase.Equals(item.EntityKey, incident.EntityKey)
                && detailRange.Contains(item.Timestamp));
        var fingerprint = $"{incident.Description}|{recurrence}|{incident.EarlierReportCount}|{string.Join(',', incident.Records.Select(record => record.Key))}|"
            + string.Join(',', nearby.Select(item => item.Key));
        var sameSelection = shownDetailKey == incident.Key;
        if (sameSelection && shownDetailFingerprint == fingerprint)
            return;

        var previousScroll = sameSelection ? TimelineDetailScroll.VerticalOffset : 0;
        if (!sameSelection)
            expandedRecords.Clear();
        shownDetailKey = incident.Key;
        shownDetailFingerprint = fingerprint;
        var panel = TimelineDetail;
        panel.Children.Clear();
        var headline = IncidentDescription.Headline(incident);
        var severity = IncidentSeverityClassifier.Classify(incident);
        var eventHeading = EventHeading(headline, incident.Category, incident.Kind, severity);
        panel.Children.Add(eventHeading);
        var timeLabel = reportingActivity ? "Report processed" : "Recorded";
        panel.Children.Add(EventMetadata(severity, $"{timeLabel} {incident.Timestamp.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}"));
        var description = IncidentDescription.Create(incident);
        panel.Children.Add(Heading(incident.Category == Categories.Markers ? "About this marker" : "What happened"));
        var summary = Text(description.Summary);
        panel.Children.Add(summary);
        if (incident.EarlierReportCount > 0)
            panel.Children.Add(Text(TimelineRow.RepeatMetadata(incident), secondary: true));
        if (description.Affected is { } affected && !headline.Contains(affected, StringComparison.OrdinalIgnoreCase))
            panel.Children.Add(Text($"Affected · {affected}"));
        if (reportingActivity)
        {
            foreach (var fact in description.Details)
                panel.Children.Add(Text(fact));
            if (incident.OriginalGraphicsCaptureKey is { } key && incidents.FirstOrDefault(item => item.Key == key) is { } original)
                panel.Children.Add(Action("Show original event", (_, _) =>
                    DrillTo(new[] { key }, "Original event", new DateRange(original.Timestamp, original.Timestamp.AddTicks(1)), key)));
        }
        else if (incident.Category != Categories.Markers)
        {
            var selected = new[] { incident };
            var findings = IncidentAnalysis.Analyze(incidents, selected, detailRange);
            var evidenceRange = new DateRange(incident.Timestamp - NearbyWindow, incident.Timestamp + NearbyWindow.Add(TimeSpan.FromTicks(1)));
            AddDiagnosticActions(panel, selected, incidents, findings, evidenceRange);
            AddAutomaticDiagnosis(panel, selected, incidents, findings, detailRange, updated =>
            {
                if (updated.Title == incident.Title)
                    return;
                var heading = Heading(IncidentDescription.Headline(updated), title: true);
                Grid.SetColumn(heading, 1);
                eventHeading.Children[1] = heading;
                summary.Text = IncidentDescription.Create(updated).Summary;
            });
        }
        if (description.Details.Count > 0 && incident.Category == Categories.Markers)
        {
            panel.Children.Add(Heading("Details Windows captured"));
            foreach (var fact in description.Details)
                panel.Children.Add(Text(fact));
        }
        if (recurrence > 0 && incident.Category != Categories.Markers && !reportingActivity)
        {
            if (recurrence > 1)
                panel.Children.Add(Text($"{recurrence:N0} matching events in the selected date range.", secondary: true));
            if (recurrence > 1 && drill?.Interval is null)
            {
                panel.Children.Add(Action("See recurrence in Statistics", (_, _) =>
                {
                    if (incident.EntityKey is null)
                        return;
                    SelectStatistics(incident.Category, incident.EntityKey, incident.Kind);
                }));
            }
        }

        if (incident.Records.Count > 0)
        {
            panel.Children.Add(Heading(incident.Records[0].Channel == "ezlog/Device"
                ? "Original USB notification" : "Original Windows records"));
            foreach (var record in incident.Records.Take(3))
                panel.Children.Add(RecordDetail(record));
            if (incident.Records.Count > 3)
            {
                var more = new Expander
                {
                    Header = $"Show {incident.Records.Count - 3:N0} more supporting records",
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    IsExpanded = incident.Records.Skip(3).Any(record => expandedRecords.Contains(record.Key))
                };
                void LoadMore()
                {
                    if (more.Content is not null)
                        return;
                    var records = new StackPanel { Spacing = 6 };
                    foreach (var record in incident.Records.Skip(3))
                        records.Children.Add(RecordDetail(record));
                    more.Content = records;
                }
                more.Expanding += (_, _) => LoadMore();
                if (more.IsExpanded)
                    LoadMore();
                panel.Children.Add(more);
            }
        }

        if (reportingActivity)
        {
            TimelineDetailScroll.ChangeView(null, previousScroll, null, true);
            return;
        }

        var interval = new DateRange(incident.Timestamp - NearbyWindow, incident.Timestamp + NearbyWindow + TimeSpan.FromTicks(1));
        var nearbyGroups = TimelineBurst.Group(nearby.OrderByDescending(item => item.Timestamp)
            .ThenBy(item => item.Key, StringComparer.Ordinal).ToArray(), TimeZoneInfo.Local);
        const int previewCount = 6;
        panel.Children.Add(Heading("What else happened nearby"));
        panel.Children.Add(Text("Events within 5 minutes. Timing alone can't establish a cause.", secondary: true));
        if (nearbyGroups.Count == 0)
            panel.Children.Add(Text("No nearby events in the available records.", secondary: true));
        else
        {
            var ordered = nearbyGroups.Select(group => (Group: group,
                    Closest: group.Incidents.MinBy(item => (item.Timestamp - incident.Timestamp).Duration())!))
                .OrderBy(item => (item.Closest.Timestamp - incident.Timestamp).Duration()).Take(previewCount)
                .OrderBy(item => item.Closest.Timestamp);
            if (nearbyGroups.Count > 1)
                panel.Children.Add(Text(nearbyGroups.Count > previewCount
                    ? "Closest events and groups, ordered oldest to newest, left to right."
                    : "Oldest to newest, left to right.", secondary: true));
            var cards = new NearbyEventCards();
            var selectedDay = incident.Timestamp.ToLocalTime().Date;
            foreach (var (group, closest) in ordered)
            {
                var local = closest.Timestamp.ToLocalTime();
                var time = local.Date == selectedDay ? $"{local:HH:mm:ss}" : $"{local:d} {local:HH:mm:ss}";
                var card = EventAction(closest, $"{time} · {DescribeOffset(closest.Timestamp - incident.Timestamp)}" +
                    (group.Incidents.Count > 1 ? $" · {group.Incidents.Count:N0} events" : ""), (_, _) =>
                    DrillTo(group.Incidents.Select(item => item.Key).Append(incident.Key), "Nearby events", interval, closest.Key));
                card.HorizontalAlignment = card.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                card.VerticalAlignment = VerticalAlignment.Stretch;
                card.VerticalContentAlignment = VerticalAlignment.Top;
                cards.Children.Add(card);
            }
            panel.Children.Add(cards);
        }
        if (nearbyGroups.Count > previewCount)
            panel.Children.Add(Action($"Open all {nearby.Length} nearby events", (_, _) =>
                OpenTimeline(new DrillFilter("Nearby events", null, null,
                    Keys: nearby.Select(item => item.Key).ToHashSet(StringComparer.Ordinal),
                    Interval: interval))));

        if (incident.Records.Count > 0)
            panel.Children.Add(Action("Copy redacted summary…", async (_, _) => await CopySummaryAsync(incident)));
        TimelineDetailScroll.ChangeView(null, previousScroll, null, true);
    }

    private Expander RecordDetail(EventRecord record)
    {
        var sourceHeader = record.Id > 0 ? $"{record.Provider}  ·  {record.Id}" : record.Provider;
        var expander = new Expander
        {
            Header = Text(sourceHeader),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            IsExpanded = expandedRecords.Contains(record.Key)
        };
        expander.Expanding += (_, _) =>
        {
            expandedRecords.Add(record.Key);
            expander.Content ??= BuildRecordContent(record);
        };
        expander.Collapsed += (_, _) => expandedRecords.Remove(record.Key);
        if (expander.IsExpanded)
            expander.Content = BuildRecordContent(record);
        return expander;
    }

    private static FrameworkElement BuildRecordContent(EventRecord record)
    {
        var details = new StackPanel { Spacing = 8 };
        var identifying = $"Channel: {record.Channel}\nProvider: {record.Provider}\nRecord: {record.RecordId}\n"
            + $"Recorded: {record.Timestamp.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}";
        if (record.Id > 0)
            identifying += $"\nEvent ID: {record.Id}   Schema version: {record.Version}";
        if (record.Fields.TryGetValue("WindowsLevel", out var level))
        {
            var severity = level switch
            {
                "0" => "Log always",
                "1" => "Critical",
                "2" => "Error",
                "3" => "Warning",
                "4" => "Information",
                "5" => "Verbose",
                _ => level
            };
            identifying += $"\nWindows level: {severity}";
        }
        details.Children.Add(new TextBlock { Text = identifying, IsTextSelectionEnabled = true, TextWrapping = TextWrapping.Wrap });
        if (record.Message is { Length: > 0 } message)
            details.Children.Add(new TextBlock { Text = message, IsTextSelectionEnabled = true, TextWrapping = TextWrapping.Wrap });
        if (record.Xml is { Length: > 0 } || record.Fields.Count > 0)
        {
            var raw = record.Xml ?? string.Join("\n", record.Fields.Select(field => $"{field.Key}: {field.Value}"));
            details.Children.Add(new Expander
            {
                Header = record.Xml is null ? "Native notification metadata" : "Raw XML",
                Content = new TextBox
                {
                    Text = raw,
                    IsReadOnly = true,
                    AcceptsReturn = true,
                    TextWrapping = TextWrapping.Wrap,
                    MaxHeight = 250,
                    FontFamily = new FontFamily("Consolas")
                },
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            });
        }
        return details;
    }

    private async Task CopySummaryAsync(Incident incident)
    {
        var summary = IncidentSummary.Create(incident);
        var preview = new TextBox
        {
            Text = summary,
            AcceptsReturn = true,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            MaxHeight = 300
        };
        var target = Dialog("Redacted summary", preview, "Copy");
        if (await target.ShowAsync() == ContentDialogResult.Primary)
        {
            var data = new DataPackage();
            data.SetText(summary);
            Clipboard.SetContent(data);
        }
    }

    private static string DescribeOffset(TimeSpan offset) => offset.Duration() < TimeSpan.FromSeconds(1)
        ? "at the same time"
        : $"{FormatDuration(offset.Duration())} {(offset < TimeSpan.Zero ? "before" : "after")}";

    private static string FormatDuration(TimeSpan span)
    {
        if (span >= TimeSpan.FromDays(1))
            return $"{(int)span.TotalDays}d {span.Hours}h";
        if (span >= TimeSpan.FromHours(1))
            return $"{(int)span.TotalHours}h {span.Minutes}m";
        if (span >= TimeSpan.FromMinutes(1))
            return $"{(int)span.TotalMinutes}m {span.Seconds}s";
        return $"{(int)span.TotalSeconds}s";
    }
}

public sealed class TimelineRow : INotifyPropertyChanged
{
    internal TimelineRow(Incident incident, string day)
    {
        Incident = incident;
        Day = day;
    }

    public Incident Incident { get; private set; }
    public string Day { get; private set; }
    public Visibility DayVisibility { get; private set; }
    internal TimelineBurst? Burst { get; private set; }
    public Visibility BurstVisibility => Burst is null ? Visibility.Collapsed : Visibility.Visible;
    public string Chevron => expanded ? "\uE70D" : "\uE76C";
    public string DisclosureName => $"{(expanded ? "Collapse" : "Expand")} {Burst?.Incidents.Count:N0} events: {Title}";
    public Thickness ContentMargin { get; private set; }
    public string Time => Incident.Timestamp.ToLocalTime().ToString(isChild ? "HH:mm:ss" : "t");
    public IncidentSeverity Severity => IncidentSeverityClassifier.Classify(Incident);
    public string Category => Incident.Category;
    public string Kind => Incident.Kind;
    public string Title => IncidentDescription.Headline(Incident);
    public string Subtitle { get; private set; } = "";
    public string Metadata { get; private set; } = "";
    public Visibility MetadataVisibility => Metadata.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string AccessibleName => $"{Day} {Time}, {Title}, {Subtitle}" +
        (Metadata.Length > 0 ? $"\n{Metadata}" : "") +
        (Severity != IncidentSeverity.Routine ? $", {Severity}" : "");
    public event PropertyChangedEventHandler? PropertyChanged;
    private bool expanded;
    private bool isChild;

    internal void Update(Incident incident, string day, bool showDay, TimelineBurst? burst,
        bool child, bool burstExpanded, bool hasEarlierMatch)
    {
        var oldAccessibleName = AccessibleName;
        var oldTitle = Title;
        var oldTime = Time;
        var oldSeverity = Severity;
        var oldCategory = Category;
        var oldKind = Kind;
        var oldBurstVisibility = BurstVisibility;
        var oldDisclosureName = DisclosureName;
        Incident = incident;
        Burst = burst;
        isChild = child;
        if (oldTitle != Title)
            Changed(nameof(Title));
        if (oldTime != Time)
            Changed(nameof(Time));
        if (oldSeverity != Severity)
            Changed(nameof(Severity));
        if (oldCategory != Category)
            Changed(nameof(Category));
        if (oldKind != Kind)
            Changed(nameof(Kind));
        if (Day != day)
        {
            Day = day;
            Changed(nameof(Day));
        }
        var visibility = showDay ? Visibility.Visible : Visibility.Collapsed;
        if (DayVisibility != visibility)
        {
            DayVisibility = visibility;
            Changed(nameof(DayVisibility));
        }
        var indent = new Thickness(child ? 23 : 0, 0, 0, 0);
        if (ContentMargin != indent)
        {
            ContentMargin = indent;
            Changed(nameof(ContentMargin));
        }
        if (expanded != burstExpanded)
        {
            expanded = burstExpanded;
            Changed(nameof(Chevron));
        }
        if (oldBurstVisibility != BurstVisibility)
            Changed(nameof(BurstVisibility));
        if (oldDisclosureName != DisclosureName)
            Changed(nameof(DisclosureName));
        var subtitle = burst is not null && incident.Category == Categories.WindowsReporting
            ? "Expand to see the saved reports Windows processed together."
            : IncidentDescription.Create(incident).Preview;
        if (Subtitle != subtitle)
        {
            Subtitle = subtitle;
            Changed(nameof(Subtitle));
        }
        var repeat = RepeatMetadata(incident);
        if (repeat.Length == 0 && hasEarlierMatch && incident.Category != Categories.WindowsReporting)
            repeat = "Earlier events of this type";
        if (burst is not null && incident.Category == Categories.WindowsReporting)
            repeat = "";
        var metadata = burst is null ? repeat : repeat.Length == 0 ? FormatBurst(burst) : $"{FormatBurst(burst)} · {repeat}";
        if (Metadata != metadata)
        {
            Metadata = metadata;
            Changed(nameof(Metadata));
            Changed(nameof(MetadataVisibility));
        }
        if (AccessibleName != oldAccessibleName)
            Changed(nameof(AccessibleName));
    }

    internal static string RepeatMetadata(Incident incident) => incident.EarlierReportCount switch
    {
        0 => "",
        1 => "Same Windows report logged once before",
        var count => $"Same Windows report logged {count:N0} times before"
    };

    private static string FormatBurst(TimelineBurst burst)
    {
        var first = burst.Incidents[^1].Timestamp.ToLocalTime();
        var last = burst.Incidents[0].Timestamp.ToLocalTime();
        var label = burst.Incidents[0].Category == Categories.WindowsReporting
            ? $"{burst.Incidents.Count:N0} reporting records"
            : $"{burst.Incidents.Count:N0} events in a row";
        return first == last ? label : $"{label} · {first:HH:mm:ss}–{last:HH:mm:ss}";
    }

    private void Changed([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
