using System.Collections.ObjectModel;
using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;

namespace Ezlog.App;

public sealed partial class MainWindow : Window
{
    private static readonly TimeSpan NearbyWindow = TimeSpan.FromMinutes(5);
    private static readonly TopicChoice[] Topics =
    [
        new(Categories.Apps, "Apps"),
        new(Categories.Devices, "Devices"),
        new(Categories.Storage, "Storage"),
        new(Categories.Network, "Network"),
        new(Categories.Power, "Power"),
        new(Categories.Updates, "Updates"),
        new(Categories.Display, "Display"),
        new(Categories.WindowsReporting, "Windows reporting"),
        new(Categories.Memory, "Memory"),
        new(Categories.Printing, "Printing"),
        new(Categories.Protection, "Protection"),
        new(Categories.Hardware, "Hardware"),
        new(Categories.Markers, "Markers"),
        new(Categories.Other, "Other Windows records")
    ];

    private readonly ObservableCollection<TimelineRow> timelineRows = [];
    private readonly ObservableCollection<StatisticRow> statisticRows = [];
    private readonly CancellationTokenSource lifetime = new();
    private readonly bool demoMode;
    private DateRange range = EndingNow(TimeSpan.FromDays(1));
    private bool ready;
    private bool syncingControls;
    private bool showingStatistics;
    private bool showingSettings;
    private bool narrow;
    private int acceptedRangeIndex = 1;
    private DrillFilter? drill;
    private IReadOnlyList<Incident> incidents = [];

    public MainWindow(bool demoMode = false)
    {
        this.demoMode = demoMode;
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "Ezlog.ico"));
        AppWindow.Resize(new global::Windows.Graphics.SizeInt32(1240, 810));
        TimelineList.ItemsSource = timelineRows;
        StatisticsList.ItemsSource = statisticRows;
        InitializeEventFilters();
        WindowRoot.AddHandler(UIElement.PointerPressedEvent,
            new PointerEventHandler(Navigation_PointerPressed), handledEventsToo: true);
        RangeBox.SelectedIndex = acceptedRangeIndex;
        Navigation.SelectedItem = TimelineNavigation;
        Closed += (_, _) =>
        {
            analysisReportPrinter?.Dispose();
            StopCollection();
        };
    }

    private void Workspace_Loaded(object sender, RoutedEventArgs e)
    {
        if (ready)
            return;

        ready = true;
        ShowTimelinePlaceholder();
        _ = StartCollectionAsync();
    }

    private void Navigation_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (!ready || args.SelectedItem is null)
            return;

        NavigateTo(args.IsSettingsSelected ? DashboardPage.Settings :
            ReferenceEquals(args.SelectedItem, AnalysisNavigation) ? DashboardPage.Analysis :
            ReferenceEquals(args.SelectedItem, StatisticsNavigation) ? DashboardPage.Statistics : DashboardPage.Timeline);
    }

    private void ShowPage(DashboardPage page)
    {
        currentPage = page;
        var showingAnalysis = page == DashboardPage.Analysis;
        showingSettings = page == DashboardPage.Settings;
        showingStatistics = page == DashboardPage.Statistics;
        if (!showingStatistics)
            CancelStatisticsDetail();
        Navigation.SelectedItem = page switch
        {
            DashboardPage.Statistics => StatisticsNavigation,
            DashboardPage.Settings => Navigation.SettingsItem,
            DashboardPage.Analysis => AnalysisNavigation,
            _ => TimelineNavigation
        };
        TimelinePage.Visibility = page == DashboardPage.Timeline ? Visibility.Visible : Visibility.Collapsed;
        StatisticsPage.Visibility = showingStatistics ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = showingSettings ? Visibility.Visible : Visibility.Collapsed;
        AnalysisPage.Visibility = showingAnalysis ? Visibility.Visible : Visibility.Collapsed;
        AnalysisActions.Visibility = Visibility.Collapsed;
        DashboardFilters.Visibility = DashboardStatus.Visibility = showingSettings || showingAnalysis ? Visibility.Collapsed : Visibility.Visible;
        MarkButton.Visibility = TimelinePage.Visibility;
        SearchBox.Visibility = showingStatistics ? Visibility.Collapsed : Visibility.Visible;
        if (showingAnalysis)
        {
            PageHeading.Text = "Diagnostic analysis";
            FilterChip.Visibility = CustomRangeText.Visibility = Visibility.Collapsed;
            UpdateAnalysisPage();
            return;
        }
        if (showingSettings)
        {
            PageHeading.Text = "Settings";
            FilterChip.Visibility = CustomRangeText.Visibility = Visibility.Collapsed;
            if (SettingsContent.Children.Count == 0)
                BuildAnalysisSettings();
            else
                refreshAnalysisSettings?.Invoke();
            return;
        }

        PageHeading.Text = showingStatistics ? "Statistics" : "Timeline";
        CustomRangeText.Visibility = acceptedRangeIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
        ApplyDashboardFilter();
        RefreshVisiblePage();
    }

    private void Workspace_SizeChanged(object sender, SizeChangedEventArgs args)
    {
        var stackDetails = args.NewSize.Width < 790;
        var severityOnOwnRow = args.NewSize.Width < 530;
        Grid.SetColumnSpan(SearchBox, stackDetails ? 4 : 1);
        Grid.SetRow(RangeBox, stackDetails ? 1 : 0);
        Grid.SetRow(TopicBox, stackDetails ? 1 : 0);
        Grid.SetRow(SeverityBox, severityOnOwnRow ? 2 : stackDetails ? 1 : 0);
        Grid.SetColumn(SeverityBox, severityOnOwnRow ? 0 : 3);
        Grid.SetColumnSpan(SeverityBox, severityOnOwnRow ? 4 : 1);
        DashboardFilters.RowSpacing = stackDetails && !showingStatistics ? 6 : 0;
        if (narrow == stackDetails)
            return;

        narrow = stackDetails;
        TimelineSplit.Visibility = narrow ? Visibility.Collapsed : Visibility.Visible;
        TimelineListColumn.MinWidth = narrow ? 0 : 300;
        TimelineDetailsColumn.MinWidth = narrow ? 0 : 320;
        ApplyLayout(TimelineListColumn, TimelineDetailsColumn, TimelineListArea, TimelineDetailsArea,
            TimelineDetailBorder, timelineListWeight, 1 - timelineListWeight, detailColumn: 2, widePadding: 8);
        ApplyLayout(StatisticsListColumn, StatisticsDetailsColumn, StatisticsListArea, StatisticsDetailsArea,
            StatisticsDetailBorder, 2, 3);
    }

    private void ApplyLayout(ColumnDefinition firstColumn, ColumnDefinition secondColumn,
        RowDefinition firstRow, RowDefinition secondRow, Border detail, double firstWidth, double secondWidth,
        int detailColumn = 1, double widePadding = 16)
    {
        firstColumn.Width = new GridLength(narrow ? 1 : firstWidth, GridUnitType.Star);
        secondColumn.Width = narrow ? new GridLength(0) : new GridLength(secondWidth, GridUnitType.Star);
        firstRow.Height = new GridLength(1, GridUnitType.Star);
        secondRow.Height = narrow ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        Grid.SetRow(detail, narrow ? 1 : 0);
        Grid.SetColumn(detail, narrow ? 0 : detailColumn);
        detail.BorderThickness = narrow ? new Thickness(0, 1, 0, 0) : new Thickness(detailColumn == 1 ? 1 : 0, 0, 0, 0);
        if (detail.Child is ScrollViewer scroll)
            scroll.Padding = narrow ? new Thickness(1, 10, 1, 10) : new Thickness(widePadding, 0, 1, 16);
    }

    private void RefreshVisiblePage()
    {
        if (showingSettings || currentPage == DashboardPage.Analysis)
            return;

        if (showingStatistics)
            RefreshStatistics();
        else
            RefreshTimeline();
    }

    private async void RangeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ready || syncingControls || RangeBox.SelectedIndex < 0)
            return;

        var index = RangeBox.SelectedIndex;
        DateRange? selected = index switch
        {
            0 => EndingNow(TimeSpan.FromMinutes(15)),
            1 => EndingNow(TimeSpan.FromDays(1)),
            2 => EndingNow(TimeSpan.FromDays(7)),
            _ => await PickRangeAsync()
        };

        if (lifetime.IsCancellationRequested)
            return;

        if (selected is null)
        {
            syncingControls = true;
            RangeBox.SelectedIndex = acceptedRangeIndex;
            syncingControls = false;
            return;
        }

        await SetRangeAsync(selected.Value, index);
    }

    private async void EditRange_Click(object sender, RoutedEventArgs e)
    {
        var selected = await PickRangeAsync();
        if (selected is { } current && !lifetime.IsCancellationRequested)
            await SetRangeAsync(current, 3);
    }

    private async Task SetRangeAsync(DateRange current, int index)
    {
        UpdateDateRange(current, index);

        // A date change invalidates the exact incident keys from a statistics drill-down.
        drill = null;
        ApplyDashboardFilter();
        ResetTimelinePage();
        await ReadSelectedRangeAsync();
    }

    private void UpdateDateRange(DateRange current, int index)
    {
        CancelStatisticsDetail();
        range = current;
        acceptedRangeIndex = index;
        CustomRangeText.Visibility = index == 3 ? Visibility.Visible : Visibility.Collapsed;
        CustomRangeText.Content = index == 3 ? $"{LocalStamp(range.Start)} – {LocalStamp(range.End)}" : "";
    }

    private async Task<DateRange?> PickRangeAsync()
    {
        var startLocal = range.Start.LocalDateTime;
        var endLocal = range.End.LocalDateTime;
        var startDate = new CalendarDatePicker { Header = "From date", Date = range.Start.ToLocalTime() };
        var endDate = new CalendarDatePicker { Header = "Through date", Date = range.End.ToLocalTime() };
        var startTime = new TimePicker { Header = "From time", Time = startLocal.TimeOfDay };
        var endTime = new TimePicker { Header = "Through time", Time = endLocal.TimeOfDay };
        var validation = Text("", secondary: true);
        var controls = new StackPanel { Spacing = 8 };
        controls.Children.Add(startDate);
        controls.Children.Add(startTime);
        controls.Children.Add(endDate);
        controls.Children.Add(endTime);
        controls.Children.Add(validation);

        DateRange? result = null;
        var dialog = Dialog("Custom date range", controls, "Apply");
        dialog.PrimaryButtonClick += (_, args) =>
        {
            if (startDate.Date is not { } fromDay || endDate.Date is not { } toDay)
            {
                validation.Text = "Choose both dates.";
                args.Cancel = true;
                return;
            }

            var from = fromDay.Date + startTime.Time;
            var through = toDay.Date + endTime.Time;
            if (TimeZoneInfo.Local.IsInvalidTime(from) || TimeZoneInfo.Local.IsInvalidTime(through))
            {
                validation.Text = "Choose a time outside the skipped hour on this date.";
                args.Cancel = true;
                return;
            }

            var start = ToUtc(from);
            var end = ToUtc(through).AddMinutes(1);
            if (end <= start || end - start > TimeSpan.FromDays(90) || start >= DateTimeOffset.UtcNow
                || start < DateTimeOffset.UnixEpoch)
            {
                validation.Text = "Choose a range of up to 90 days beginning before now.";
                args.Cancel = true;
                return;
            }

            result = new DateRange(start, end);
        };
        await dialog.ShowAsync();
        return result;
    }

    private static DateTimeOffset ToUtc(DateTime local) =>
        new DateTimeOffset(local, TimeZoneInfo.Local.GetUtcOffset(local)).ToUniversalTime();

    private static DateRange EndingNow(TimeSpan duration)
    {
        var now = DateTimeOffset.UtcNow;
        return new DateRange(now - duration, now.AddTicks(1));
    }

    private static string LocalStamp(DateTimeOffset timestamp) => timestamp.ToLocalTime().ToString("g");

    private static string LocalTime(DateTimeOffset timestamp) => timestamp.ToLocalTime().ToString("t");

    private static string DayLabel(DateTimeOffset timestamp)
    {
        var date = timestamp.LocalDateTime.Date;
        return date == DateTime.Today
            ? "Today"
            : date == DateTime.Today.AddDays(-1) ? "Yesterday" : date.ToString("ddd, MMM d");
    }

    private async void CoverageButton_Click(object sender, RoutedEventArgs e)
    {
        var content = new StackPanel { Spacing = 10 };
        content.Children.Add(Text("Windows history varies by source. An empty view can mean no recorded events or incomplete history."));
        if (usbObservationStarted is { } started)
            content.Children.Add(Text($"USB observation started at {LocalStamp(started)}."));
        if (loadError is not null)
            content.Children.Add(Text(loadError));

        foreach (var source in CurrentCoverage())
        {
            var name = Text(source.Channel);
            name.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
            content.Children.Add(name);
            var detail = source.OldestAvailable is { } oldest
                ? $"Oldest available record: {LocalStamp(oldest)}."
                : "Oldest available record is unknown.";
            var displayedRange = showingStatistics ? range : drill?.Interval ?? range;
            if (source.OldestAvailable > displayedRange.Start)
                detail += " Available history starts after the selected range begins.";
            if (source.Limitation is { Length: > 0 } limitation)
                detail += " " + limitation;
            content.Children.Add(Text(detail, secondary: true));
        }

        await Dialog("Source coverage", new ScrollViewer { Content = content, MaxHeight = 450 }).ShowAsync();
    }

    private ContentDialog Dialog(string title, object content, string? action = null) =>
        new()
        {
            XamlRoot = Workspace.XamlRoot,
            Title = title,
            Content = content,
            PrimaryButtonText = action ?? "",
            CloseButtonText = "Close",
            DefaultButton = action is null ? ContentDialogButton.Close : ContentDialogButton.Primary
        };

    private static TextBlock Text(string text, bool secondary = false)
    {
        var output = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        if (secondary && Application.Current.Resources.TryGetValue("TextFillColorSecondaryBrush", out var brush))
            output.Foreground = (Brush)brush;
        return output;
    }

    private static TextBlock Heading(string text, bool title = false)
    {
        var output = Text(text);
        output.FontSize = title ? 24 : 17;
        output.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        AutomationProperties.SetHeadingLevel(output, title ? AutomationHeadingLevel.Level2 : AutomationHeadingLevel.Level3);
        return output;
    }

    private static Button Action(string label, RoutedEventHandler handler)
    {
        var button = new Button { Content = Text(label), HorizontalAlignment = HorizontalAlignment.Left };
        AutomationProperties.SetName(button, label);
        button.Click += handler;
        return button;
    }

    private static string TopicLabel(string category) =>
        Topics.FirstOrDefault(topic => topic.Category == category)?.Label ?? category;

    private sealed record TopicChoice(string Category, string Label);

    private sealed record DrillFilter(string Label, string? Category, string? EntityKey,
        IReadOnlySet<string>? Keys = null, DateRange? Interval = null, string? Kind = null, bool UnknownEntity = false);
}
