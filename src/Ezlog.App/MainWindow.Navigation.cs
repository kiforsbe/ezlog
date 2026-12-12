using Ezlog.Core;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private enum DashboardPage { Timeline, Statistics, Settings, Analysis }

    private sealed record NavigationEntry(DashboardPage Page, DrillFilter? Filter, string Search, string? TimelineKey,
        StatisticRowKey? StatisticKey, IReadOnlySet<string>? Topics, IReadOnlySet<IncidentSeverity>? Severities, AnalysisReport? Report);

    private readonly Stack<NavigationEntry> backHistory = new();
    private readonly Stack<NavigationEntry> forwardHistory = new();
    private DashboardPage currentPage;

    private NavigationEntry CapturePage() => new(currentPage, drill, SearchBox.Text,
        pendingTimelineKey ?? (TimelineList.SelectedItem as TimelineRow)?.Incident.Key,
        statisticsSelection, selectedTopics, selectedSeverities, currentPage == DashboardPage.Analysis ? analysisReport : null);

    private void NavigateTo(DashboardPage page, Action? prepare = null)
    {
        if (page == currentPage && prepare is null)
            return;

        backHistory.Push(CapturePage());
        forwardHistory.Clear();
        prepare?.Invoke();
        ShowPage(page);
        AppTitleBar.IsBackButtonEnabled = true;
    }

    private void MoveInHistory(Stack<NavigationEntry> from, Stack<NavigationEntry> to)
    {
        if (!from.TryPop(out var destination))
            return;

        to.Push(CapturePage());
        drill = destination.Filter;
        rowLimit = PageSize;
        searchTimer?.Stop();
        syncingControls = true;
        try
        {
            SearchBox.Text = destination.Search;
            setTopicFilter(destination.Topics);
            setSeverityFilter(destination.Severities);
        }
        finally
        {
            syncingControls = false;
        }
        TimelineList.SelectedItem = null;
        pendingTimelineKey = destination.TimelineKey;
        statisticsSelection = destination.StatisticKey;
        if (destination.Page == DashboardPage.Analysis)
            analysisReport = destination.Report;
        if (statisticsSelection is { IsGroup: false } contributor)
            expandedGroups.Add(contributor.GroupLabel);

        ShowPage(destination.Page);
        if (destination.Page == DashboardPage.Statistics && StatisticsList.SelectedItem is { } selected)
            StatisticsList.ScrollIntoView(selected);
        AppTitleBar.IsBackButtonEnabled = backHistory.Count > 0;
    }

    private void AppTitleBar_BackRequested(TitleBar sender, object args) => MoveInHistory(backHistory, forwardHistory);

    private void Navigation_PointerPressed(object sender, PointerRoutedEventArgs args)
    {
        if (diagnosticDialogActive)
            return;

        var update = args.GetCurrentPoint(WindowRoot).Properties.PointerUpdateKind;
        if (update == PointerUpdateKind.XButton1Pressed)
            MoveInHistory(backHistory, forwardHistory);
        else if (update == PointerUpdateKind.XButton2Pressed)
            MoveInHistory(forwardHistory, backHistory);
        else
            return;

        args.Handled = true;
    }
}
