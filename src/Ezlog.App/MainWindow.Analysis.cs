using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private IReadOnlyList<DisplayDriver> displayDrivers = [];

    private async Task LoadDisplayDriversAsync()
    {
        var drivers = await Task.Run(DisplayDriverInventory.Read);
        if (drivers.Count == 0 || lifetime.IsCancellationRequested)
            return;

        displayDrivers = drivers;
        shownDetailFingerprint = null;
        RefreshVisiblePage();
    }

    private void AddDiagnosis(StackPanel panel, IReadOnlyList<Incident> selected, IReadOnlyList<Incident> snapshot,
        IReadOnlyList<CauseFinding> findings)
    {
        if (selected.Count == 0 || selected.All(item => item.Category == Categories.Markers))
            return;

        var contextKeys = findings.SelectMany(item => item.ContextKeys).ToHashSet(StringComparer.Ordinal);
        var selectedKeys = selected.Select(item => item.Key).ToHashSet(StringComparer.Ordinal);
        var context = snapshot.Where(item => contextKeys.Contains(item.Key) && !selectedKeys.Contains(item.Key)).ToArray();
        panel.Children.Add(Heading("Symptoms Windows recorded"));
        AddSymptoms(panel, selected, "Observed", 4);
        AddSymptoms(panel, context, "Earlier clues", 4);
        var captures = selected.Select(IncidentAnalysis.GraphicsEvidenceFor).OfType<GraphicsReportEvidence>()
            .DistinctBy(item => item.CaptureHint).OrderByDescending(item => item.CaptureHint).ToArray();
        if (captures.Length == 1)
            panel.Children.Add(Text($"Approximate diagnostics capture · {captures[0].CaptureHint.LocalDateTime:g}", secondary: true));
        if (captures.Length > 1)
            panel.Children.Add(Text($"Found references to {captures.Length:N0} original graphics capture times.", secondary: true));
        foreach (var limitation in captures.Select(item => item.Limitation).OfType<string>().Distinct().Take(2))
            panel.Children.Add(Text(limitation, secondary: true));
        var recordedGraphicsSignals = findings.SelectMany(item => item.EvidenceRecords ?? [])
            .DistinctBy(record => record.Key).GroupBy(IncidentAnalysis.DescribeGraphicsEvidence)
            .OrderByDescending(group => group.Count());
        foreach (var group in recordedGraphicsSignals.Take(4))
        {
            var count = group.Count() > 1 ? $" ×{group.Count():N0}" : "";
            panel.Children.Add(Text($"{group.Key}{count}", secondary: true));
        }

        panel.Children.Add(Heading("Possible causes"));
        if (findings.Count == 0)
        {
            panel.Children.Add(Text("The available records show what happened. They don't identify a likely cause.", secondary: true));
        }
        else
        {
            panel.Children.Add(Text("Best supported first. A timing clue is a lead to investigate.", secondary: true));
            var evidenceKeys = findings.SelectMany(item => item.IncidentKeys).ToHashSet(StringComparer.Ordinal);
            var evidence = snapshot.Where(item => evidenceKeys.Contains(item.Key)).ToDictionary(item => item.Key);
            Expander FindingDetails(CauseFinding finding)
            {
                var basis = finding.Basis switch
                {
                    CauseBasis.Corroborated => "Corroborated by another Windows record",
                    CauseBasis.Recorded => "Recorded by Windows",
                    CauseBasis.Recurring => "Repeated pattern",
                    _ => "Timing clue"
                };
                var support = selected.Count > 1 ? $" · supported by {finding.AffectedCount:N0} of {selected.Count:N0} events" : "";
                var card = new StackPanel { Spacing = 6 };
                card.Children.Add(Text(basis + support, secondary: true));
                card.Children.Add(Text(finding.Explanation));
                if (finding.EvidenceRecords is { Count: > 0 } historical)
                    card.Children.Add(GraphicsEvidenceDetails(historical));
                var supporting = finding.IncidentKeys.Where(evidence.ContainsKey).Select(key => evidence[key])
                    .OrderBy(item => item.Timestamp).ToArray();
                if (supporting.Length > 1)
                {
                    var preferred = supporting.LastOrDefault(item => contextKeys.Contains(item.Key)) ?? supporting[^1];
                    card.Children.Add(Action($"Open {supporting.Length:N0} supporting events in Timeline", (_, _) =>
                        DrillTo(supporting.Select(item => item.Key), finding.Title,
                            new DateRange(supporting[0].Timestamp, supporting[^1].Timestamp.AddTicks(1)), preferred.Key)));
                }
                return new Expander
                {
                    Header = Text(finding.Title),
                    Content = card,
                    IsExpanded = ReferenceEquals(finding, findings[0]),
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
            }
            foreach (var finding in findings.Take(5))
                panel.Children.Add(FindingDetails(finding));
            if (findings.Count > 5)
            {
                var more = new Expander
                {
                    Header = $"Show {findings.Count - 5:N0} more possible causes",
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
                more.Expanding += (_, _) =>
                {
                    if (more.Content is not null)
                        return;
                    var entries = new StackPanel { Spacing = 6 };
                    foreach (var finding in findings.Skip(5))
                        entries.Children.Add(FindingDetails(finding));
                    more.Content = entries;
                };
                panel.Children.Add(more);
            }
        }

        if (displayDrivers.Count > 0 && (selected.Any(item => item.Category == Categories.Display)
                || findings.Any(item => item.Area == SymptomArea.Display)))
        {
            var driverDetails = new StackPanel { Spacing = 6 };
            foreach (var driver in displayDrivers)
                driverDetails.Children.Add(Text(driver.Version is null ? driver.Device : $"{driver.Device} · driver {driver.Version}"));
            driverDetails.Children.Add(Text("This is the current driver inventory. The event may have occurred with a different driver installed.", secondary: true));
            panel.Children.Add(new Expander
            {
                Header = "Current graphics adapters and drivers",
                Content = driverDetails,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            });
        }
    }

    private Expander GraphicsEvidenceDetails(IReadOnlyList<EventRecord> records)
    {
        var details = new Expander
        {
            Header = $"Supporting Windows records ({records.Count:N0})",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        details.Expanding += (_, _) =>
        {
            if (details.Content is not null)
                return;
            var groups = new StackPanel { Spacing = 6 };
            foreach (var group in records.GroupBy(record => (record.Provider, record.Id)))
            {
                var source = new StackPanel { Spacing = 4 };
                source.Children.Add(Text($"{group.Key.Provider} · event {group.Key.Id} · {group.Count():N0} records"));
                foreach (var record in group.Take(2))
                    source.Children.Add(RecordDetail(record));
                if (group.Count() > 2)
                    source.Children.Add(Text("Showing the first two records from this source.", secondary: true));
                groups.Children.Add(source);
            }
            details.Content = groups;
        };
        return details;
    }

    private static void AddSymptoms(StackPanel panel, IReadOnlyList<Incident> events, string label, int limit)
    {
        if (events.Count == 0)
            return;

        var items = events.GroupBy(item => item.Kind)
            .OrderByDescending(group => group.Count()).ThenBy(group => group.Key, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
        foreach (var group in items.Take(limit))
        {
            var text = group.Count() > 1 ? $"{group.Key} ×{group.Count():N0}" : group.Key;
            panel.Children.Add(Text($"{label} · {text}", secondary: true));
        }
        if (items.Length > limit)
            panel.Children.Add(Text($"{items.Length - limit:N0} more symptom types", secondary: true));
    }
}
