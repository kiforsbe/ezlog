using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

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

        var assessment = DiagnosticAssessment.Build(selected, snapshot, findings);
        var evidenceKeys = findings.SelectMany(item => item.IncidentKeys).ToHashSet(StringComparer.Ordinal);
        var evidence = snapshot.Where(item => evidenceKeys.Contains(item.Key)).ToDictionary(item => item.Key);
        var contextKeys = findings.SelectMany(item => item.ContextKeys).ToHashSet(StringComparer.Ordinal);

        panel.Children.Add(Heading("Symptoms Windows recorded"));
        AddSymptoms(panel, assessment.Symptoms, linked: false);
        if (assessment.DiagnosticClues.Count > 0 || assessment.Signals.Count > 0)
        {
            panel.Children.Add(Heading("Related observations"));
            AddSymptoms(panel, assessment.DiagnosticClues, linked: true);
            AddExpandableList(panel, assessment.Signals, 3, "more diagnostic signals", (item, _) =>
            {
                var header = new StackPanel { Spacing = 3 };
                header.Children.Add(Text(item.Title));
                var latest = LocalStamp(item.Records[0].Timestamp);
                header.Children.Add(Text(item.Records.Count > 1 ? $"{item.Records.Count:N0} records · Latest {latest}" : latest, secondary: true));
                var details = new Expander
                {
                    Header = header,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
                details.Expanding += (_, _) =>
                {
                    if (details.Content is not null)
                        return;
                    var records = new StackPanel { Spacing = 6 };
                    AddExpandableList(records, item.Records, 3, "more Windows records", (record, _) => RecordDetail(record));
                    details.Content = records;
                };
                return details;
            });
        }

        var captures = selected.Select(IncidentAnalysis.GraphicsEvidenceFor).OfType<GraphicsReportEvidence>()
            .DistinctBy(item => item.CaptureHint).OrderByDescending(item => item.CaptureHint).ToArray();
        if (captures.Length == 1)
            panel.Children.Add(Text($"Approximate diagnostics capture · {captures[0].CaptureHint.LocalDateTime:g}", secondary: true));
        if (captures.Length > 1)
            panel.Children.Add(Text($"Found references to {captures.Length:N0} original graphics capture times.", secondary: true));
        foreach (var limitation in captures.Select(item => item.Limitation).OfType<string>().Distinct().Take(2))
            panel.Children.Add(Text(limitation, secondary: true));
        AddFindings("What Windows established", assessment.RecordedFailures);
        AddFindings("Patterns across events", assessment.Patterns);
        if (assessment.Causes.Count > 0 || findings.Count > 0 ||
            selected.Any(item => IncidentSeverityClassifier.Classify(item) != IncidentSeverity.Routine))
        {
            panel.Children.Add(Heading("Possible root causes"));
            if (assessment.Causes.Count == 0)
                panel.Children.Add(Text("Root cause undetermined from the available evidence.", secondary: true));
            else
            {
                panel.Children.Add(Text(assessment.Causes[0].Support == FindingSupport.Strong
                    ? "Ranked by how directly the records support each explanation."
                    : "Root cause uncertain. These are the best leads in the available records.", secondary: true));
                AddExpandableList(panel, assessment.Causes, 4, "more possible causes", (item, index) =>
                    FindingDetails(item.Finding, item.Support, index + 1, expanded: index == 0));
            }
        }
        AddFindings("Limits in the available evidence", assessment.Limits);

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

        void AddFindings(string title, IReadOnlyList<CauseFinding> entries)
        {
            if (entries.Count == 0)
                return;
            panel.Children.Add(Heading(title));
            AddExpandableList(panel, entries, 3, "more findings", (item, _) => FindingDetails(item));
        }

        Expander FindingDetails(CauseFinding finding, FindingSupport? support = null, int? rank = null, bool expanded = false)
        {
            var header = new StackPanel { Spacing = 4 };
            header.Children.Add(Heading(rank is { } number ? $"{number}. {finding.Title}" : finding.Title));
            if (support is { } level)
                header.Children.Add(SupportLabel(level));
            if (selected.Count > 1)
                header.Children.Add(Text($"Evidence for {finding.AffectedCount:N0} of {selected.Count:N0} selected events", secondary: true));

            var basis = finding.Basis switch
            {
                CauseBasis.Corroborated when support == FindingSupport.Limited => "Evidence comes from a related event near the capture time.",
                CauseBasis.Corroborated => "Additional diagnostic evidence supports the connection.",
                CauseBasis.Recorded => "The Windows record identifies this condition directly.",
                CauseBasis.Recurring => "The same pattern appears in multiple events.",
                _ => "The events occurred close together in time."
            };
            var card = new StackPanel { Spacing = 6 };
            card.Children.Add(Text(finding.Explanation));
            AddExpandableList(card, finding.Details, 6, "more recorded details", (detail, _) =>
            {
                var label = finding.AffectedCount > 1 ? $"{detail.Label} · {detail.AffectedCount:N0} events" : detail.Label;
                var row = new StackPanel { Spacing = 2 };
                row.Children.Add(Text(label, secondary: true));
                row.Children.Add(Text(detail.Value));
                return row;
            });
            card.Children.Add(Text(basis, secondary: true));
            var supporting = finding.IncidentKeys.Where(evidence.ContainsKey).Select(key => evidence[key])
                .OrderBy(item => item.Timestamp).ToArray();
            var records = finding.EvidenceRecords is { Count: > 0 } explicitRecords
                ? explicitRecords : supporting.SelectMany(item => item.Records.Take(3)).DistinctBy(record => record.Key).ToArray();
            if (records.Count > 0)
                card.Children.Add(SupportingRecordDetails(records));
            if (supporting.Length > 1)
            {
                var preferred = supporting.LastOrDefault(item => contextKeys.Contains(item.Key)) ?? supporting[^1];
                card.Children.Add(Action($"Open {supporting.Length:N0} supporting events in Timeline", (_, _) =>
                    DrillTo(supporting.Select(item => item.Key), finding.Title,
                        new DateRange(supporting[0].Timestamp, supporting[^1].Timestamp.AddTicks(1)), preferred.Key)));
            }
            return new Expander
            {
                Header = header,
                Content = card,
                IsExpanded = expanded,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
        }
    }

    private static FrameworkElement SupportLabel(FindingSupport support)
    {
        var label = Text($"{support} evidence");
        var (glyph, brush) = support switch
        {
            FindingSupport.Strong => ("\uE73E", "SystemFillColorSuccessBrush"),
            FindingSupport.Moderate => ("\uE946", "AccentTextFillColorPrimaryBrush"),
            _ => ("\uE721", "SystemFillColorCautionBrush")
        };
        if (Application.Current.Resources.TryGetValue(brush, out var value) && value is Brush accent)
            label.Foreground = accent;
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        row.Children.Add(new FontIcon { Glyph = glyph, FontSize = 12, Foreground = label.Foreground });
        row.Children.Add(label);
        return row;
    }

    private Expander SupportingRecordDetails(IReadOnlyList<EventRecord> records)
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
                {
                    if (record.Provider.Equals("nvlddmkm", StringComparison.OrdinalIgnoreCase))
                        source.Children.Add(Text(IncidentAnalysis.DescribeGraphicsEvidence(record), secondary: true));
                    source.Children.Add(RecordDetail(record));
                }
                if (group.Count() > 2)
                    source.Children.Add(Text("Showing the first two records from this source.", secondary: true));
                groups.Children.Add(source);
            }
            details.Content = groups;
        };
        return details;
    }

    private void AddSymptoms(StackPanel panel, IReadOnlyList<DiagnosticSymptom> symptoms, bool linked)
    {
        AddExpandableList(panel, symptoms, 3, "more observations", (symptom, _) =>
        {
            var latest = symptom.Latest;
            var description = IncidentDescription.Create(latest);
            var when = symptom.Events.Count > 1
                ? $"{symptom.Events.Count:N0} events · Latest {LocalStamp(latest.Timestamp)}"
                : LocalStamp(latest.Timestamp);
            if (linked)
            {
                return EventAction(latest, when, (_, _) =>
                    DrillTo(symptom.Events.Select(item => item.Key), symptom.Title, select: latest.Key));
            }

            var text = new StackPanel { Spacing = 3 };
            text.Children.Add(Text(symptom.Title));
            text.Children.Add(Text(description.Preview, secondary: true));
            text.Children.Add(Text(when, secondary: true));
            return WithEventIcon(text, latest.Category, latest.Kind, IncidentSeverityClassifier.Classify(latest));
        });
    }

    private static void AddExpandableList<T>(StackPanel panel, IReadOnlyList<T> entries, int limit, string remainder,
        Func<T, int, FrameworkElement> create)
    {
        for (var index = 0; index < Math.Min(entries.Count, limit); index++)
            panel.Children.Add(create(entries[index], index));
        if (entries.Count <= limit)
            return;

        var more = new Expander
        {
            Header = $"Show {entries.Count - limit:N0} {remainder}",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        more.Expanding += (_, _) =>
        {
            if (more.Content is not null)
                return;
            var rows = new StackPanel { Spacing = 6 };
            for (var index = limit; index < entries.Count; index++)
                rows.Children.Add(create(entries[index], index));
            more.Content = rows;
        };
        panel.Children.Add(more);
    }
}
