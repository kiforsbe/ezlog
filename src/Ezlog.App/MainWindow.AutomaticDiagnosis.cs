using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private sealed record AutomaticDiagnosis(IReadOnlyList<Incident> Selected, IReadOnlyList<Incident> Snapshot,
        IReadOnlyList<CauseFinding> Findings, IReadOnlyList<DiagnosticInspection> Inspections);
    private sealed record CachedInspection(DateTimeOffset Started, Task<WindowsDiagnosticResult> Result);
    private readonly Dictionary<string, CachedInspection> diagnosticInspections = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim inspectionSlot = new(1);

    private bool UsesLocalInspection(Incident incident) =>
        !demoMode && incident.Category != Categories.Markers && incident.Records.Count > 0;

    private void AddAutomaticDiagnosis(StackPanel target, IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings, DateRange range,
        Action<Incident>? updateEvent = null)
    {
        if (!selected.Any(UsesLocalInspection))
        {
            AddCapturedDetails(target, selected);
            AddDiagnosis(target, selected, snapshot, findings);
            return;
        }

        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(Text("Checking related Windows evidence...", secondary: true));
        AddCapturedDetails(panel, selected);
        AddDiagnosis(panel, selected, snapshot, findings);
        var started = false;
        panel.Loaded += async (_, _) =>
        {
            if (started)
                return;
            started = true;
            using var pending = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            void Cancel(object sender, RoutedEventArgs args) => pending.Cancel();
            panel.Unloaded += Cancel;
            try
            {
                await Task.Delay(250, pending.Token);
                var result = await InspectDiagnosisAsync(selected, snapshot, findings, range, pending.Token);
                pending.Token.ThrowIfCancellationRequested();
                if (result.Selected is [var refreshed])
                    updateEvent?.Invoke(refreshed);
                panel.Children.Clear();
                AddCapturedDetails(panel, result.Selected);
                AddDiagnosis(panel, result.Selected, result.Snapshot, result.Findings);
                AddInspectionDetails(panel, result.Inspections);
            }
            catch (OperationCanceledException) when (pending.IsCancellationRequested)
            {
                started = false;
            }
            finally
            {
                panel.Unloaded -= Cancel;
            }
        };
        target.Children.Add(panel);
    }

    private void AddCapturedDetails(StackPanel panel, IReadOnlyList<Incident> selected)
    {
        if (selected is [var incident])
        {
            var details = IncidentDescription.Create(incident).Details;
            if (details.Count > 0)
            {
                panel.Children.Add(Heading("Details Windows captured"));
                foreach (var fact in details)
                    panel.Children.Add(Text(fact));
            }
            if (IncidentDescription.MicrosoftUpdateLink(incident) is { } link)
                panel.Children.Add(new HyperlinkButton { Content = "View update information from Microsoft", NavigateUri = link });
        }
    }

    private void AddInspectionDetails(StackPanel panel, IReadOnlyList<DiagnosticInspection> inspections)
    {
        if (inspections.Count == 0)
            return;

        var content = new StackPanel { Spacing = 10 };
        AddExpandableList(content, inspections, 5, "more evidence checks", (inspection, _) =>
        {
            var evidence = new StackPanel { Spacing = 6 };
            evidence.Children.Add(Text(inspection.Title));
            evidence.Children.Add(Text(inspection.Result, secondary: true));
            AddExpandableList(evidence, inspection.Records, 3, "more Windows records", (record, _) => RecordDetail(record));
            return evidence;
        });
        panel.Children.Add(new Expander
        {
            Header = "Automatic evidence checks",
            Content = content,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        });
    }

    private async Task<AutomaticDiagnosis> InspectDiagnosisAsync(IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings, DateRange range, CancellationToken token)
    {
        if (!selected.Any(UsesLocalInspection))
            return new(selected, snapshot, findings, []);

        var key = string.Join("\n", selected.SelectMany(item => item.Records).Select(record => record.Key)
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        var now = DateTimeOffset.UtcNow;
        if (!diagnosticInspections.TryGetValue(key, out var cached) || cached.Result.IsCanceled ||
            (cached.Result.IsCompleted && now - cached.Started > TimeSpan.FromSeconds(45)))
        {
            diagnosticInspections[key] = cached = new(now, CollectInspectionAsync(selected, token));
            if (diagnosticInspections.Count > 8)
                diagnosticInspections.Remove(diagnosticInspections.MinBy(item => item.Value.Started).Key);
        }
        WindowsDiagnosticResult inspection;
        try
        {
            inspection = await cached.Result.WaitAsync(token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            if (diagnosticInspections.TryGetValue(key, out var current) && ReferenceEquals(current, cached))
                diagnosticInspections.Remove(key);
            return await InspectDiagnosisAsync(selected, snapshot, findings, range, token);
        }
        return await Task.Run(() =>
        {
            if (inspection.Records.Count > 0)
            {
                token.ThrowIfCancellationRequested();
                (selected, snapshot) = IncidentBuilder.RefreshDiagnosticEvidence(selected, snapshot, inspection.Records);
                findings = IncidentAnalysis.Analyze(snapshot, selected, range);
            }
            return new AutomaticDiagnosis(selected, snapshot, findings, inspection.Inspections);
        }, token);
    }

    private async Task<WindowsDiagnosticResult> CollectInspectionAsync(IReadOnlyList<Incident> selected, CancellationToken queueToken)
    {
        await inspectionSlot.WaitAsync(queueToken);
        try
        {
            return await WindowsDiagnosticInspection.CollectAsync(selected, lifetime.Token);
        }
        finally
        {
            inspectionSlot.Release();
        }
    }
}
