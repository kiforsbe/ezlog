using System.Runtime.InteropServices;
using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private bool diagnosticDialogActive;

    private void AddDiagnosticActions(StackPanel panel, IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings, DateRange selectionRange,
        StatisticsReport? statistics = null)
    {
        if (!selected.Any(item => item.Records.Count > 0))
            return;

        var analyze = Action(AnalysisActionLabel(), async (sender, _) =>
        {
            await AnalyzeDiagnosticsAsync(selected, snapshot, findings, selectionRange, statistics, previewOnly: false);
            UpdateAnalysisAction((Button)sender);
        });
        panel.Children.Add(analyze);
        panel.Children.Add(Action("Export analysis prompt", async (_, _) =>
            await ExportDiagnosticPromptAsync(selected, snapshot, findings, selectionRange, statistics)));
        var options = new Button { Content = "Analysis options" };
        var menu = new MenuFlyout();
        var preview = new MenuFlyoutItem { Text = "Preview shared evidence" };
        preview.Click += async (_, _) =>
            await AnalyzeDiagnosticsAsync(selected, snapshot, findings, selectionRange, statistics, previewOnly: true);
        var connections = new MenuFlyoutItem { Text = "Manage OpenAI connection" };
        connections.Click += async (_, _) =>
        {
            if (diagnosticDialogActive)
                return;
            diagnosticDialogActive = true;
            try
            {
                await ConfigureAnalysisConnectionAsync(lifetime.Token);
                UpdateAnalysisAction(analyze);
            }
            finally
            {
                diagnosticDialogActive = false;
            }
        };
        menu.Items.Add(preview);
        menu.Items.Add(connections);
        options.Flyout = menu;
        panel.Children.Add(options);
    }

    private void UpdateAnalysisAction(Button button)
    {
        var label = AnalysisActionLabel();
        button.Content = Text(label);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, label);
    }

    private Task<DiagnosticBundle> CollectDiagnosticBundleAsync(IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings, DateRange selectionRange,
        StatisticsReport? statistics, CancellationToken token)
    {
        var sourceCoverage = CurrentCoverage();
        var available = loadedRange;
        var extras = new List<string> { $"Windows build at collection · {Environment.OSVersion.Version}" };
        if (demoMode)
            extras = ["Demo incident data"];
        else if (selected.Any(item => item.Category == Categories.Display) || findings.Any(item => item.Area == SymptomArea.Display))
        {
            extras.AddRange(displayDrivers.Select(driver =>
                $"Graphics adapter at collection · {driver.Device} · driver {driver.Version ?? "version unavailable"}"));
        }

        return Task.Run(() => DiagnosticBundle.Create(selected, snapshot, findings, selectionRange, available,
            sourceCoverage, extras, statistics, DateTimeOffset.UtcNow), token);
    }

    private async Task ExportDiagnosticPromptAsync(IReadOnlyList<Incident> selected, IReadOnlyList<Incident> snapshot,
        IReadOnlyList<CauseFinding> findings, DateRange selectionRange, StatisticsReport? statistics)
    {
        if (diagnosticDialogActive)
            return;

        diagnosticDialogActive = true;
        try
        {
            var bundle = await CollectDiagnosticBundleAsync(selected, snapshot, findings, selectionRange, statistics, lifetime.Token);
            var preview = new StackPanel { Spacing = 8 };
            preview.Children.Add(Text($"{bundle.Selected.Count:N0} selected {(bundle.Selected.Count == 1 ? "incident" : "incidents")} · " +
                $"{bundle.Records.Count:N0} evidence {(bundle.Records.Count == 1 ? "record" : "records")}"));
            preview.Children.Add(Text($"{LocalStamp(selectionRange.Start)} to {LocalStamp(selectionRange.End)}", secondary: true));
            preview.Children.Add(Text("The ZIP contains a reusable prompt, supporting Windows records and log excerpts. Original messages and XML can contain private information. Review the files before sharing them."));
            var artifacts = demoMode ? [] : WindowsDiagnosticOriginals.Find(bundle);
            var includeOriginals = new CheckBox { Content = "Include referenced graphics dumps if accessible" };
            if (artifacts.Count > 0)
            {
                preview.Children.Add(includeOriginals);
                preview.Children.Add(Text("A dump may contain private information from system memory. The manifest lists unavailable files.", secondary: true));
            }
            var confirmation = Dialog("Export diagnostic prompt", preview, "Choose file…");
            confirmation.CloseButtonText = "Cancel";
            if (await confirmation.ShowAsync() != ContentDialogResult.Primary)
                return;

            var picker = new FileSavePicker(AppWindow.Id)
            {
                SuggestedFileName = $"ezlog-analysis-{bundle.CollectedAt.ToLocalTime():yyyyMMdd-HHmmss}.zip",
                DefaultFileExtension = ".zip"
            };
            picker.FileTypeChoices.Add("Diagnostic bundle", [".zip"]);
            if (await picker.PickSaveFileAsync() is not { } file)
                return;

            var chosenArtifacts = includeOriginals.IsChecked == true ? artifacts : null;
            await Task.Run(() => SaveDiagnosticArchive(bundle, file.Path, chosenArtifacts, lifetime.Token), lifetime.Token);
            await Dialog("Diagnostic export saved", Text("Extract the ZIP and use prompt.md with the supporting files.")).ShowAsync();
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or COMException)
        {
            if (!lifetime.IsCancellationRequested)
                await Dialog("Export failed", Text("The diagnostic bundle could not be saved. Check the destination and try again.")).ShowAsync();
        }
        finally
        {
            diagnosticDialogActive = false;
        }
    }

    private static void SaveDiagnosticArchive(DiagnosticBundle bundle, string path,
        IReadOnlyList<DiagnosticOriginalArtifact>? artifacts, CancellationToken token)
    {
        var temporary = Path.Combine(Path.GetDirectoryName(path)!, $".ezlog-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                bundle.WriteArchive(stream, token, artifacts);
            token.ThrowIfCancellationRequested();
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
