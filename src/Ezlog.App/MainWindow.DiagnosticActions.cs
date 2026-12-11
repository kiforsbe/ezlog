using System.Runtime.InteropServices;
using Ezlog.Core;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private bool exportingDiagnostics;

    private void AddDiagnosticActions(StackPanel panel, IReadOnlyList<Incident> selected,
        IReadOnlyList<Incident> snapshot, IReadOnlyList<CauseFinding> findings, DateRange selectionRange,
        StatisticsReport? statistics = null)
    {
        if (!selected.Any(item => item.Records.Count > 0))
            return;

        panel.Children.Add(Action("Export analysis prompt", async (_, _) =>
            await ExportDiagnosticPromptAsync(selected, snapshot, findings, selectionRange, statistics)));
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
        if (exportingDiagnostics)
            return;

        exportingDiagnostics = true;
        try
        {
            var bundle = await CollectDiagnosticBundleAsync(selected, snapshot, findings, selectionRange, statistics, lifetime.Token);
            var preview = new StackPanel { Spacing = 8 };
            preview.Children.Add(Text($"{bundle.Selected.Count:N0} selected {(bundle.Selected.Count == 1 ? "incident" : "incidents")} · " +
                $"{bundle.Records.Count:N0} evidence {(bundle.Records.Count == 1 ? "record" : "records")}"));
            preview.Children.Add(Text($"{LocalStamp(selectionRange.Start)} to {LocalStamp(selectionRange.End)}", secondary: true));
            preview.Children.Add(Text("The ZIP contains a reusable prompt, supporting Windows records and log excerpts. Original messages and XML can contain private information. Review the files before sharing them."));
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

            await Task.Run(() => SaveDiagnosticArchive(bundle, file.Path, lifetime.Token), lifetime.Token);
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
            exportingDiagnostics = false;
        }
    }

    private static void SaveDiagnosticArchive(DiagnosticBundle bundle, string path, CancellationToken token)
    {
        var temporary = Path.Combine(Path.GetDirectoryName(path)!, $".ezlog-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                bundle.WriteArchive(stream, token);
            token.ThrowIfCancellationRequested();
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
