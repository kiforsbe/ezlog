using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Microsoft.Windows.Storage.Pickers;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private AnalysisReport? analysisReport;
    private AnalysisReport? renderedAnalysisReport;
    private AnalysisReportPrinter? analysisReportPrinter;
    private bool savingAnalysisReport;

    private void OpenAnalysisReport(AnalysisReport report) =>
        NavigateTo(DashboardPage.Analysis, () =>
        {
            analysisReport = report;
            AnalysisNavigation.Visibility = Visibility.Visible;
        });

    private void ShowAnalysisReport()
    {
        if (analysisReport is not { } report || ReferenceEquals(renderedAnalysisReport, report))
            return;

        renderedAnalysisReport = report;
        AnalysisContent.Children.Clear();
        var overview = new StackPanel { Spacing = 6 };
        overview.Children.Add(Heading(report.Subject, title: true));
        overview.Children.Add(ReportText(report.Scope, secondary: true));
        var overviewCard = new Border { Child = overview, Style = (Style)Workspace.Resources["AnalysisSummaryCardStyle"] };
        AnalysisContent.Children.Add(overviewCard);

        var evidenceRows = new StackPanel { Spacing = 6 };
        var evidence = new Expander
        {
            Header = $"Windows evidence ({report.Evidence.Count})",
            Content = evidenceRows,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        var records = new List<Expander>();
        evidence.Expanding += (_, _) =>
        {
            if (records.Count > 0)
                return;
            foreach (var item in report.Evidence)
            {
                var number = records.Count + 1;
                var row = new Expander
                {
                    Header = Text($"[{number}] {AnalysisSection.EvidenceLabel(item)}"),
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
                row.Expanding += (_, _) =>
                {
                    if (row.Content is not null)
                        return;
                    var original = new StackPanel { Spacing = 6 };
                    original.Children.Add(ReportText(item.Reference, secondary: true));
                    original.Children.Add(BuildRecordContent(item.Record));
                    row.Content = original;
                };
                records.Add(row);
                evidenceRows.Children.Add(row);
            }
        };

        foreach (var section in report.Sections)
        {
            var group = new StackPanel { Spacing = 8 };
            group.Children.Add(ReportText(section.Text));
            if (section.References.Count > 0)
            {
                var supporting = new HyperlinkButton
                {
                    Content = Text($"Supporting records ({section.References.Count})"),
                    Padding = new Thickness(0, 4, 0, 4)
                };
                supporting.Click += (_, _) =>
                {
                    evidence.IsExpanded = true;
                    if (records.Count == 0)
                        return;
                    var first = records[section.References[0] - 1];
                    first.IsExpanded = true;
                    AnalysisPage.UpdateLayout();
                    first.Focus(FocusState.Programmatic);
                    first.StartBringIntoView();
                };
                group.Children.Add(supporting);
            }
            foreach (var citation in section.Sources)
            {
                var source = citation.Source;
                var link = new HyperlinkButton
                {
                    Content = Text($"{citation.Marker} {source.Title} \u00B7 {source.Url.Host}"),
                    NavigateUri = source.Url,
                    Padding = new Thickness(0, 4, 0, 4)
                };
                ToolTipService.SetToolTip(link, source.Url.AbsoluteUri);
                group.Children.Add(link);
            }

            if (section.Details)
                AnalysisContent.Children.Add(new Expander
                {
                    Header = Text(section.Heading),
                    Content = group,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                });
            else
            {
                group.Children.Insert(0, Heading(section.Heading));
                group.Margin = new Thickness(0, 6, 0, 6);
                AnalysisContent.Children.Add(group);
            }
        }

        if (report.Evidence.Count > 0)
            AnalysisContent.Children.Add(evidence);
        AnalysisContent.Children.Add(ReportText(report.Summary, secondary: true));
        AnalysisPage.ChangeView(null, 0, null, disableAnimation: true);
    }

    private static TextBlock ReportText(string value, bool secondary = false)
    {
        var text = Text(value, secondary);
        text.IsTextSelectionEnabled = true;
        if (!secondary)
        {
            text.FontSize = 15;
            text.LineHeight = 23;
        }
        return text;
    }

    private async void CopyAnalysisReport_Click(object sender, RoutedEventArgs args)
    {
        if (analysisReport is not { } report)
            return;

        try
        {
            var data = new DataPackage();
            data.SetText(report.ToPlainText());
            Clipboard.SetContent(data);
        }
        catch (COMException)
        {
            await Dialog("Report could not be copied", Text("The clipboard is unavailable. Try again.")).ShowAsync();
        }
    }

    private async void ExportAnalysisReport_Click(object sender, RoutedEventArgs args)
    {
        if (analysisReport is not { } report || savingAnalysisReport)
            return;

        savingAnalysisReport = true;
        try
        {
            var picker = new FileSavePicker(AppWindow.Id)
            {
                SuggestedFileName = $"ezlog-analysis-{report.CreatedAt:yyyyMMdd-HHmmss}.html",
                DefaultFileExtension = ".html"
            };
            picker.FileTypeChoices.Add("HTML report", [".html"]);
            if (await picker.PickSaveFileAsync() is { } file)
                await File.WriteAllTextAsync(file.Path, report.ToHtml(), lifetime.Token);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or COMException)
        {
            if (!lifetime.IsCancellationRequested)
                await Dialog("Report could not be saved", Text("Check the destination and try again.")).ShowAsync();
        }
        finally
        {
            savingAnalysisReport = false;
        }
    }

    private async void PrintAnalysisReport_Click(object sender, RoutedEventArgs args)
    {
        if (analysisReport is not { } report)
            return;

        try
        {
            analysisReportPrinter ??= new(WinRT.Interop.WindowNative.GetWindowHandle(this), AnalysisPrintCanvas, ReportPrintFailed);
            await analysisReportPrinter.ShowAsync(report);
        }
        catch (Exception error) when (error is COMException or InvalidOperationException or NotSupportedException)
        {
            ReportPrintFailed();
        }
    }

    private async void ReportPrintFailed()
    {
        if (!lifetime.IsCancellationRequested)
            await Dialog("Report could not be printed", Text("Check your printing settings, or export the HTML report and print it from a browser.")).ShowAsync();
    }
}
