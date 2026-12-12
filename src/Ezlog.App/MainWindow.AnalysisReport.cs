using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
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
        AnalysisContent.Children.Add(Text(report.Summary, secondary: true));
        foreach (var section in report.Sections)
        {
            var group = new StackPanel { Spacing = 8, Margin = new Thickness(0, 4, 0, 8) };
            group.Children.Add(Heading(section.Heading));
            group.Children.Add(Text(section.Text));
            foreach (var item in section.Evidence)
            {
                var header = new StackPanel { Spacing = 3 };
                header.Children.Add(Text(AnalysisSection.EvidenceLabel(item)));
                header.Children.Add(Text(item.Reference, secondary: true));
                var detail = new Expander
                {
                    Header = header,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
                AutomationProperties.SetName(detail, $"Evidence {item.Reference}, {item.Record.Provider} event {item.Record.Id}");
                detail.Expanding += (_, _) => detail.Content ??= BuildRecordContent(item.Record);
                group.Children.Add(detail);
            }
            foreach (var source in section.Sources)
            {
                var link = new HyperlinkButton { Content = $"{source.Title} · {source.Url.Host}", NavigateUri = source.Url };
                ToolTipService.SetToolTip(link, source.Url.AbsoluteUri);
                group.Children.Add(link);
            }
            AnalysisContent.Children.Add(group);
        }
        AnalysisPage.ChangeView(null, 0, null, disableAnimation: true);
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
