using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Web.WebView2.Core;
using Windows.ApplicationModel.DataTransfer;
using Microsoft.Windows.Storage.Pickers;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private AnalysisReport? analysisReport;
    private AnalysisReport? renderedAnalysisReport;
    private AnalysisReportPrinter? analysisReportPrinter;
    private bool savingAnalysisReport;
    private bool showingOriginalReportRecord;
    private bool reportHtmlReady;
    private Task? analysisWebViewInitialization;

    private void OpenAnalysisReport(AnalysisReport report) =>
        NavigateTo(DashboardPage.Analysis, () =>
        {
            analysisReport = report;
            AnalysisNavigation.Visibility = Visibility.Visible;
        });

    private sealed class ReportNavigation
    {
        internal ulong? Id { get; set; }
        internal TaskCompletionSource<bool> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private CancellationTokenSource? reportPreviewCancellation;
    private ReportNavigation? pendingReportNavigation;

    private async void ShowAnalysisReport()
    {
        if (analysisReport is not { } report || ReferenceEquals(renderedAnalysisReport, report))
            return;

        reportPreviewCancellation?.Cancel();
        using var preview = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        preview.CancelAfter(TimeSpan.FromSeconds(8));
        reportPreviewCancellation = preview;
        renderedAnalysisReport = report;

        // Keep the report readable while the browser starts or if its runtime is unavailable.
        ShowReportFallback(report);
        AnalysisBrowser.Visibility = Visibility.Visible;

        var navigation = new ReportNavigation();
        var initialization = analysisWebViewInitialization ??= InitializeReportBrowserAsync();
        try
        {
            await initialization.WaitAsync(preview.Token);
            preview.Token.ThrowIfCancellationRequested();
            pendingReportNavigation = navigation;
            AnalysisBrowser.CoreWebView2.NavigateToString(report.ToHtml(embedded: true));
            if (!await navigation.Completion.Task.WaitAsync(preview.Token))
                return;
            preview.Token.ThrowIfCancellationRequested();

            reportHtmlReady = true;
            AnalysisFallback.Visibility = Visibility.Collapsed;
            AnalysisBrowser.Opacity = 1;
            AnalysisBrowser.IsHitTestVisible = true;
        }
        catch (Exception error) when (error is OperationCanceledException or COMException or InvalidOperationException
            or IOException or UnauthorizedAccessException)
        {
            // The native report is already available.
        }
        finally
        {
            if (ReferenceEquals(analysisWebViewInitialization, initialization) &&
                (initialization.IsCanceled || initialization.IsFaulted))
                analysisWebViewInitialization = null;
            if (ReferenceEquals(pendingReportNavigation, navigation))
                pendingReportNavigation = null;
            if (ReferenceEquals(reportPreviewCancellation, preview))
            {
                reportPreviewCancellation = null;
                if (!reportHtmlReady && !lifetime.IsCancellationRequested)
                    AnalysisBrowser.Visibility = Visibility.Collapsed;
            }
        }
    }

    private async Task InitializeReportBrowserAsync()
    {
        await AnalysisBrowser.EnsureCoreWebView2Async();
        var browser = AnalysisBrowser.CoreWebView2;
        browser.Settings.IsScriptEnabled = false;
        browser.Settings.IsWebMessageEnabled = false;
        browser.Settings.AreHostObjectsAllowed = false;
        browser.Settings.AreDevToolsEnabled = false;
        browser.NewWindowRequested += (_, args) => args.Handled = true;
        browser.NavigationStarting += ReportNavigationStarting;
        browser.NavigationCompleted += (_, args) =>
        {
            if (pendingReportNavigation is { Id: var id } navigation && id == args.NavigationId)
                navigation.Completion.TrySetResult(args.IsSuccess);
        };
    }

    private async void ReportNavigationStarting(CoreWebView2 sender, CoreWebView2NavigationStartingEventArgs args)
    {
        // NavigateToString reports a data URL during navigation even though the document's origin is about:blank.
        var generatedHtml = args.Uri.StartsWith("data:text/html;", StringComparison.OrdinalIgnoreCase);
        var blank = args.Uri.Equals("about:blank", StringComparison.OrdinalIgnoreCase);
        if (!args.IsUserInitiated && (generatedHtml || blank) && pendingReportNavigation is { Id: null } navigation)
        {
            navigation.Id = args.NavigationId;
            return;
        }

        if (Uri.TryCreate(args.Uri, UriKind.Absolute, out var target) &&
            target.Fragment.StartsWith("#evidence-", StringComparison.Ordinal) &&
            Uri.TryCreate(sender.Source, UriKind.Absolute, out var sourceDocument) &&
            target.GetLeftPart(UriPartial.Query) == sourceDocument.GetLeftPart(UriPartial.Query))
            return;

        args.Cancel = true;
        if (!args.IsUserInitiated || !reportHtmlReady || renderedAnalysisReport is not { } report)
            return;

        if (args.Uri.StartsWith(AnalysisReport.RecordEndpoint, StringComparison.Ordinal) &&
            int.TryParse(args.Uri.AsSpan(AnalysisReport.RecordEndpoint.Length), out var number) &&
            number > 0 && number <= report.Evidence.Count)
        {
            if (showingOriginalReportRecord)
                return;

            showingOriginalReportRecord = true;
            try
            {
                var item = report.Evidence[number - 1];
                var scroll = new ScrollViewer { Content = BuildRecordContent(item.Record), MaxHeight = 480 };
                await Dialog(AnalysisSection.EvidenceLabel(item), scroll).ShowAsync();
            }
            finally
            {
                showingOriginalReportRecord = false;
            }
            return;
        }

        var source = report.Sections.SelectMany(section => section.Sources).Select(citation => citation.Source)
            .FirstOrDefault(candidate => candidate.Url.AbsoluteUri.Equals(args.Uri, StringComparison.Ordinal));
        if (source is not null)
            await global::Windows.System.Launcher.LaunchUriAsync(source.Url);
    }

    private void ShowReportFallback(AnalysisReport report)
    {
        reportHtmlReady = false;
        AnalysisBrowser.Opacity = 0;
        AnalysisBrowser.IsHitTestVisible = false;
        AnalysisFallback.Visibility = Visibility.Visible;
        AnalysisFallbackText.Text = report.ToPlainText();
        PrintAnalysisButton.IsEnabled = true;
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
            if (reportHtmlReady)
            {
                AnalysisBrowser.CoreWebView2.ShowPrintUI(CoreWebView2PrintDialogKind.Browser);
                return;
            }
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
