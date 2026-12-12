using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Printing;
using Windows.Foundation;
using Windows.Graphics.Printing;
using Windows.UI.Text;

namespace Ezlog.App;

internal sealed class AnalysisReportPrinter : IDisposable
{
    private readonly nint window;
    private readonly Canvas canvas;
    private readonly PrintManager manager;
    private readonly PrintDocument document = new();
    private readonly IPrintDocumentSource source;
    private readonly Action failed;
    private AnalysisReport? report;

    internal AnalysisReportPrinter(nint window, Canvas canvas, Action failed)
    {
        this.window = window;
        this.canvas = canvas;
        this.failed = failed;
        source = document.DocumentSource;
        manager = PrintManagerInterop.GetForWindow(window);
        manager.PrintTaskRequested += PrintTaskRequested;
        document.Paginate += Paginate;
        document.GetPreviewPage += (_, args) =>
        {
            if (args.PageNumber > 0 && args.PageNumber <= canvas.Children.Count)
                document.SetPreviewPage(args.PageNumber, canvas.Children[args.PageNumber - 1]);
        };
        document.AddPages += (_, _) =>
        {
            foreach (var page in canvas.Children)
                document.AddPage(page);
            document.AddPagesComplete();
        };
    }

    internal async Task ShowAsync(AnalysisReport analysis)
    {
        if (report is not null)
            return;

        report = analysis;
        var shown = false;
        try
        {
            shown = await PrintManagerInterop.ShowPrintUIForWindowAsync(window);
        }
        finally
        {
            if (!shown)
                Reset();
        }
        if (!shown)
            failed();
    }

    private void PrintTaskRequested(PrintManager sender, PrintTaskRequestedEventArgs args)
    {
        var task = args.Request.CreatePrintTask(AnalysisReport.Title, request => request.SetSource(source));
        task.Completed += (_, result) =>
        {
            var failure = result.Completion == PrintTaskCompletion.Failed;
            canvas.DispatcherQueue.TryEnqueue(() =>
            {
                if (report is null)
                    return;
                Reset();
                if (failure)
                    failed();
            });
        };
    }

    private void Paginate(object sender, PaginateEventArgs args)
    {
        canvas.Children.Clear();
        if (report is not { } analysis)
            return;

        var page = args.PrintTaskOptions.GetPageDescription(0);
        const double minimumMargin = 42;
        var left = Math.Max(minimumMargin, page.ImageableRect.Left);
        var top = Math.Max(minimumMargin, page.ImageableRect.Top);
        var right = Math.Max(minimumMargin, page.PageSize.Width - page.ImageableRect.Right);
        var bottom = Math.Max(minimumMargin, page.PageSize.Height - page.ImageableRect.Bottom);
        if (left + right >= page.PageSize.Width || top + bottom >= page.PageSize.Height)
        {
            left = page.ImageableRect.Left;
            top = page.ImageableRect.Top;
            right = page.PageSize.Width - page.ImageableRect.Right;
            bottom = page.PageSize.Height - page.ImageableRect.Bottom;
        }
        var margin = new Thickness(left, top, right, bottom);
        var text = new RichTextBlock
        {
            Foreground = new SolidColorBrush(Colors.Black),
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap
        };
        text.Blocks.Add(Paragraph(AnalysisReport.Title, 23, FontWeights.SemiBold));
        text.Blocks.Add(Paragraph(analysis.Subject, 16, FontWeights.SemiBold));
        text.Blocks.Add(Paragraph(analysis.Scope, 12));
        text.Blocks.Add(Paragraph(analysis.Summary, 12));
        foreach (var section in analysis.Sections)
        {
            text.Blocks.Add(Paragraph(ReportMarkdown.Plain(section.Heading), 15, FontWeights.SemiBold));
            text.Blocks.Add(Paragraph(ReportMarkdown.Plain(section.Text), 12));
            if (section.References.Count > 0)
                text.Blocks.Add(Paragraph(AnalysisReport.SupportingRecords(section), 11));
            foreach (var citation in section.Sources)
                text.Blocks.Add(Paragraph($"{citation.Marker} {citation.Source.Title}\n{citation.Source.Url.AbsoluteUri}", 11));
        }

        if (analysis.Evidence.Count > 0)
        {
            text.Blocks.Add(Paragraph("Windows evidence", 15, FontWeights.SemiBold));
            for (var index = 0; index < analysis.Evidence.Count; index++)
                text.Blocks.Add(Paragraph($"[{index + 1}] {AnalysisReport.EvidenceLine(analysis.Evidence[index])}", 11));
        }

        AddPage(text);
        if (text.HasOverflowContent)
        {
            var overflow = new RichTextBlockOverflow();
            text.OverflowContentTarget = overflow;
            AddPage(overflow);
            while (overflow.HasOverflowContent && (overflow.ContentEnd?.Offset ?? 0) > (overflow.ContentStart?.Offset ?? 0))
            {
                var next = new RichTextBlockOverflow();
                overflow.OverflowContentTarget = next;
                AddPage(next);
                overflow = next;
            }
        }
        document.SetPreviewPageCount(canvas.Children.Count, PreviewPageCountType.Final);

        void AddPage(FrameworkElement content)
        {
            var sheet = new Border
            {
                Width = page.PageSize.Width,
                Height = page.PageSize.Height,
                Padding = margin,
                Background = new SolidColorBrush(Colors.White),
                Child = content
            };
            Canvas.SetLeft(sheet, -page.PageSize.Width - 10);
            canvas.Children.Add(sheet);
            sheet.Measure(page.PageSize);
            sheet.Arrange(new Rect(0, 0, page.PageSize.Width, page.PageSize.Height));
            canvas.UpdateLayout();
        }
    }

    private static Paragraph Paragraph(string value, double size, FontWeight? weight = null)
    {
        var paragraph = new Paragraph { FontSize = size, FontWeight = weight ?? FontWeights.Normal, Margin = new Thickness(0, 0, 0, 8) };
        paragraph.Inlines.Add(new Run { Text = value });
        return paragraph;
    }

    private void Reset()
    {
        report = null;
        canvas.Children.Clear();
    }

    public void Dispose()
    {
        manager.PrintTaskRequested -= PrintTaskRequested;
        Reset();
    }
}
