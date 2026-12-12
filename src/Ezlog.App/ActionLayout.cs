using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Windows.Foundation;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private static Button IconButton(string label, string glyph, bool iconOnly = false)
    {
        var button = new Button { HorizontalAlignment = HorizontalAlignment.Left };
        SetButtonLabel(button, label, glyph, iconOnly);
        return button;
    }

    private static void SetButtonLabel(Button button, string label, string glyph, bool iconOnly = false)
    {
        var icon = new FontIcon { Glyph = glyph, FontSize = 16, VerticalAlignment = VerticalAlignment.Center };
        if (iconOnly)
            button.Content = icon;
        else
        {
            var content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            content.Children.Add(icon);
            content.Children.Add(Text(label));
            button.Content = content;
        }

        AutomationProperties.SetName(button, label);
        ToolTipService.SetToolTip(button, label);
    }

    private static Panel ButtonRow(params Button[] buttons)
    {
        var row = new ActionRow();
        foreach (var button in buttons)
            row.Children.Add(button);
        return row;
    }

    private static FrameworkElement EventMetadata(IncidentSeverity severity, string text)
    {
        if (severity == IncidentSeverity.Routine)
            return Text(text, secondary: true);

        var row = new Grid { ColumnSpacing = 8 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.Children.Add(SeverityIcon(severity));
        var label = Text(severity.ToString(), secondary: true);
        Grid.SetColumn(label, 1);
        row.Children.Add(label);
        var metadata = Text(text, secondary: true);
        Grid.SetColumn(metadata, 2);
        row.Children.Add(metadata);
        return row;
    }

    private static FontIcon SeverityIcon(IncidentSeverity severity) => new()
    {
        Glyph = severity switch
        {
            IncidentSeverity.Critical or IncidentSeverity.Error => "\uE783",
            IncidentSeverity.Warning => "\uE7BA",
            _ => "\uE946"
        },
        FontSize = 14,
        VerticalAlignment = VerticalAlignment.Center
    };

    private static Button EventAction(Incident incident, string metadata, RoutedEventHandler handler)
    {
        var headline = IncidentDescription.Headline(incident);
        var severity = IncidentSeverityClassifier.Classify(incident);
        var repeat = TimelineRow.RepeatMetadata(incident);
        var content = new StackPanel { Spacing = 3 };
        var title = Text(headline);
        title.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        content.Children.Add(title);
        content.Children.Add(Text(metadata, secondary: true));
        if (repeat.Length > 0)
            content.Children.Add(Text(repeat, secondary: true));
        var row = WithEventIcon(content, incident.Category, incident.Kind, severity);
        var button = new Button { Content = row, HorizontalAlignment = HorizontalAlignment.Left };
        var accessibleMetadata = repeat.Length == 0 ? metadata : $"{metadata} · {repeat}";
        AutomationProperties.SetName(button, severity == IncidentSeverity.Routine
            ? $"{headline}, {accessibleMetadata}" : $"{headline}, {severity}, {accessibleMetadata}");
        button.Click += handler;
        return button;
    }

    private static Grid EventHeading(string title, string category, string? kind, IncidentSeverity severity) =>
        WithEventIcon(Heading(title, title: true), category, kind, severity);

    private static Grid WithEventIcon(FrameworkElement content, string category, string? kind, IncidentSeverity severity)
    {
        var row = new Grid { ColumnSpacing = 10 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.Children.Add(new EventIcon { Category = category, Kind = kind, Severity = severity });
        Grid.SetColumn(content, 1);
        row.Children.Add(content);
        return row;
    }

    private sealed partial class NearbyEventCards : Panel
    {
        private const double Gap = 8;
        private const double MinimumColumnWidth = 300;

        protected override Size MeasureOverride(Size availableSize) =>
            Layout(double.IsFinite(availableSize.Width) ? availableSize.Width : MinimumColumnWidth, arrange: false);

        protected override Size ArrangeOverride(Size finalSize)
        {
            Layout(finalSize.Width, arrange: true);
            return finalSize;
        }

        private Size Layout(double width, bool arrange)
        {
            var columns = width >= 2 * MinimumColumnWidth + Gap ? 2 : 1;
            if (!arrange)
            {
                for (var index = 0; index < Children.Count; index++)
                {
                    var fullRow = columns == 1 || (index == Children.Count - 1 && index % 2 == 0);
                    var cardWidth = fullRow ? width : (width - Gap) / 2;
                    Children[index].Measure(new Size(cardWidth, double.PositiveInfinity));
                }
            }

            var sharedHeight = columns == 2 ? Children.Select(card => card.DesiredSize.Height).DefaultIfEmpty().Max() : 0;
            var y = 0d;
            for (var index = 0; index < Children.Count; index += columns)
            {
                var count = Math.Min(columns, Children.Count - index);
                var cardWidth = (width - (count - 1) * Gap) / count;
                var height = columns == 2 ? sharedHeight : Children[index].DesiredSize.Height;
                if (arrange)
                    for (var column = 0; column < count; column++)
                        Children[index + column].Arrange(new Rect(column * (cardWidth + Gap), y, cardWidth, height));

                y += height + (index + count < Children.Count ? Gap : 0);
            }
            return new Size(width, y);
        }
    }

    private sealed partial class ActionRow : Panel
    {
        private const double Gap = 8;

        protected override Size MeasureOverride(Size availableSize) => Layout(availableSize.Width, arrange: false);

        protected override Size ArrangeOverride(Size finalSize)
        {
            Layout(finalSize.Width, arrange: true);
            return finalSize;
        }

        private Size Layout(double width, bool arrange)
        {
            double x = 0, y = 0, height = 0, desiredWidth = 0;
            foreach (var child in Children.OfType<FrameworkElement>())
            {
                if (child.Visibility == Visibility.Collapsed)
                    continue;
                if (!arrange)
                    child.Measure(new Size(width, double.PositiveInfinity));
                var size = child.DesiredSize;
                if (x > 0 && x + size.Width > width)
                {
                    x = 0;
                    y += height + Gap;
                    height = 0;
                }

                if (arrange)
                    child.Arrange(new Rect(x, y, size.Width, size.Height));
                desiredWidth = Math.Max(desiredWidth, x + size.Width);
                x += size.Width + Gap;
                height = Math.Max(height, size.Height);
            }

            return new Size(desiredWidth, y + height);
        }
    }
}
