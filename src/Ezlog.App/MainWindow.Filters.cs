using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private IReadOnlySet<string>? selectedTopics;
    private IReadOnlySet<IncidentSeverity>? selectedSeverities;
    private Action showAllTopics = null!;
    private Action showAllSeverities = null!;

    private bool MatchesEventFilters(Incident incident) =>
        (selectedTopics is null || selectedTopics.Contains(incident.Category)) &&
        IncidentSeverityClassifier.Matches(incident, selectedSeverities);

    private void InitializeEventFilters()
    {
        showAllTopics = BuildFilter(TopicBox, "Topics", "All topics", Topics.Select(topic => (topic.Category, topic.Label)),
            values => selectedTopics = values);
        showAllSeverities = BuildFilter(SeverityBox, "Severity", "All severities",
            Enum.GetValues<IncidentSeverity>().Reverse().Select(severity => (severity, severity.ToString())),
            values => selectedSeverities = values);
    }

    private Action BuildFilter<T>(DropDownButton button, string name, string allLabel,
        IEnumerable<(T Value, string Label)> options, Action<IReadOnlySet<T>?> setSelection) where T : notnull
    {
        var choices = new StackPanel();
        var items = options.Select(option =>
            (option.Value, Box: new CheckBox { Content = option.Label, IsChecked = true })).ToArray();
        var all = new Button { Content = "Select all" };
        var clear = new Button { Content = "Clear all" };
        var done = new Button { Content = "Done", HorizontalAlignment = HorizontalAlignment.Right };
        var content = new StackPanel { Spacing = 8, MinWidth = 210 };
        var flyout = new Flyout { Content = content };
        content.Children.Add(ButtonRow(all, clear));
        content.Children.Add(new ScrollViewer { MaxHeight = 320, Content = choices });
        content.Children.Add(done);
        button.Flyout = flyout;
        var updating = false;

        void PublishSelection()
        {
            if (updating)
                return;
            var selected = items.Where(item => item.Box.IsChecked == true).Select(item => item.Value).ToHashSet();
            var summary = selected.Count == items.Length ? allLabel : $"{name} ({selected.Count})";
            button.Content = summary;
            AutomationProperties.SetHelpText(button, summary);
            all.IsEnabled = selected.Count < items.Length;
            clear.IsEnabled = selected.Count > 0;
            setSelection(selected.Count == items.Length ? null : selected);
            if (ready && !syncingControls)
            {
                rowLimit = PageSize;
                RefreshVisiblePage();
            }
        }

        void SetAll(bool value)
        {
            updating = true;
            foreach (var item in items)
                item.Box.IsChecked = value;
            updating = false;
            PublishSelection();
        }

        foreach (var item in items)
        {
            item.Box.Checked += (_, _) => PublishSelection();
            item.Box.Unchecked += (_, _) => PublishSelection();
            choices.Children.Add(item.Box);
        }
        all.Click += (_, _) => SetAll(true);
        clear.Click += (_, _) => SetAll(false);
        done.Click += (_, _) => flyout.Hide();
        PublishSelection();
        return () => SetAll(true);
    }
}
