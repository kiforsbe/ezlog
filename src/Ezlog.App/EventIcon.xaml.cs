using Ezlog.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace Ezlog.App;

public sealed partial class EventIcon : UserControl
{
    public static readonly DependencyProperty CategoryProperty = DependencyProperty.Register(
        nameof(Category), typeof(string), typeof(EventIcon), new PropertyMetadata("", AppearanceChanged));
    public static readonly DependencyProperty KindProperty = DependencyProperty.Register(
        nameof(Kind), typeof(string), typeof(EventIcon), new PropertyMetadata("", AppearanceChanged));
    public static readonly DependencyProperty SeverityProperty = DependencyProperty.Register(
        nameof(Severity), typeof(IncidentSeverity), typeof(EventIcon),
        new PropertyMetadata(IncidentSeverity.Routine, AppearanceChanged));

    public EventIcon()
    {
        InitializeComponent();
        UpdateAppearance();
    }

    public string Category
    {
        get => (string)GetValue(CategoryProperty);
        set => SetValue(CategoryProperty, value);
    }

    public string? Kind
    {
        get => (string?)GetValue(KindProperty);
        set => SetValue(KindProperty, value);
    }

    public IncidentSeverity Severity
    {
        get => (IncidentSeverity)GetValue(SeverityProperty);
        set => SetValue(SeverityProperty, value);
    }

    private static void AppearanceChanged(DependencyObject owner, DependencyPropertyChangedEventArgs args) =>
        ((EventIcon)owner).UpdateAppearance();

    private void UpdateAppearance()
    {
        var (glyph, highlight, shadow) = Category switch
        {
            Categories.Apps => ("\uECAA", 0xA74485, 0x652A70),
            Categories.Devices => ("\uE772", 0x1B78B2, 0x21498F),
            Categories.Storage => ("\uEDA2", 0x117F75, 0x06504C),
            Categories.Network => ("\uE774", 0x0C7594, 0x113F78),
            Categories.Power => ("\uE7E8", 0xAA6516, 0x794025),
            Categories.Updates => ("\uE895", 0x375DD1, 0x25317D),
            Categories.Display => ("\uE7F4", 0x7656CE, 0x402D8E),
            Categories.WindowsReporting => ("\uE9D9", 0x557483, 0x334A57),
            Categories.Memory => ("\uE950", 0x9656A6, 0x553683),
            Categories.Printing => ("\uE749", 0x536E8D, 0x303E68),
            Categories.Protection => ("\uEA18", 0x397B3B, 0x215B42),
            Categories.Hardware => ("\uE9F5", 0xA25B40, 0x6E332E),
            Categories.Markers => ("\uE8D0", 0xAC4861, 0x7B2D57),
            _ => ("\uE9A4", 0x626E81, 0x3B4B64)
        };
        Pictogram.Glyph = Kind switch
        {
            "USB connected" or "USB disconnected" => "\uE88E",
            "Wi-Fi connected" or "Wi-Fi disconnected" or "Wi-Fi connection failed" => "\uE701",
            "Update started" => "\uE896",
            "Update installed" => "\uEC61",
            "Sleep started" or "Standby started" => "\uE708",
            _ => glyph
        };
        Tile.Background = new LinearGradientBrush
        {
            StartPoint = new(0, 0),
            EndPoint = new(1, 1),
            GradientStops =
            {
                new GradientStop { Color = Rgb(highlight), Offset = 0 },
                new GradientStop { Color = Rgb(shadow), Offset = 1 }
            }
        };

        StatusBadge.Visibility = Severity == IncidentSeverity.Routine ? Visibility.Collapsed : Visibility.Visible;
        var (badge, fill) = Severity switch
        {
            IncidentSeverity.Critical => ("\uE733", 0xB5305A),
            IncidentSeverity.Error => ("\uE783", 0xB6343A),
            IncidentSeverity.Warning => ("\uE7BA", 0xA65A10),
            _ => ("\uE946", 0x1767A7)
        };
        StatusGlyph.Glyph = badge;
        BadgeFill.Background = new SolidColorBrush(Rgb(fill));
    }

    private static Color Rgb(int rgb) => Color.FromArgb(255, (byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);
}
