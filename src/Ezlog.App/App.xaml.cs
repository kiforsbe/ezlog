using Microsoft.UI.Xaml;

namespace Ezlog.App;

public partial class App : Application
{
    private MainWindow? window;

    public App() => InitializeComponent();

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        window = new MainWindow(Environment.GetCommandLineArgs().Contains("--demo", StringComparer.OrdinalIgnoreCase));
        window.Activate();
    }
}
