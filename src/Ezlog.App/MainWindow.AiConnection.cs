using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private const string AnalysisPreferencesKey = @"Software\ezlog\DiagnosticAnalysis";
    private const int SharingPolicy = 1;
    private static readonly Uri ChatGptUsage = new("https://chatgpt.com/settings/usage");

    private readonly ChatGptConnection chatGpt = new();
    private readonly DiagnosticResponsesClient responses = new();
    private AnalysisConnection? analysisConnection;
    private string? apiKeyForSession;
    private string? approvedConnectionForSession;
    private bool analysisPreferencesLoaded;
    private DiagnosticAnalysisPreferences AnalysisPreferenceStore() =>
        new(demoMode ? AnalysisPreferencesKey + @"\Demo" : AnalysisPreferencesKey);
    private Action? refreshAnalysisSettings;

    private string AnalysisActionLabel() => ReadAnalysisConnection()?.Kind == DiagnosticConnectionKind.OpenAiApiKey
        ? "Analyze with OpenAI" : "Analyze with ChatGPT";

    private AnalysisConnection? ReadAnalysisConnection()
    {
        if (analysisPreferencesLoaded)
            return analysisConnection;

        analysisPreferencesLoaded = true;
        var saved = AnalysisPreferenceStore().Load();
        analysisConnection = saved?.Connection;
        if (analysisConnection is { Kind: DiagnosticConnectionKind.ChatGptPlan } &&
            saved?.AcceptedSharingPolicy == SharingPolicy)
            approvedConnectionForSession = ConsentId(analysisConnection);
        return analysisConnection;
    }

    private bool SaveAnalysisConnection(AnalysisConnection? connection)
    {
        analysisPreferencesLoaded = true;
        analysisConnection = connection;
        var accepted = connection is { Kind: DiagnosticConnectionKind.ChatGptPlan } &&
            IsSharingApproved(connection) ? SharingPolicy : 0;
        shownDetailFingerprint = null;
        renderedStatisticsSelection = null;
        return AnalysisPreferenceStore().Save(new(connection, accepted));
    }

    private static string ConsentId(AnalysisConnection value) => $"{value.Kind}/{value.AccountId}/{value.Model.Id}";

    private bool IsSharingApproved(AnalysisConnection value) => approvedConnectionForSession == ConsentId(value);

    private void OpenAnalysisSettings()
    {
        Navigation.SelectedItem = Navigation.SettingsItem;
    }

    private void BuildAnalysisSettings()
    {
        var preferred = ReadAnalysisConnection();
        var token = lifetime.Token;
        var type = new ComboBox { Header = "Connection", HorizontalAlignment = HorizontalAlignment.Stretch };
        type.Items.Add("ChatGPT plan");
        type.Items.Add("OpenAI API key");
        var accounts = new ComboBox { Header = "ChatGPT account", DisplayMemberPath = nameof(ChatGptAccount.Label),
            HorizontalAlignment = HorizontalAlignment.Stretch };
        var keyBox = new PasswordBox { Header = "OpenAI API key", Password = apiKeyForSession ?? "" };
        var models = new ComboBox { Header = "Model", DisplayMemberPath = nameof(DiagnosticModel.DisplayName),
            HorizontalAlignment = HorizontalAlignment.Stretch };
        var effort = new ComboBox { Header = "Reasoning effort", HorizontalAlignment = HorizontalAlignment.Stretch };
        effort.Items.Add(new ComboBoxItem { Content = "Model default" });
        effort.SelectedIndex = 0;
        var status = Text("", secondary: true);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetLiveSetting(status,
            Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        var busy = false;
        var notice = Text("", secondary: true);
        var planHint = Text("Using ChatGPT plan", secondary: true);
        var manageUsage = new HyperlinkButton { Content = "Manage ChatGPT usage", NavigateUri = ChatGptUsage };
        var chatRows = new StackPanel { Spacing = 8 };
        var signIn = IconButton("Continue with ChatGPT", "\uE77B");
        var add = IconButton("Add ChatGPT account", "\uE710");
        var signOut = IconButton("Sign out", "\uF3B1");
        var loadModels = IconButton("Load available models", "\uE72C");
        var save = IconButton("Save analysis settings", "\uE74E");
        var disconnect = IconButton("Forget API key", "\uE74D");
        var requireReview = IconButton("Require sharing review", "\uE72E");
        chatRows.Children.Add(accounts);
        chatRows.Children.Add(ButtonRow(signIn, add, signOut));
        var selectors = new Grid { ColumnSpacing = 12 };
        selectors.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
        selectors.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        selectors.Children.Add(models);
        Grid.SetColumn(effort, 1);
        selectors.Children.Add(effort);
        foreach (var element in new UIElement[] { Heading("OpenAI analysis"), type, notice, chatRows, keyBox,
            ButtonRow(loadModels, disconnect), selectors, ButtonRow(save, requireReview), status, planHint, manageUsage })
            SettingsContent.Children.Add(element);

        bool IsApiKey() => type.SelectedIndex == 1;
        void EnableControls()
        {
            type.IsEnabled = accounts.IsEnabled = add.IsEnabled = keyBox.IsEnabled = models.IsEnabled = !busy;
            var account = accounts.SelectedItem as ChatGptAccount;
            signIn.IsEnabled = !busy && (account is not null || accounts.Items.Count == 0);
            signOut.IsEnabled = !busy && (account is { IsSignedIn: true } or { PlanPermissionMissing: true });
            var connected = IsApiKey() ? !string.IsNullOrWhiteSpace(keyBox.Password) : account?.IsSignedIn == true;
            loadModels.IsEnabled = !busy && connected;
            save.IsEnabled = !busy && connected && models.SelectedItem is DiagnosticModel;
            effort.IsEnabled = !busy && effort.Items.Count > 1;
            disconnect.Visibility = IsApiKey() && apiKeyForSession is not null ? Visibility.Visible : Visibility.Collapsed;
            requireReview.Visibility = preferred is not null && IsSharingApproved(preferred) ? Visibility.Visible : Visibility.Collapsed;
            planHint.Visibility = manageUsage.Visibility = !IsApiKey() && account?.IsSignedIn == true
                ? Visibility.Visible : Visibility.Collapsed;
        }

        void ResetModels()
        {
            var matching = preferred is not null && (IsApiKey()
                ? preferred.Kind == DiagnosticConnectionKind.OpenAiApiKey
                : preferred.Kind == DiagnosticConnectionKind.ChatGptPlan &&
                    (accounts.SelectedItem as ChatGptAccount)?.Id == preferred.AccountId);
            models.ItemsSource = matching ? new[] { preferred!.Model } : null;
            models.SelectedIndex = matching ? 0 : -1;
            EnableControls();
        }

        async Task ReadAccountsAsync(string? selectedId)
        {
            var saved = await chatGpt.GetAccountsAsync(token);
            accounts.ItemsSource = saved;
            accounts.SelectedItem = saved.FirstOrDefault(item => item.Id == selectedId) ?? saved.FirstOrDefault();
            accounts.Visibility = saved.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
            add.Visibility = saved.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        }

        async Task UpdateModelsAsync()
        {
            var account = accounts.SelectedItem as ChatGptAccount;
            var kind = IsApiKey() ? DiagnosticConnectionKind.OpenAiApiKey : DiagnosticConnectionKind.ChatGptPlan;
            var credential = IsApiKey() ? keyBox.Password.Trim() : await chatGpt.GetAccessTokenAsync(account!.Id, token);
            var available = await responses.ListModelsAsync(kind, credential, token);
            var previous = (models.SelectedItem as DiagnosticModel)?.Id;
            models.ItemsSource = available;
            models.SelectedItem = available.FirstOrDefault(item => item.Id == previous)
                ?? (previous is null ? available.FirstOrDefault() : null);
            status.Text = available.Count == 0 ? "This connection did not return any eligible models." : "Choose a model for diagnostic analysis.";
        }

        async Task RunConnectionActionAsync(Func<Task> action, string pending)
        {
            busy = true;
            status.Text = pending;
            EnableControls();
            try { await action(); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (Exception error) when (error is ChatGptConnectionException or DiagnosticResponseException)
            {
                status.Text = error.Message;
            }
            finally
            {
                busy = false;
                if (!token.IsCancellationRequested)
                    EnableControls();
            }
        }

        async Task SignInAsync(string? id)
        {
            var account = await chatGpt.SignInAsync(id, token);
            await ReadAccountsAsync(account.Id);
            if (account.IsSignedIn)
            {
                await UpdateModelsAsync();
                if (id is null)
                    status.Text = "You're using your ChatGPT plan. Eligible analysis uses your plan or credits. Choose a model to continue.";
            }
            else
                status.Text = "This account has not granted ChatGPT plan access for ezlog. Continue with the account to review permissions.";
        }

        type.SelectionChanged += (_, _) =>
        {
            var api = IsApiKey();
            notice.Text = api
                ? "This connection uses your OpenAI API account and may incur API charges. The key stays in memory until you close ezlog or disconnect."
                : "Use your ChatGPT account and its available models. Sign-in opens your browser.";
            chatRows.Visibility = api ? Visibility.Collapsed : Visibility.Visible;
            keyBox.Visibility = api ? Visibility.Visible : Visibility.Collapsed;
            status.Text = "";
            ResetModels();
        };
        accounts.SelectionChanged += (_, _) => ResetModels();
        keyBox.PasswordChanged += (_, _) => EnableControls();
        models.SelectionChanged += (_, _) =>
        {
            var model = models.SelectedItem as DiagnosticModel;
            effort.Items.Clear();
            effort.Items.Add(new ComboBoxItem { Content = "Model default" });
            foreach (var value in model?.Efforts ?? [])
            {
                var label = value == "xhigh" ? "Extra high" : char.ToUpperInvariant(value[0]) + value[1..];
                effort.Items.Add(new ComboBoxItem { Content = label, Tag = value });
            }
            effort.SelectedItem = effort.Items.OfType<ComboBoxItem>().FirstOrDefault(item =>
                model?.Id == preferred?.Model.Id && Equals(item.Tag, preferred?.Effort)) ?? effort.Items[0];
            EnableControls();
        };
        signIn.Click += async (_, _) => await RunConnectionActionAsync(
            () => SignInAsync((accounts.SelectedItem as ChatGptAccount)?.Id), "Waiting for browser sign-in…");
        add.Click += async (_, _) => await RunConnectionActionAsync(() => SignInAsync(null), "Waiting for browser sign-in…");
        signOut.Click += async (_, _) => await RunConnectionActionAsync(async () =>
        {
            var account = (ChatGptAccount)accounts.SelectedItem;
            var revoked = await chatGpt.SignOutAsync(account.Id, token);
            if (preferred is { Kind: DiagnosticConnectionKind.ChatGptPlan } && preferred.AccountId == account.Id)
            {
                approvedConnectionForSession = null;
                SaveAnalysisConnection(null);
                preferred = null;
            }
            await ReadAccountsAsync(account.Id);
            status.Text = revoked ? "Signed out." : "Signed out on this PC. OpenAI did not confirm remote revocation.";
        }, "Signing out…");
        loadModels.Click += async (_, _) => await RunConnectionActionAsync(UpdateModelsAsync, "Loading models…");
        disconnect.Click += (_, _) =>
        {
            apiKeyForSession = null;
            keyBox.Password = "";
            if (preferred is { Kind: DiagnosticConnectionKind.OpenAiApiKey })
                approvedConnectionForSession = null;
            status.Text = "API key cleared. Your model and effort are still saved.";
            EnableControls();
        };
        requireReview.Click += (_, _) =>
        {
            approvedConnectionForSession = null;
            status.Text = SaveAnalysisConnection(preferred)
                ? "Ezlog will ask you to review the evidence before your next analysis."
                : "Review is required in this session. Ezlog could not save the change on this PC.";
            EnableControls();
        };
        save.Click += (_, _) =>
        {
            if (models.SelectedItem is not DiagnosticModel model)
                return;

            var selectedEffort = (effort.SelectedItem as ComboBoxItem)?.Tag as string;
            AnalysisConnection connection;
            if (IsApiKey())
            {
                var supplied = keyBox.Password.Trim();
                var sameKey = apiKeyForSession == supplied && preferred?.Kind == DiagnosticConnectionKind.OpenAiApiKey;
                apiKeyForSession = supplied;
                connection = new(DiagnosticConnectionKind.OpenAiApiKey,
                    sameKey ? preferred!.AccountId : Guid.NewGuid().ToString("N"), model, selectedEffort);
            }
            else
            {
                if (accounts.SelectedItem is not ChatGptAccount { IsSignedIn: true } account)
                    return;
                connection = new(DiagnosticConnectionKind.ChatGptPlan, account.Id, model, selectedEffort);
            }

            if (preferred is not null && ConsentId(preferred) != ConsentId(connection))
                approvedConnectionForSession = null;
            var saved = SaveAnalysisConnection(connection);
            preferred = connection;
            status.Text = saved ? $"Saved {model.DisplayName} for diagnostic analysis."
                : "Settings apply in this session. Ezlog could not save them on this PC.";
            EnableControls();
        };

        type.SelectedIndex = preferred?.Kind == DiagnosticConnectionKind.OpenAiApiKey ? 1 : 0;
        _ = RunConnectionActionAsync(async () =>
        {
            await ReadAccountsAsync(preferred?.AccountId);
            ResetModels();
            status.Text = preferred is null ? "" : $"Saved model: {preferred.Model.DisplayName}";
        }, "Reading saved accounts…");
        refreshAnalysisSettings = EnableControls;
    }
}
