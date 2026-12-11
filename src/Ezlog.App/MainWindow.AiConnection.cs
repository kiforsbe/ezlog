using System.Security;
using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Win32;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private const string AnalysisPreferencesKey = @"Software\ezlog\DiagnosticAnalysis";
    private const int SharingPolicy = 1;
    private static readonly Uri ChatGptUsage = new("https://chatgpt.com/settings/usage");

    private sealed record AnalysisConnection(DiagnosticConnectionKind Kind, string AccountId, DiagnosticModel Model);

    private readonly ChatGptConnection chatGpt = new();
    private readonly DiagnosticResponsesClient responses = new();
    private AnalysisConnection? analysisConnection;
    private string? apiKeyForSession;
    private string? approvedConnectionForSession;
    private bool analysisPreferencesLoaded;

    private string AnalysisActionLabel() => ReadAnalysisConnection()?.Kind == DiagnosticConnectionKind.OpenAiApiKey
        ? "Analyze with OpenAI" : "Analyze with ChatGPT";

    private AnalysisConnection? ReadAnalysisConnection()
    {
        if (analysisPreferencesLoaded)
            return analysisConnection;

        analysisPreferencesLoaded = true;
        // Demo settings remain separate from normal Windows event analysis.
        if (demoMode)
            return null;

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AnalysisPreferencesKey);
            if (key?.GetValue("Account") is string { Length: > 0 and <= 256 } account &&
                key.GetValue("Model") is string { Length: > 0 and <= 256 } model &&
                key.GetValue("ModelName") is string { Length: > 0 and <= 256 } label)
            {
                analysisConnection = new(DiagnosticConnectionKind.ChatGptPlan, account, new DiagnosticModel(model, label));
                if (key.GetValue("SharingPolicy") is int accepted && accepted == SharingPolicy)
                    approvedConnectionForSession = ConsentId(analysisConnection);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException) { }

        return analysisConnection;
    }

    private void SaveAnalysisConnection(AnalysisConnection? connection)
    {
        analysisPreferencesLoaded = true;
        analysisConnection = connection;
        if (demoMode)
            return;

        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(AnalysisPreferencesKey);
            if (connection?.Kind == DiagnosticConnectionKind.ChatGptPlan)
            {
                key.SetValue("Account", connection.AccountId);
                key.SetValue("Model", connection.Model.Id);
                key.SetValue("ModelName", connection.Model.DisplayName);
                key.SetValue("SharingPolicy", IsSharingApproved(connection) ? SharingPolicy : 0);
            }
            else
            {
                foreach (var name in new[] { "Account", "Model", "ModelName", "SharingPolicy" })
                    key.DeleteValue(name, throwOnMissingValue: false);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException) { }
    }

    private static string ConsentId(AnalysisConnection value) => $"{value.Kind}/{value.AccountId}/{value.Model.Id}";

    private bool IsSharingApproved(AnalysisConnection value) => approvedConnectionForSession == ConsentId(value);

    private async Task<bool> ConfigureAnalysisConnectionAsync(CancellationToken cancellationToken)
    {
        var preferred = ReadAnalysisConnection();
        using var session = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var token = session.Token;
        var type = new ComboBox { Header = "Connection", HorizontalAlignment = HorizontalAlignment.Stretch };
        type.Items.Add("ChatGPT plan");
        type.Items.Add("OpenAI API key");
        var accounts = new ComboBox { Header = "ChatGPT account", DisplayMemberPath = nameof(ChatGptAccount.Label),
            HorizontalAlignment = HorizontalAlignment.Stretch };
        var keyBox = new PasswordBox { Header = "OpenAI API key", Password = apiKeyForSession ?? "" };
        var models = new ComboBox { Header = "Model", DisplayMemberPath = nameof(DiagnosticModel.DisplayName),
            HorizontalAlignment = HorizontalAlignment.Stretch };
        var status = Text("", secondary: true);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetLiveSetting(status,
            Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        var body = new StackPanel { Spacing = 8, MinWidth = 300 };
        var busy = false;
        var activeTask = Task.CompletedTask;
        var notice = Text("", secondary: true);
        var planHint = Text("Using ChatGPT plan", secondary: true);
        var manageUsage = new HyperlinkButton { Content = "Manage ChatGPT usage", NavigateUri = ChatGptUsage };
        var chatRows = new StackPanel { Spacing = 8 };
        var signIn = new Button { Content = "Continue with ChatGPT" };
        var add = new Button { Content = "Add ChatGPT account" };
        var signOut = new Button { Content = "Sign out" };
        var loadModels = new Button { Content = "Load available models" };
        foreach (var element in new UIElement[] { accounts, signIn, add, signOut })
            chatRows.Children.Add(element);
        foreach (var element in new UIElement[] { type, notice, status, chatRows, keyBox, loadModels, models, planHint, manageUsage })
            body.Children.Add(element);
        var dialog = Dialog("OpenAI connection", new ScrollViewer { Content = body, MaxHeight = 475 }, "Use selected model");
        dialog.CloseButtonText = "Cancel";
        dialog.DefaultButton = ContentDialogButton.None;
        dialog.Closed += (_, _) => session.Cancel();

        bool IsApiKey() => type.SelectedIndex == 1;
        void EnableControls()
        {
            type.IsEnabled = accounts.IsEnabled = add.IsEnabled = keyBox.IsEnabled = models.IsEnabled = !busy;
            var account = accounts.SelectedItem as ChatGptAccount;
            signIn.IsEnabled = !busy && (account is not null || accounts.Items.Count == 0);
            signOut.IsEnabled = !busy && (account is { IsSignedIn: true } or { PlanPermissionMissing: true });
            loadModels.IsEnabled = !busy && (IsApiKey() ? !string.IsNullOrWhiteSpace(keyBox.Password) : account?.IsSignedIn == true);
            dialog.IsPrimaryButtonEnabled = !busy && models.SelectedItem is DiagnosticModel;
            planHint.Visibility = manageUsage.Visibility = !IsApiKey() && account?.IsSignedIn == true
                ? Visibility.Visible : Visibility.Collapsed;
        }

        void ResetModels()
        {
            models.ItemsSource = null;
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
            models.ItemsSource = available;
            models.SelectedItem = available.FirstOrDefault(item => preferred?.Kind == kind && item.Id == preferred.Model.Id)
                ?? available.FirstOrDefault();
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
        keyBox.PasswordChanged += (_, _) => ResetModels();
        models.SelectionChanged += (_, _) => EnableControls();
        signIn.Click += (_, _) => activeTask = RunConnectionActionAsync(
            () => SignInAsync((accounts.SelectedItem as ChatGptAccount)?.Id), "Waiting for browser sign-in…");
        add.Click += (_, _) => activeTask = RunConnectionActionAsync(() => SignInAsync(null), "Waiting for browser sign-in…");
        signOut.Click += (_, _) => activeTask = RunConnectionActionAsync(async () =>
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
        loadModels.Click += (_, _) => activeTask = RunConnectionActionAsync(UpdateModelsAsync, "Loading models…");
        if (apiKeyForSession is not null)
        {
            var disconnect = new Button { Content = "Forget API key" };
            disconnect.Click += (_, _) =>
            {
                apiKeyForSession = null;
                keyBox.Password = "";
                if (preferred is { Kind: DiagnosticConnectionKind.OpenAiApiKey })
                {
                    approvedConnectionForSession = null;
                    SaveAnalysisConnection(null);
                    preferred = null;
                }
                disconnect.Visibility = Visibility.Collapsed;
            };
            body.Children.Add(disconnect);
        }

        type.SelectedIndex = preferred?.Kind == DiagnosticConnectionKind.OpenAiApiKey ? 1 : 0;
        busy = true;
        status.Text = "Reading saved accounts…";
        EnableControls();
        dialog.Opened += (_, _) => activeTask = RunConnectionActionAsync(async () =>
        {
            await ReadAccountsAsync(preferred?.AccountId);
            status.Text = "";
        }, "Reading saved accounts…");
        var result = await dialog.ShowAsync();
        await activeTask;
        if (result != ContentDialogResult.Primary || models.SelectedItem is not DiagnosticModel model)
            return false;

        AnalysisConnection connection;
        if (IsApiKey())
        {
            var supplied = keyBox.Password.Trim();
            var sameKey = apiKeyForSession == supplied && preferred?.Kind == DiagnosticConnectionKind.OpenAiApiKey;
            apiKeyForSession = supplied;
            connection = new(DiagnosticConnectionKind.OpenAiApiKey,
                sameKey ? preferred!.AccountId : Guid.NewGuid().ToString("N"), model);
        }
        else
        {
            if (accounts.SelectedItem is not ChatGptAccount { IsSignedIn: true } account)
                return false;
            connection = new(DiagnosticConnectionKind.ChatGptPlan, account.Id, model);
        }

        SaveAnalysisConnection(connection);
        return true;
    }
}
