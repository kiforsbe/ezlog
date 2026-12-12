using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private async Task AnalyzeDiagnosticsAsync(IReadOnlyList<Incident> selected, IReadOnlyList<Incident> snapshot,
        IReadOnlyList<CauseFinding> findings, DateRange selectionRange, StatisticsReport? statistics, bool previewOnly)
    {
        if (diagnosticDialogActive)
            return;
        if (analysisRequest is not null)
        {
            if (!previewOnly)
                NavigateTo(DashboardPage.Analysis);
            return;
        }

        var connection = ReadAnalysisConnection();
        if (!previewOnly && (connection is null ||
            connection.Kind == DiagnosticConnectionKind.OpenAiApiKey && apiKeyForSession is null))
        {
            OpenAnalysisSettings();
            return;
        }

        using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        var token = request.Token;
        if (previewOnly)
            diagnosticDialogActive = true;
        else
        {
            analysisRequest = request;
            SetAnalysisStatus("Gathering Windows evidence", "Checking the selected events and related Windows records.");
            NavigateTo(DashboardPage.Analysis);
        }

        try
        {
            var bundle = await CollectDiagnosticBundleAsync(selected, snapshot, findings, selectionRange, statistics, token);
            var evidence = await Task.Run(() => DiagnosticCloudEvidence.Create(bundle), token);
            token.ThrowIfCancellationRequested();
            if (previewOnly)
            {
                await ShowSharingPreviewAsync(bundle, evidence, connection, previewOnly: true);
                return;
            }

            if (connection is null)
                return;

            if (evidence.References.Count == 0)
            {
                SetAnalysisStatus("No evidence to analyze", "This selection has no Windows evidence that can be shared.");
                return;
            }

            if (!IsSharingApproved(connection))
            {
                SetAnalysisStatus("Waiting for your approval", "Review the evidence before it is sent to OpenAI.");
                diagnosticDialogActive = true;
                try
                {
                    if (!await ShowSharingPreviewAsync(bundle, evidence, connection, previewOnly: false))
                    {
                        SetAnalysisStatus("Analysis cancelled", "The request was cancelled before it was sent.");
                        return;
                    }
                    token.ThrowIfCancellationRequested();
                    approvedConnectionForSession = ConsentId(connection);
                    SaveAnalysisConnection(connection);
                }
                finally
                {
                    diagnosticDialogActive = false;
                }
            }

            SetAnalysisStatus("Connecting to OpenAI", "Checking your saved connection.");
            var credential = connection.Kind == DiagnosticConnectionKind.ChatGptPlan
                ? await chatGpt.GetAccessTokenAsync(connection.AccountId, token)
                : apiKeyForSession ?? throw new ChatGptConnectionException("The API key is no longer available. Reconnect in Settings.");
            token.ThrowIfCancellationRequested();
            SetAnalysisStatus("Analyzing Windows evidence",
                $"{connection.Model.DisplayName} is reviewing the evidence and searching online for possible remedies.");
            var result = await responses.AnalyzeAsync(connection.Kind, credential, connection.Model.Id,
                evidence.Json, evidence.References, token, connection.Effort, research: true);
            token.ThrowIfCancellationRequested();
            SetAnalysisStatus("Preparing the report", "Linking the diagnosis to the original Windows records.");
            var report = await Task.Run(() => AnalysisReport.Create(connection.Model, bundle, evidence.References, result), token);
            token.ThrowIfCancellationRequested();
            analysisReport = report;
            analysisStatus = null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            if (!previewOnly && !lifetime.IsCancellationRequested)
                SetAnalysisStatus("Analysis cancelled", "Select an event or group to start another analysis.");
        }
        catch (Exception error) when (error is ChatGptConnectionException or DiagnosticResponseException)
        {
            if (lifetime.IsCancellationRequested)
                return;

            if (previewOnly)
            {
                await Dialog("Analysis could not finish", Text(error.Message)).ShowAsync();
                return;
            }
            var limited = error is DiagnosticResponseException { Error: DiagnosticResponseError.RateLimited } &&
                connection?.Kind == DiagnosticConnectionKind.ChatGptPlan;
            SetAnalysisStatus(limited ? "ChatGPT limit reached" : "Analysis could not finish", error.Message, showUsage: limited);
        }
        finally
        {
            if (previewOnly)
                diagnosticDialogActive = false;
            else
            {
                analysisRequest = null;
                if (!lifetime.IsCancellationRequested)
                    UpdateAnalysisPage();
            }
        }
    }

    private async Task<bool> ShowSharingPreviewAsync(DiagnosticBundle bundle, DiagnosticCloudEvidence evidence,
        AnalysisConnection? connection, bool previewOnly)
    {
        var preview = new StackPanel { Spacing = 8, MinWidth = 300 };
        preview.Children.Add(Text($"{bundle.Selected.Count:N0} selected {(bundle.Selected.Count == 1 ? "incident" : "incidents")} · " +
            $"{evidence.IncludedRecordCount:N0} evidence {(evidence.IncludedRecordCount == 1 ? "record" : "records")} to share"));
        preview.Children.Add(Text($"{LocalStamp(bundle.Range.Start)} to {LocalStamp(bundle.Range.End)}", secondary: true));
        var destination = connection?.Kind == DiagnosticConnectionKind.OpenAiApiKey ? "OpenAI API" : "ChatGPT";
        if (connection is not null)
            preview.Children.Add(Text($"{destination} · {connection.Model.DisplayName}" +
                (connection.Effort is { } effort ? $" · {effort} effort" : "")));
        preview.Children.Add(Text("The request sends selected event types, timestamps, diagnostic codes, related observations and summary statistics to OpenAI. Local names are replaced by aliases. Raw messages, XML and log files stay on this PC."));
        preview.Children.Add(Text("The model searches online for known issues and possible remedies using general technical information such as event IDs and error codes."));
        foreach (var limit in bundle.CollectionLimits)
            preview.Children.Add(Text(limit, secondary: true));
        if (evidence.OmittedRecordCount > 0)
        {
            preview.Children.Add(Text($"{evidence.OmittedRecordCount:N0} records are outside the request size limit. " +
                $"The request includes records from {evidence.IncludedOccurrenceCount:N0} of {bundle.Selected.Count:N0} selected occurrences. The export can include the full selection.", secondary: true));
        }
        var payload = new Expander { Header = "Review evidence sent to OpenAI", HorizontalAlignment = HorizontalAlignment.Stretch };
        payload.Expanding += (_, _) => payload.Content ??= new ScrollViewer
        {
            MaxHeight = 250,
            Content = new TextBox { Text = evidence.Json, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, AcceptsReturn = true }
        };
        preview.Children.Add(payload);
        var confirmation = Dialog("Review shared evidence", new ScrollViewer { Content = preview, MaxHeight = 560 },
            previewOnly ? null : "Send for analysis");
        if (!previewOnly)
        {
            preview.Children.Add(Text("After you approve, this button uses the same sharing settings on future selections. You can reopen this preview from Analysis options.", secondary: true));
            confirmation.CloseButtonText = "Cancel";
            confirmation.DefaultButton = ContentDialogButton.None;
        }
        else if (connection is not null && IsSharingApproved(connection))
        {
            var reset = Action("Require review before sending again", (_, _) =>
            {
                approvedConnectionForSession = null;
                SaveAnalysisConnection(connection);
                confirmation.Hide();
            });
            preview.Children.Add(reset);
        }

        return await confirmation.ShowAsync() == ContentDialogResult.Primary;
    }
}
