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

        diagnosticDialogActive = true;
        try
        {
            var token = lifetime.Token;
            var connection = ReadAnalysisConnection();
            if (!previewOnly && (connection is null ||
                connection.Kind == DiagnosticConnectionKind.OpenAiApiKey && apiKeyForSession is null))
            {
                OpenAnalysisSettings();
                return;
            }

            var bundle = await CollectDiagnosticBundleAsync(selected, snapshot, findings, selectionRange, statistics, token);
            var evidence = await Task.Run(() => DiagnosticCloudEvidence.Create(bundle), token);
            if (previewOnly)
            {
                await ShowSharingPreviewAsync(bundle, evidence, connection, previewOnly: true);
                return;
            }

            if (connection is null)
                return;

            if (evidence.References.Count == 0)
            {
                await Dialog("No evidence to analyze", Text("This selection has no Windows evidence that can be shared. Its local records are still available in ezlog and in the export.")).ShowAsync();
                return;
            }

            if (!IsSharingApproved(connection))
            {
                if (!await ShowSharingPreviewAsync(bundle, evidence, connection, previewOnly: false))
                    return;
                approvedConnectionForSession = ConsentId(connection);
                SaveAnalysisConnection(connection);
            }

            var result = await RunExternalAnalysisAsync(connection, evidence, token);
            if (result is not null && !token.IsCancellationRequested)
                OpenAnalysisReport(AnalysisReport.Create(connection.Model, bundle, evidence.References, result));
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (DiagnosticResponseException error) when (error.Error == DiagnosticResponseError.RateLimited &&
            ReadAnalysisConnection()?.Kind == DiagnosticConnectionKind.ChatGptPlan && !lifetime.IsCancellationRequested)
        {
            var usage = Dialog("ChatGPT limit reached", Text(error.Message), "Manage usage");
            if (await usage.ShowAsync() == ContentDialogResult.Primary)
                await global::Windows.System.Launcher.LaunchUriAsync(ChatGptUsage);
        }
        catch (Exception error) when (error is ChatGptConnectionException or DiagnosticResponseException)
        {
            if (!lifetime.IsCancellationRequested)
                await Dialog("Analysis could not finish", Text(error.Message)).ShowAsync();
        }
        finally
        {
            diagnosticDialogActive = false;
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

    private async Task<DiagnosticAnalysisResult?> RunExternalAnalysisAsync(AnalysisConnection connection,
        DiagnosticCloudEvidence evidence, CancellationToken token)
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(token);
        var body = new StackPanel { Spacing = 8 };
        body.Children.Add(new ProgressRing { IsActive = true, Width = 28, Height = 28, HorizontalAlignment = HorizontalAlignment.Left });
        body.Children.Add(Text($"{connection.Model.DisplayName} is reviewing the Windows evidence and searching online for possible remedies."));
        var dialog = Dialog("Analyzing Windows evidence", body);
        dialog.CloseButtonText = "Cancel";
        var finished = false;
        var closed = false;
        dialog.Closed += (_, _) =>
        {
            closed = true;
            if (!finished)
                request.Cancel();
        };
        var shown = dialog.ShowAsync();
        try
        {
            var credential = connection.Kind == DiagnosticConnectionKind.ChatGptPlan
                ? await chatGpt.GetAccessTokenAsync(connection.AccountId, request.Token)
                : apiKeyForSession ?? throw new InvalidOperationException("No API key is configured for this session.");
            var result = await responses.AnalyzeAsync(connection.Kind, credential, connection.Model.Id,
                evidence.Json, evidence.References, request.Token, connection.Effort, research: true);
            return request.IsCancellationRequested ? null : result;
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            finished = true;
            if (!closed)
                dialog.Hide();
            await shown;
        }
    }
}
