using System.Text.RegularExpressions;
using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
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
                await ShowExternalAnalysisAsync(connection.Model, bundle, result);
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
        body.Children.Add(Text($"Waiting for {connection.Model.DisplayName} to finish reviewing the evidence."));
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
                evidence.Json, evidence.References, request.Token, connection.Effort);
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

    private async Task ShowExternalAnalysisAsync(DiagnosticModel model, DiagnosticBundle bundle, DiagnosticAnalysisResult result)
    {
        var panel = new StackPanel { Spacing = 10, MinWidth = 320 };
        var evidenceById = bundle.Records.ToDictionary(item => item.Reference, StringComparer.Ordinal);
        var shownReferences = new HashSet<string>(StringComparer.Ordinal);
        panel.Children.Add(Text($"Generated by {model.DisplayName} from the shared Windows evidence.", secondary: true));
        AddSection("What Windows observed", result.Observed);
        if (result.SeriesPattern is { Length: > 0 } pattern)
            AddSection("Pattern across occurrences", pattern);
        panel.Children.Add(Heading("Possible causes ranked by the model"));
        if (result.InsufficientEvidence)
            panel.Children.Add(Text("The shared evidence is insufficient to rank possible causes."));
        for (var index = 0; index < result.RankedCauses.Count; index++)
        {
            var cause = result.RankedCauses[index];
            panel.Children.Add(Heading($"{index + 1}. {cause.Title}"));
            panel.Children.Add(Text(cause.Explanation));
            foreach (var reference in cause.EvidenceReferences.Concat(ReferencesIn(cause.Title, cause.Explanation)).Distinct())
                AddEvidence(reference);
        }

        AddSection("Conflicting evidence", result.ConflictingEvidence);
        AddSection("What remains uncertain", result.Uncertainty);
        if (result.NextChecks.Count > 0)
        {
            panel.Children.Add(Heading("What to check next"));
            foreach (var check in result.NextChecks)
                panel.Children.Add(Text(check));
        }

        var otherEvidence = ReferencesIn([result.Observed, result.SeriesPattern, result.ConflictingEvidence,
                result.Uncertainty, .. result.NextChecks])
            .Where(reference => !shownReferences.Contains(reference)).Distinct().ToArray();
        if (otherEvidence.Length > 0)
        {
            panel.Children.Add(Heading("Other cited records"));
            foreach (var reference in otherEvidence)
                AddEvidence(reference);
        }

        await Dialog("Diagnostic analysis", new ScrollViewer { Content = panel, MaxHeight = 565 }).ShowAsync();

        void AddSection(string heading, string? content)
        {
            if (string.IsNullOrWhiteSpace(content))
                return;
            panel.Children.Add(Heading(heading));
            panel.Children.Add(Text(content));
        }

        void AddEvidence(string reference)
        {
            if (!evidenceById.TryGetValue(reference, out var item))
                return;
            shownReferences.Add(reference);
            var record = item.Record;
            var detail = new Expander
            {
                Header = Text($"{record.Provider} · event {record.Id} · {LocalStamp(record.Timestamp)}"),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            AutomationProperties.SetName(detail, $"Evidence {reference}, {record.Provider} event {record.Id}");
            detail.Expanding += (_, _) =>
            {
                if (detail.Content is not null)
                    return;
                var entry = new StackPanel { Spacing = 6 };
                entry.Children.Add(Text(reference, secondary: true));
                entry.Children.Add(BuildRecordContent(record));
                detail.Content = entry;
            };
            panel.Children.Add(detail);
        }
    }

    private static IEnumerable<string> ReferencesIn(params string[] text) =>
        text.SelectMany(value => EvidenceReferencePattern().Matches(value).Select(match => match.Value));

    [GeneratedRegex(@"\bE-[A-F0-9]{24}\b", RegexOptions.CultureInvariant)]
    private static partial Regex EvidenceReferencePattern();
}
