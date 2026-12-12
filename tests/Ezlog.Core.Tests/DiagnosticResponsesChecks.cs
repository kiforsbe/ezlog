using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ezlog.Core;

internal static class DiagnosticResponsesChecks
{
    private const string Evidence = "E-00112233445566778899AABB";
    private const string Token = "oauth-fixture";
    private const string Key = "sk-test-fixture";
    private static readonly IReadOnlySet<string> Allowed = new HashSet<string>(StringComparer.Ordinal) { Evidence };

    internal static void Run() => RunAsync().GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        const string model = "gpt-fixture";
        await TraceOriginalsAsync(model);
        var catalogHandler = new Reply(async (request, token) =>
        {
            await Task.Yield();
            Check(request.RequestUri == new Uri("https://api.openai.com/v1/models") && request.Method == HttpMethod.Get,
                "model discovery uses the public account models endpoint");
            Check(request.Headers.Authorization?.Parameter == Token, "model discovery uses the selected account token");
            return Json("""
                {"models":[{"slug":"hidden","visibility":"hidden","display_name":"Hidden"},
                    {"slug":"gpt-fixture","visibility":"list","display_name":"Fixture model",
                     "supported_reasoning_levels":[{"effort":"low"},{"effort":"high"},{"effort":"unknown"}]}]}
                """);
        });
        using (var http = new HttpClient(catalogHandler))
        {
            var models = await new DiagnosticResponsesClient(http).ListModelsAsync(DiagnosticConnectionKind.ChatGptPlan, Token);
            Check(models is [{ Id: model, DisplayName: "Fixture model" }], "only account-visible ChatGPT models are shown");
            Check(models[0].Efforts.SequenceEqual(["low", "high"]), "model discovery preserves advertised effort choices");
        }

        using (var http = new HttpClient(new Reply((_, _) => Task.FromResult(Json("""
                   {"object":"list","data":[{"id":"gpt-4o-mini"},{"id":"text-embedding-3-small"},
                    {"id":"gpt-3.5-turbo"},{"id":"gpt-4o-2024-05-13"},{"id":"gpt-4o-mini-tts"}]}
                   """)))))
        {
            var models = await new DiagnosticResponsesClient(http).ListModelsAsync(DiagnosticConnectionKind.OpenAiApiKey, Key);
            Check(models is [{ Id: "gpt-4o-mini" }], "API-key discovery parses its own catalog and omits embedding models");
        }

        var output = Report(Evidence);
        using (var singleIncident = new HttpClient(new Reply((_, _) => Task.FromResult(Sse(Completed(Report(Evidence, includePattern: false)))))))
        {
            var result = await Analyze(new DiagnosticResponsesClient(singleIncident));
            Check(result.SeriesPattern == "" && result.ConflictingEvidence == "" && result.RankedCauses.Count == 1,
                "an incident with no series or conflicting evidence still shows its record-backed cause");
        }
        foreach (var mediaType in new string?[] { null, "application/octet-stream", "text/plain" })
        {
            var streamed = Sse(Delta(output) + Completed());
            streamed.Content.Headers.ContentType = mediaType is null ? null : new(mediaType);
            using var alternate = new HttpClient(new Reply((_, _) => Task.FromResult(streamed)));
            Check((await Analyze(new DiagnosticResponsesClient(alternate))).RankedCauses is [{ EvidenceReferences: [Evidence] }],
                "Completed event streams can be recognized even when a generic content type was supplied.");
        }

        var completedJson = Json(JsonSerializer.Serialize(new
        {
            @object = "response", status = "completed", output = new[]
            {
                new { type = "message", role = "assistant", status = "completed", content = new[] { new { type = "output_text", text = output } } }
            }
        }));
        using (var jsonTransport = new HttpClient(new Reply((_, _) => Task.FromResult(completedJson))))
        {
            Check((await Analyze(new DiagnosticResponsesClient(jsonTransport))).RankedCauses is [{ EvidenceReferences: [Evidence] }],
                "A completed Responses API JSON envelope can be validated without a retry.");
        }

        await Reject(Json("""{"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"private"}}"""), DiagnosticResponseError.RateLimited);
        await Reject(Json("""{"object":"response","status":"incomplete"}"""), DiagnosticResponseError.Incomplete);
        await Reject(Json(output), DiagnosticResponseError.InvalidResult);
        var html = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>private webpage</html>", Encoding.UTF8, "text/html") };
        await Reject(html, DiagnosticResponseError.InvalidResult);
        var successful = new Reply(async (request, token) =>
        {
            Check(request.RequestUri == new Uri("https://api.openai.com/v1/responses") && request.Method == HttpMethod.Post,
                "analysis uses only the public Responses endpoint");
            Check(request.Headers.Authorization?.Parameter == Token, "analysis uses the selected token");
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            var root = body.RootElement;
            Check(root.GetProperty("model").GetString() == model && !root.GetProperty("store").GetBoolean() &&
                root.GetProperty("stream").GetBoolean(), "ChatGPT uses streaming inference without response storage");
            Check(root.GetProperty("input").ValueKind == JsonValueKind.Array && !root.TryGetProperty("max_output_tokens", out _) &&
                !root.TryGetProperty("reasoning", out _) &&
                !root.TryGetProperty("tools", out _) && root.GetProperty("text").GetProperty("format").GetProperty("strict").GetBoolean(),
                "the ChatGPT request uses the documented input shape and requests structured output without tools");
            return Sse(Delta(output[..30]) + Delta(output[30..]) + Completed());
        });
        using (var http = new HttpClient(successful))
        {
            var result = await Analyze(new DiagnosticResponsesClient(http));
            Check(result.RankedCauses is [{ EvidenceReferences: [Evidence] }],
                "a completed validated delta stream returns its ranked record-backed cause");
        }

        var researchedOutput = JsonNode.Parse(output)!.AsObject();
        researchedOutput["researchFindings"] = JsonSerializer.SerializeToNode(new[]
        {
            Finding("cause", 1, "https://learn.microsoft.com/windows/", Evidence),
            Finding("uncertainty", 1, "https://support.microsoft.com/windows", Evidence),
            Finding("cause", 1, "https://unverified.example/", Evidence),
            Finding("uncertainty", 2, "https://support.microsoft.com/windows", Evidence),
            Finding("cause", 1, "https://learn.microsoft.com/windows/", "E-00112233445566778899AABC")
        });
        var researchReply = new Reply(async (request, token) =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            var root = body.RootElement;
            Check(root.GetProperty("tool_choice").GetString() == "required" &&
                root.GetProperty("tools")[0].GetProperty("type").GetString() == "web_search",
                "diagnostic research requires the web search tool");
            Check(root.GetProperty("text").GetProperty("format").GetProperty("schema").GetProperty("properties")
                .TryGetProperty("researchFindings", out _), "the response schema requires source findings tied to causes or uncertainty");
            return Sse(Frame(new
            {
                type = "response.completed",
                response = new
                {
                    status = "completed",
                    output = new object[]
                    {
                        new { type = "web_search_call", status = "completed", action = new { type = "search",
                            sources = new[] { new { url = "https://learn.microsoft.com/windows/" }, new { url = "https://support.microsoft.com/windows" } } } },
                        new { type = "message", role = "assistant", content = new[] { new
                        {
                            type = "output_text", text = researchedOutput.ToJsonString(), annotations = new[]
                            {
                                new { type = "url_citation", url = "https://learn.microsoft.com/windows/", title = "Windows guidance" },
                                new { type = "url_citation", url = "javascript:alert(1)", title = "Invalid link" }
                            }
                        } } }
                    }
                }
            }));
        });
        using (var http = new HttpClient(researchReply))
        {
            var result = await new DiagnosticResponsesClient(http).AnalyzeAsync(DiagnosticConnectionKind.ChatGptPlan, Token,
                model, "{}", Allowed, research: true);
            Check(result.WebSearchPerformed && result.WebSources is [{ Cited: true, Title: "Windows guidance" }, { Cited: false }] &&
                result.RankedCauses is [{ EvidenceReferences: [Evidence] }],
                "the result validates actual search, prefers cited URLs, removes unsafe URLs and retains local evidence");
            Check(result.ResearchFindings is
                [{ Target: DiagnosticResearchTarget.Cause, Number: 1 }, { Target: DiagnosticResearchTarget.Uncertainty, Number: 1 }] &&
                result.ResearchFindings[0].Applicability.Contains(Evidence) &&
                result.ResearchFindings[1].Impact.Contains("specific driver version"),
                "retain source-backed comparisons and uncertainty, excluding unverifiable citations and targets");
        }
        var sourceAnnotation = Frame(new
        {
            type = "response.output_text.annotation.added",
            annotation = new { type = "url_citation", url = "https://learn.microsoft.com/windows/", title = "Windows guidance" }
        });
        var searchCompleted = Frame(new { type = "response.web_search_call.completed", item_id = "ws_1", output_index = 0 });
        var searchItem = Frame(new { type = "response.output_item.done", item = new
        {
            type = "web_search_call", id = "ws_1", status = "completed"
        } });
        var openPage = Frame(new { type = "response.output_item.done", item = new
        {
            type = "web_search_call", id = "ws_1", status = "completed", action = new { type = "open_page" }
        } });
        foreach (var (events, confirmed) in new[]
        {
            (searchCompleted + sourceAnnotation, true),
            (searchItem + sourceAnnotation, true),
            (searchCompleted + openPage + sourceAnnotation, false),
            (sourceAnnotation, false)
        })
        {
            using var http = new HttpClient(new Reply((_, _) => Task.FromResult(Sse(events + Delta(output) + Completed()))));
            var result = await new DiagnosticResponsesClient(http).AnalyzeAsync(DiagnosticConnectionKind.ChatGptPlan,
                Token, model, "{}", Allowed, research: true);
            Check(result.WebSearchRequested && result.WebSearchPerformed == confirmed && result.WebSources.Count == (confirmed ? 1 : 0) &&
                result.RankedCauses is [{ EvidenceReferences: [Evidence] }],
                "streamed search evidence survives a sparse completion and uncertain research leaves the local diagnosis available");
        }

        var api = new Reply(async (request, token) =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            Check(request.Headers.Authorization?.Parameter == Key &&
                body.RootElement.GetProperty("max_output_tokens").GetInt32() > 0 &&
                body.RootElement.GetProperty("reasoning").GetProperty("effort").GetString() == "high",
                "API-key analysis uses its separate credential, output limit and selected reasoning effort");
            return Sse(Completed(Report(null)));
        });
        using (var http = new HttpClient(api))
        {
            var result = await new DiagnosticResponsesClient(http).AnalyzeAsync(DiagnosticConnectionKind.OpenAiApiKey, Key,
                model, "{}", Allowed, effort: "high");
            Check(result.InsufficientEvidence && result.RankedCauses.Count == 0, "an honest insufficient-evidence result is preserved");
        }

        await Reject(Sse(Delta(output)), DiagnosticResponseError.Incomplete);
        await Reject(Sse(Delta(output) + "data: [DONE]\n\n"), DiagnosticResponseError.Incomplete);
        await Reject(Sse(Completed(Report("E-00112233445566778899AABC"))), DiagnosticResponseError.InvalidResult);
        await Reject(Sse(Completed(Report(Evidence).Replace($"\"{Evidence}\"", "", StringComparison.Ordinal))), DiagnosticResponseError.InvalidResult);
        await Reject(Sse(Completed(Report(Evidence).Replace("The initiating component is unknown.", "Missing data for E-00112233445566778899AABC", StringComparison.Ordinal))), DiagnosticResponseError.InvalidResult);
        await Reject(Sse(Completed(Report(Evidence).Replace("The initiating component is unknown.", "", StringComparison.Ordinal))), DiagnosticResponseError.InvalidResult);
        await Reject(Sse(Frame(new { type = "response.refusal.delta", delta = "Private refusal" }) + Completed(output)), DiagnosticResponseError.Refused);
        await Reject(Sse(Frame(new { type = "response.completed", response = new { status = "completed", output = new[]
        {
            new { type = "message", role = "assistant", content = new[] { new { type = "refusal", refusal = "Private refusal" } } }
        } } })), DiagnosticResponseError.Refused);
        await Reject(Sse(Completed(output).Replace("\"completed\"", "\"incomplete\"", StringComparison.Ordinal)), DiagnosticResponseError.Incomplete);
        await Reject(Sse(Frame(new { type = "response.failed", response = new { error = new { code = "subscription_sharing_usage_limit_exceeded", message = "private error" } } })), DiagnosticResponseError.RateLimited);
        var overlongStream = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new NonSeekableResponse(Encoding.UTF8.GetBytes(":" + new string('a', 1_100_000))))
        };
        overlongStream.Content.Headers.ContentType = new("text/event-stream");
        await Reject(overlongStream, DiagnosticResponseError.TooLarge);
        await Reject(Json("{\"error\":{\"message\":\"private error\"}}", HttpStatusCode.Unauthorized), DiagnosticResponseError.Authentication);

        using var waiting = new HttpClient(new Reply(async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Sse(Completed(output));
        }));
        await RejectCore(() => Analyze(new DiagnosticResponsesClient(waiting, TimeSpan.FromMilliseconds(20))), DiagnosticResponseError.Timeout);
        using var cancelled = new CancellationTokenSource(TimeSpan.FromMilliseconds(20));
        try
        {
            await Analyze(new DiagnosticResponsesClient(waiting), cancelled.Token);
            throw new InvalidOperationException("the caller's cancellation was ignored");
        }
        catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }

        async Task<DiagnosticAnalysisResult> Analyze(DiagnosticResponsesClient client, CancellationToken token = default) =>
            await client.AnalyzeAsync(DiagnosticConnectionKind.ChatGptPlan, Token, model, "{}", Allowed, token);

        static object Finding(string target, int number, string sourceUrl, string reference) =>
            new
            {
                target, number, sourceUrl,
                finding = "The vendor documented this symptom for a specific driver release.",
                applicability = $"The symptom is consistent with {reference}, but the event omits the driver version.",
                impact = "The event omits the specific driver version that would establish whether the advisory applies."
            };

        async Task Reject(HttpResponseMessage response, DiagnosticResponseError expected)
        {
            var handler = new Reply((_, _) => Task.FromResult(response));
            using var http = new HttpClient(handler);
            await RejectCore(() => Analyze(new DiagnosticResponsesClient(http)), expected);
            Check(handler.Count == 1, "service failure must never retry on another credential or connection");
        }
    }

    private static async Task TraceOriginalsAsync(string model)
    {
        var start = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
        var incidents = Enumerable.Range(1, 60).Select(index =>
        {
            var time = start.AddMinutes(index * 10);
            var record = new EventRecord("Application", "Application Error", 1000, 0, index, time,
                new Dictionary<string, string> { ["ExceptionCode"] = "c0000005" }, "Original Windows message", "<Event />");
            return new Incident(record.Key, time, Categories.Apps, "App crash", "App closed", "editor", "Editor", "Fixture", [record]);
        }).ToArray();
        var range = new DateRange(start, start.AddDays(1));
        foreach (var selection in new[] { incidents.Take(1).ToArray(), incidents })
        {
            var bundle = DiagnosticBundle.Create(selection, incidents, [], range, range, [], [], null, start.AddDays(1));
            var shared = DiagnosticCloudEvidence.Create(bundle);
            var first = bundle.Records[0];
            var output = Report(first.Reference).Replace("The initiating component is unknown.", $"The initiating component is unknown in {first.Reference}.", StringComparison.Ordinal)
                .Replace("The supporting event describes the timeout.", $"See {first.Reference}", StringComparison.Ordinal);
            using var http = new HttpClient(new Reply((_, _) => Task.FromResult(Sse(Completed(output)))));
            var response = await new DiagnosticResponsesClient(http).AnalyzeAsync(DiagnosticConnectionKind.ChatGptPlan, Token,
                model, shared.Json, shared.References);
            var citations = new DiagnosticCitations(bundle, shared.References);
            var causeRecords = citations.ForCause(response.RankedCauses.Single()).ToArray();
            var uncertaintyRecords = citations.ForText(response.Uncertainty).ToArray();
            Check(causeRecords.Length == 1 && uncertaintyRecords.Length == 1 &&
                ReferenceEquals(causeRecords[0].Record, selection[0].Records[0]) &&
                ReferenceEquals(uncertaintyRecords[0].Record, selection[0].Records[0]),
                "the result links each citation to the exact original Windows record without duplicates within the section");

            if (selection.Length > 1)
            {
                var omitted = bundle.Records.First(item => !shared.References.Contains(item.Reference));
                Check(!citations.ForText($"Review {omitted.Reference}").Any(),
                    "a local record excluded from the series payload cannot appear in the model's citation links");
            }
        }
    }

    private static async Task RejectCore(Func<Task<DiagnosticAnalysisResult>> analyze, DiagnosticResponseError expected)
    {
        try
        {
            await analyze();
            throw new InvalidOperationException($"expected {expected}");
        }
        catch (DiagnosticResponseException error)
        {
            Check(error.Error == expected, $"expected {expected}, got {error.Error}");
            Check(!error.Message.Contains("private", StringComparison.OrdinalIgnoreCase), "the service error body was exposed");
        }
    }

    private static string Report(string? reference, bool includePattern = true) => JsonSerializer.Serialize(new
    {
        observed = "Windows recorded a test event.",
        rankedCauses = reference is null ? [] : new[]
        {
            new { title = "Possible driver timeout", explanation = "The supporting event describes the timeout.", evidenceReferences = new[] { reference } }
        },
        conflictingEvidence = includePattern ? "None recorded." : "",
        uncertainty = "The initiating component is unknown.",
        seriesPattern = includePattern ? "One occurrence." : "",
        insufficientEvidence = reference is null
    });

    private static string Delta(string text) => Frame(new { type = "response.output_text.delta", output_index = 0, content_index = 0, delta = text });

    private static string Completed(string? text = null) => Frame(new
    {
        type = "response.completed",
        response = new
        {
            status = "completed", error = (object?)null, incomplete_details = (object?)null,
            output = text is null ? [] : new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text } } } }
        }
    });

    private static string Frame(object value) => "event: response\r\ndata: " + JsonSerializer.Serialize(value) + "\r\n\r\n";

    private static HttpResponseMessage Json(string content, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(content, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Sse(string content) =>
        new(HttpStatusCode.OK) { Content = new StringContent(content, Encoding.UTF8, "text/event-stream") };

    private static void Check(bool success, string detail)
    {
        if (!success)
            throw new InvalidOperationException(detail);
    }

    private sealed class Reply(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        internal int Count { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Count++;
            return send(request, cancellationToken);
        }
    }

    private sealed class NonSeekableResponse(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }
}
