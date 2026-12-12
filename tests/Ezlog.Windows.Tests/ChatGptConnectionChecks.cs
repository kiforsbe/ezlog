using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ezlog.Windows;

namespace Ezlog.Windows.Tests;

internal static class ChatGptConnectionChecks
{
    internal static void Run() => RunAsync().GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        var directory = Directory.CreateTempSubdirectory("ezlog-chatgpt-tests-");
        try
        {
            using var provider = new ProviderFixture();
            using var transport = new HttpClient(provider);
            var clock = new TestClock();
            var connection = new ChatGptConnection(transport, provider.LaunchBrowserAsync, directory.FullName, clock);
            Check((await connection.GetAccountsAsync()).Count == 0, "A new app has no saved accounts.");
            var legacyHost = "urn:uuid:" + Guid.NewGuid();
            var protectedStore = new ChatGptCredentialStore(directory.FullName);
            protectedStore.Write(new { HostId = legacyHost, Accounts = Array.Empty<object>() });
            Check((await connection.GetAccountsAsync()).Count == 0, "An unversioned local catalog loads without losing the installation.");
            var migrated = protectedStore.Read<JsonDocument>()!;
            using (migrated)
            {
                Check(migrated.RootElement.GetProperty("Version").GetInt32() == 1 &&
                    migrated.RootElement.GetProperty("HostId").GetString() == legacyHost,
                    "Migrating the catalog preserves the host ID and saves the current version.");
            }
            provider.InvalidState = true;
            using (var expired = new CancellationTokenSource())
            {
                provider.InvalidCallbackRejected = () => expired.CancelAfter(TimeSpan.FromMilliseconds(150));
                await ExpectCancellation(connection.SignInAsync(null, expired.Token));
                provider.InvalidCallbackRejected = null;
            }
            Check(provider.Exchanges == 0, "Invalid callback state must not exchange a code.");
            provider.InvalidState = false;
            provider.WrongAudience = true;
            await Reject(() => connection.SignInAsync(null), "A signed identity for another audience is rejected.");
            provider.WrongAudience = false;
            provider.WrongNonce = true;
            await Reject(() => connection.SignInAsync(null), "The signed nonce must match the pending attempt.");
            provider.WrongNonce = false;
            provider.BadSignature = true;
            await Reject(() => connection.SignInAsync(null), "The ID token signature is verified against the published key.");
            provider.BadSignature = false;
            Check((await connection.GetAccountsAsync()).Count == 0, "Invalid identities leave the account catalog empty.");

            provider.NoPlanPermission = true;
            var installed = await connection.SignInAsync(null);
            Check(installed.PlanPermissionMissing && !installed.IsSignedIn,
                "A validated identity without direct usage scope is retained without inference permission.");
            await Reject(() => connection.GetAccessTokenAsync(installed.Id), "There is no inference token without plan permission.");
            provider.NoPlanPermission = false;
            var reauthorized = await connection.SignInAsync(installed.Id);
            Check(reauthorized.Id == installed.Id && reauthorized.IsSignedIn && provider.RequestedConsent,
                "Explicitly enabling plan usage reuses the saved registration and requests consent.");

            provider.Subject = "different-account";
            await Reject(() => connection.SignInAsync(installed.Id), "Reauthorization cannot replace an unrelated account.");
            provider.Client = "oaiapp_other";
            var second = await connection.SignInAsync(null);
            Check(second.Id != installed.Id && second.Label != reauthorized.Label && (await connection.GetAccountsAsync()).Count == 2,
                "Accounts with the same email are independently labeled and stored.");

            var reopened = new ChatGptConnection(transport, provider.LaunchBrowserAsync, directory.FullName, clock);
            Check(await reopened.GetAccessTokenAsync(installed.Id) == "access-oaiapp_fake", "A saved protected account survives reopening.");
            Check(!Directory.EnumerateFiles(directory.FullName).Any(path => Encoding.UTF8.GetString(File.ReadAllBytes(path))
                .Contains("access-oaiapp_fake", StringComparison.Ordinal)), "Access tokens are not plain text on disk.");

            clock.UtcNow = clock.UtcNow.AddMinutes(29);
            var tokens = await Task.WhenAll(connection.GetAccessTokenAsync(installed.Id), reopened.GetAccessTokenAsync(installed.Id));
            Check(tokens.All(token => token == "refreshed-access") && provider.Refreshes == 1,
                "Two connections share one serialized refresh of the rotating credential.");
            Check(await reopened.SignOutAsync(installed.Id) && provider.RevokedToken == "rotated-refresh",
                "Sign-out revokes the latest refresh token with the issued client.");
            Check(!(await reopened.GetAccountsAsync()).Single(item => item.Id == installed.Id).IsSignedIn,
                "Sign-out clears credentials while retaining the account mapping.");
            await Reject(() => reopened.GetAccessTokenAsync(installed.Id), "Signed out credentials cannot be reused.");
            Check((await reopened.GetAccountsAsync()).Single(item => item.Id == second.Id).IsSignedIn,
                "Signing out one registration preserves the others.");

            provider.RefreshScope = "";
            await Reject(() => reopened.GetAccessTokenAsync(second.Id), "An explicit empty renewal scope removes inference permission.");
            Check((await reopened.GetAccountsAsync()).Single(item => item.Id == second.Id).PlanPermissionMissing,
                "A changed grant is retained with updated scopes.");
            provider.RevocationDenied = true;
            Check(!await reopened.SignOutAsync(second.Id) &&
                !(await reopened.GetAccountsAsync()).Single(item => item.Id == second.Id).IsSignedIn,
                "Failed remote revocation is reported and the local token is removed.");

            using var cancel = new CancellationTokenSource();
            provider.HoldBrowser = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pending = connection.SignInAsync(null, cancel.Token);
            await provider.HoldBrowser.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await cancel.CancelAsync();
            await ExpectCancellation(pending);
            Check((await connection.GetAccountsAsync()).Count == 2, "Cancelling sign-in releases the catalog lock and leaves registrations as they were.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task Reject(Func<Task> action, string reason)
    {
        try { await action(); }
        catch (ChatGptConnectionException) { return; }
        throw new InvalidOperationException(reason);
    }

    private static void Check(bool success, string reason)
    {
        if (!success) throw new InvalidOperationException(reason);
    }

    private static async Task ExpectCancellation(Task task)
    {
        try { await task; }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Cancelling during browser sign-in must stop the pending callback.");
    }

    private sealed class TestClock : TimeProvider
    {
        internal DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private sealed class ProviderFixture : HttpMessageHandler
    {
        private readonly RSA key = RSA.Create(2048);
        private Dictionary<string, string> attempt = [];
        private string? hostId;
        internal string Client { get; set; } = "oaiapp_fake";
        internal string Subject { get; set; } = "account";
        internal bool InvalidState { get; set; }
        internal Action? InvalidCallbackRejected { get; set; }
        internal bool WrongAudience { get; set; }
        internal bool WrongNonce { get; set; }
        internal bool BadSignature { get; set; }
        internal bool NoPlanPermission { get; set; }
        internal bool RevocationDenied { get; set; }
        internal string? RefreshScope { get; set; }
        internal TaskCompletionSource? HoldBrowser { get; set; }
        internal bool RequestedConsent { get; private set; }
        internal int Exchanges { get; private set; }
        internal int Refreshes { get; private set; }
        internal string? RevokedToken { get; private set; }

        internal async Task LaunchBrowserAsync(Uri uri, CancellationToken token)
        {
            Check(uri.GetLeftPart(UriPartial.Path) == "https://auth.openai.com/api/accounts/authorize", "Use the documented authorization endpoint.");
            attempt = Parse(uri.Query.TrimStart('?'));
            var first = attempt["client_id"] == "dynamic_agent_client";
            Check(first ? attempt["agent_name_hint"] == "ezlog" : !attempt.ContainsKey("agent_name_hint"), "App name is only sent when registering.");
            if (!first)
                Check(attempt["client_id"] == Client, "A saved registration uses its issued client ID.");
            hostId ??= attempt["ext_agent_host_id"];
            Check(hostId == attempt["ext_agent_host_id"] && hostId.StartsWith("urn:uuid:", StringComparison.Ordinal), "The host identifier is stable and opaque.");
            RequestedConsent = attempt.GetValueOrDefault("prompt") == "consent";
            var callback = new Uri(attempt["redirect_uri"]);
            Check(callback.Scheme == "http" && callback.Host == "127.0.0.1" && callback.AbsolutePath == "/auth/callback",
                "The browser returns to the fixed IPv4 loopback path.");
            if (HoldBrowser is { } waiting)
            {
                waiting.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            }
            using var browser = new HttpClient(new HttpClientHandler { UseProxy = false });
            var state = InvalidState ? "tampered" : attempt["state"];
            using var response = await browser.GetAsync($"{callback}?code=one-time-code&state={state}&client_id={Client}", token);
            Check(response.StatusCode == (InvalidState ? HttpStatusCode.BadRequest : HttpStatusCode.OK),
                "The callback reports invalid state without exchanging the code.");
            if (InvalidState)
                InvalidCallbackRejected?.Invoke();
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(request.RequestUri!.Host == "auth.openai.com", "OAuth credentials are used only with the OpenAI auth host.");
            switch (request.RequestUri.AbsolutePath)
            {
                case "/.well-known/openid-configuration":
                    return Json(new { issuer = "https://auth.openai.com", jwks_uri = "https://auth.openai.com/.well-known/jwks.json",
                        revocation_endpoint = "https://auth.openai.com/api/accounts/oauth/revoke" });
                case "/.well-known/jwks.json":
                    var parameters = key.ExportParameters(false);
                    return Json(new { keys = new[] { new { kty = "RSA", alg = "RS256", kid = "fixture-key",
                        n = Base64Url.EncodeToString(parameters.Modulus!), e = Base64Url.EncodeToString(parameters.Exponent!) } } });
            }

            var form = Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            if (request.RequestUri.AbsolutePath == "/api/accounts/oauth/revoke")
            {
                Check(form["client_id"] == (RevocationDenied ? "oaiapp_other" : "oaiapp_fake") &&
                    form["token_type_hint"] == "refresh_token", "Revocation binds to the matching registered client.");
                RevokedToken = form["token"];
                return new HttpResponseMessage(RevocationDenied ? HttpStatusCode.Forbidden : HttpStatusCode.OK);
            }

            Check(request.RequestUri.AbsolutePath == "/api/accounts/oauth/token" && form["resource"] == "https://api.openai.com/v1",
                "The token exchange uses the documented endpoint and resource.");
            if (form["grant_type"] == "refresh_token")
            {
                var activeClient = RefreshScope is null ? "oaiapp_fake" : "oaiapp_other";
                Check(form["client_id"] == activeClient && form["refresh_token"] == "refresh-" + activeClient && !form.ContainsKey("scope"),
                    "Renewal stays bound to its live refresh token and omits the scope parameter.");
                Refreshes++;
                var renewed = new Dictionary<string, object> { ["token_type"] = "Bearer", ["expires_in"] = 1800,
                    ["access_token"] = "refreshed-access", ["refresh_token"] = "rotated-refresh" };
                if (RefreshScope is not null) renewed.Add("scope", RefreshScope);
                return Json(renewed);
            }

            Exchanges++;
            Check(form["grant_type"] == "authorization_code" && form["client_id"] == Client && form["code"] == "one-time-code"
                && form["redirect_uri"] == attempt["redirect_uri"], "Use the issued client, correct code and exact same redirect URI.");
            Check(attempt["code_challenge_method"] == "S256" && attempt["code_challenge"] == Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]))),
                "The PKCE challenge is bound to the code verifier.");
            var claims = new { iss = "https://auth.openai.com", aud = WrongAudience ? "different-client" : Client, sub = Subject,
                email = "same@example.invalid", exp = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeSeconds(), nonce = WrongNonce ? "wrong" : attempt["nonce"] };
            var data = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", kid = "fixture-key" }))
                + "." + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(claims));
            var signature = key.SignData(Encoding.ASCII.GetBytes(data), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (BadSignature) signature[0] ^= 1;
            var scope = "openid profile email offline_access resource.invoke" + (NoPlanPermission ? "" : " chatgpt.tokens.use.direct");
            return Json(new { token_type = "Bearer", expires_in = 1800, access_token = "access-" + Client, refresh_token = "refresh-" + Client,
                id_token = data + "." + Base64Url.EncodeToString(signature), scope });
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) key.Dispose();
            base.Dispose(disposing);
        }

        private static HttpResponseMessage Json(object value) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
        };

        private static Dictionary<string, string> Parse(string encoded) => encoded.Split('&')
            .Select(part => part.Split('=', 2)).ToDictionary(pair => WebUtility.UrlDecode(pair[0]), pair => WebUtility.UrlDecode(pair[1]));
    }
}
