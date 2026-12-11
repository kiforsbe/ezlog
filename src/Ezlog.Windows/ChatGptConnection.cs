using System.Buffers.Text;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ezlog.Windows;

public sealed record ChatGptAccount(string Id, string Label, bool IsSignedIn, bool PlanPermissionMissing = false);

public sealed class ChatGptConnectionException(string message) : Exception(message);

public sealed partial class ChatGptConnection
{
    private const string Issuer = "https://auth.openai.com";
    private static readonly Uri AuthorizeEndpoint = new(Issuer + "/api/accounts/authorize");
    private static readonly Uri TokenEndpoint = new(Issuer + "/api/accounts/oauth/token");
    private static readonly Uri DiscoveryEndpoint = new(Issuer + "/.well-known/openid-configuration");
    private const string Resource = "https://api.openai.com/v1";
    private const string DynamicClient = "dynamic_agent_client";
    private const string Scope = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
    private const int MaximumAccountCount = 24;
    private static readonly HttpClient DefaultTransport = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false
    });

    private readonly HttpClient http;
    private readonly Func<Uri, CancellationToken, Task> launchBrowser;
    private readonly ChatGptCredentialStore store;
    private readonly TimeProvider clock;

    private sealed record Catalog(int Version, string HostId, List<Registration> Accounts);
    private sealed record Registration(string Id, string Issuer, string Subject, string ClientId, string Label, Credential? Credential);
    private sealed record Credential(string IdToken, string? AccessToken, string? RefreshToken, string Scopes, DateTimeOffset Expires);

    public ChatGptConnection() : this(DefaultTransport, OpenBrowserAsync,
        CredentialDirectory(), TimeProvider.System) { }

    internal ChatGptConnection(HttpClient http, Func<Uri, CancellationToken, Task> launchBrowser, string directory,
        TimeProvider clock)
    {
        this.http = http;
        this.launchBrowser = launchBrowser;
        store = new ChatGptCredentialStore(directory);
        this.clock = clock;
    }

    public Task<IReadOnlyList<ChatGptAccount>> GetAccountsAsync(CancellationToken cancellationToken = default) =>
        WithCatalogAsync<IReadOnlyList<ChatGptAccount>>(catalog => Task.FromResult<IReadOnlyList<ChatGptAccount>>(
            catalog.Accounts.Select(PublicAccount).OrderBy(item => item.Label, StringComparer.CurrentCultureIgnoreCase).ToArray()), cancellationToken);

    public async Task<ChatGptAccount> SignInAsync(string? accountId, CancellationToken cancellationToken = default)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromMinutes(3));
        try
        {
            return await WithCatalogAsync(catalog => SignInCoreAsync(catalog, accountId, limit.Token), limit.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ChatGptConnectionException("ChatGPT sign-in timed out. Start sign-in again to open a fresh browser request.");
        }
        catch (Exception error) when (error is Win32Exception or SocketException)
        {
            throw new ChatGptConnectionException("ezlog could not open the browser or start the local ChatGPT sign-in callback.");
        }
    }

    private async Task<ChatGptAccount> SignInCoreAsync(Catalog catalog, string? accountId, CancellationToken token)
    {
        var saved = accountId is null ? null : Find(catalog, accountId);
        if (saved is null && catalog.Accounts.Count >= MaximumAccountCount)
            throw new ChatGptConnectionException("ezlog has reached its limit of saved ChatGPT registrations.");

        var client = saved?.ClientId ?? DynamicClient;
        for (var attempt = 0; ; attempt++)
        {
            var state = NewSecret();
            var nonce = NewSecret();
            var verifier = NewSecret();
            var callback = await ChatGptLoopback.ReceiveAsync(redirect => AuthorizationUrl(redirect, catalog.HostId,
                client, saved?.Credential, state, nonce, verifier), launchBrowser, state, token).ConfigureAwait(false);
            if (callback.Fields.ContainsKey("error"))
                throw new ChatGptConnectionException("ChatGPT authorization was declined or unavailable. You can try again from ezlog.");
            if (!callback.Fields.TryGetValue("code", out var code) || code.Length is < 1 or > 4096 || code.Any(char.IsWhiteSpace))
                throw new ChatGptConnectionException("The ChatGPT callback did not supply a valid authorization code.");

            var returnedClient = callback.Fields.GetValueOrDefault("client_id");
            var issued = returnedClient ?? client;
            if (!IsIssuedClient(issued) || (client != DynamicClient && issued != client))
                throw new ChatGptConnectionException("The ChatGPT registration did not match the requested account.");
            client = issued;

            try
            {
                using var response = await PostTokenAsync(new Dictionary<string, string>
                {
                    ["grant_type"] = "authorization_code", ["client_id"] = client, ["code"] = code,
                    ["code_verifier"] = verifier, ["redirect_uri"] = callback.Redirect.AbsoluteUri, ["resource"] = Resource
                }, token).ConfigureAwait(false);
                var identityToken = RequiredText(response.RootElement, "id_token");
                var (subject, email) = await ValidateIdentityAsync(identityToken, client, nonce, token).ConfigureAwait(false);
                if (saved is not null && (saved.Issuer != Issuer || saved.Subject != subject))
                    throw new ChatGptConnectionException("The validated ChatGPT identity did not match the saved account.");

                var id = AccountId(subject, client);
                if (catalog.Accounts.Any(item => item.ClientId == client && item.Id != id))
                    throw new ChatGptConnectionException("This ChatGPT client is already bound to another saved account.");
                var label = $"{email ?? "ChatGPT account"} ({id[..8]})";
                var credential = ReadCredential(response.RootElement, identityToken, null);
                var registration = new Registration(id, Issuer, subject, client, label, credential);
                Save(catalog, registration);
                return PublicAccount(registration);
            }
            catch (TokenRequestException error) when (attempt == 0 && error.Code == "invalid_grant")
            {
                // Discard the failed code and retry with the issued client, a new loopback URI, and fresh OAuth secrets.
            }
        }
    }

    /// <summary>Returns the account-bound bearer token solely for the public OpenAI API.</summary>
    public Task<string> GetAccessTokenAsync(string accountId, CancellationToken cancellationToken = default) =>
        WithCatalogAsync(async catalog =>
        {
            var account = Find(catalog, accountId);
            var credential = account.Credential ?? throw SignInRequired();
            if (!HasPlanPermission(credential))
                throw new ChatGptConnectionException("This account has not enabled ChatGPT plan usage. Continue with the saved account to review permissions.");
            if (credential.AccessToken is { } current && credential.Expires > clock.GetUtcNow().AddMinutes(2))
                return current;
            if (credential.RefreshToken is not { } refresh)
                throw SignInRequired();

            try
            {
                using var response = await PostTokenAsync(new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token", ["client_id"] = account.ClientId, ["refresh_token"] = refresh,
                    ["resource"] = Resource
                }, cancellationToken).ConfigureAwait(false);
                var next = ReadCredential(response.RootElement, credential.IdToken, credential);
                Save(catalog, account with { Credential = next });
                if (!HasPlanPermission(next))
                    throw new ChatGptConnectionException("The renewed ChatGPT session no longer allows plan usage. Continue with the saved account to review permissions.");
                return next.AccessToken!;
            }
            catch (TokenRequestException error) when (error.Code is "invalid_grant" or "invalid_refresh_token" or "token_expired" or
                "refresh_token_expired" or "refresh_token_invalidated" or "refresh_token_reused")
            {
                Save(catalog, account with { Credential = null });
                throw SignInRequired();
            }
        }, cancellationToken);

    /// <returns>Whether remote revocation was confirmed. The local tokens are removed in either case.</returns>
    public Task<bool> SignOutAsync(string accountId, CancellationToken cancellationToken = default) =>
        WithCatalogAsync(async catalog =>
        {
            var account = Find(catalog, accountId);
            if (account.Credential is not { } credential)
                return true;

            try
            {
                return credential.RefreshToken is not { } refresh ||
                    await RevokeAsync(account.ClientId, refresh, cancellationToken).ConfigureAwait(false);
            }
            catch (ChatGptConnectionException) { return false; }
            catch (OperationCanceledException) { return false; }
            finally { Save(catalog, account with { Credential = null }); }
        }, cancellationToken);

    private async Task<T> WithCatalogAsync<T>(Func<Catalog, Task<T>> action, CancellationToken token)
    {
        FileStream held;
        try { held = await store.LockAsync(token).ConfigureAwait(false); }
        catch (Exception error) when (IsStorageFailure(error)) { throw StorageError(); }
        using (held)
        try
        {
            return await action(ReadCatalog()).ConfigureAwait(false);
        }
        catch (TokenRequestException error)
        {
            throw new ChatGptConnectionException(error.Message);
        }
    }

    private Catalog ReadCatalog()
    {
        try
        {
            var catalog = store.Read<Catalog>();
            if (catalog is null)
            {
                catalog = new Catalog(1, "urn:uuid:" + Guid.NewGuid(), []);
                store.Write(catalog);
            }
            if (catalog.Version is not (0 or 1) || catalog.HostId is not { Length: 45 } host ||
                !host.StartsWith("urn:uuid:", StringComparison.Ordinal) || !Guid.TryParseExact(host[9..], "D", out _) ||
                catalog.Accounts is null || catalog.Accounts.Count > MaximumAccountCount || catalog.Accounts.Any(item =>
                    item is null || item.Issuer != Issuer || string.IsNullOrWhiteSpace(item.Subject) || string.IsNullOrWhiteSpace(item.Label) ||
                    item.ClientId is null || !IsIssuedClient(item.ClientId) || item.Id != AccountId(item.Subject, item.ClientId)))
                throw StorageError();
            if (catalog.Version == 0)
            {
                // Preview builds wrote this same catalog without a version field.
                catalog = catalog with { Version = 1 };
                store.Write(catalog);
            }
            return catalog;
        }
        catch (Exception error) when (IsStorageFailure(error)) { throw StorageError(); }
    }

    private void Save(Catalog catalog, Registration registration)
    {
        catalog.Accounts.RemoveAll(item => item.Id == registration.Id);
        catalog.Accounts.Add(registration);
        try { store.Write(catalog); }
        catch (Exception error) when (IsStorageFailure(error)) { throw StorageError(); }
    }

    private static Registration Find(Catalog catalog, string id) =>
        catalog.Accounts.Find(item => item.Id == id && item.Issuer == Issuer && item.Id == AccountId(item.Subject, item.ClientId)) ??
        throw new ChatGptConnectionException("The selected ChatGPT account is unavailable. Select or add a saved account.");

    private static ChatGptAccount PublicAccount(Registration item) => new(item.Id, item.Label,
        item.Credential is { AccessToken: not null } active && HasPlanPermission(active),
        item.Credential is { } saved && !HasPlanPermission(saved));

    private static bool HasPlanPermission(Credential credential)
    {
        var granted = credential.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return granted.Contains("chatgpt.tokens.use.direct", StringComparer.Ordinal) && granted.Contains("resource.invoke", StringComparer.Ordinal);
    }

    private Credential ReadCredential(JsonElement token, string identityToken, Credential? previous)
    {
        if (!string.Equals(RequiredText(token, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase) ||
            !token.TryGetProperty("expires_in", out var expires) || expires.ValueKind != JsonValueKind.Number ||
            !expires.TryGetInt32(out var seconds) || seconds is <= 0 or > 604800)
            throw new ChatGptConnectionException("ChatGPT returned an invalid token expiry or type.");

        var scopes = previous?.Scopes ?? "";
        if (token.TryGetProperty("scope", out var scope))
        {
            if (scope.ValueKind != JsonValueKind.String || scope.GetString() is not { Length: <= 4096 } granted)
                throw new ChatGptConnectionException("ChatGPT returned an invalid list of granted permissions.");
            scopes = granted;
        }

        return new Credential(identityToken, RequiredText(token, "access_token"), OptionalText(token, "refresh_token") ?? previous?.RefreshToken,
            scopes, clock.GetUtcNow().AddSeconds(seconds));
    }

    private static Uri AuthorizationUrl(Uri redirect, string hostId, string client, Credential? credential,
        string state, string nonce, string verifier)
    {
        var fields = new Dictionary<string, string>
        {
            ["client_id"] = client, ["ext_agent_host_id"] = hostId, ["response_type"] = "code", ["redirect_uri"] = redirect.AbsoluteUri,
            ["scope"] = Scope, ["resource"] = Resource, ["state"] = state, ["nonce"] = nonce,
            ["code_challenge_method"] = "S256", ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        };
        if (client == DynamicClient)
            fields.Add("agent_name_hint", "ezlog");
        if (credential is not null)
        {
            fields.Add("id_token_hint", credential.IdToken);
            if (!HasPlanPermission(credential)) fields.Add("prompt", "consent");
        }
        return new Uri(AuthorizeEndpoint + "?" + string.Join("&", fields.Select(pair =>
            Uri.EscapeDataString(pair.Key) + "=" + Uri.EscapeDataString(pair.Value))));
    }

    private static Task OpenBrowserAsync(Uri uri, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        try { Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true })?.Dispose(); }
        catch (Win32Exception)
        {
            throw new ChatGptConnectionException("Windows could not open your default browser for ChatGPT sign-in.");
        }
        return Task.CompletedTask;
    }

    private static string NewSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static bool IsIssuedClient(string client) => client is { Length: > 0 and <= 512 } && client != DynamicClient &&
        client.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');

    private static string AccountId(string subject, string client) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{Issuer}\n{subject}\n{client}"))).ToLowerInvariant();

    private static string CredentialDirectory()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        if (local.Length == 0) throw StorageError();
        return Path.Combine(local, "ezlog", "credentials");
    }

    private static bool IsStorageFailure(Exception error) =>
        error is IOException or UnauthorizedAccessException or Win32Exception or JsonException;

    private static ChatGptConnectionException StorageError() =>
        new("ezlog could not read or save its protected ChatGPT account data.");

    private static ChatGptConnectionException SignInRequired() =>
        new("This ChatGPT session needs to be renewed. Continue with the saved account to sign in again.");
}
