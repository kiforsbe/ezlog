using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ezlog.Windows;

public sealed partial class ChatGptConnection
{
    private sealed class TokenRequestException(string code, string message) : Exception(message)
    {
        internal string Code { get; } = code;
    }

    private async Task<(string Subject, string? Email)> ValidateIdentityAsync(string jwt, string client, string nonce, CancellationToken token)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length != 3 || parts.Any(part => part.Length == 0))
                throw InvalidIdentity();
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var claims = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            if (OptionalText(header.RootElement, "alg") != "RS256" ||
                OptionalText(header.RootElement, "kid") is not { Length: <= 256 } keyId || header.RootElement.TryGetProperty("crit", out _))
                throw InvalidIdentity();

            using var configuration = await DiscoverAsync(token).ConfigureAwait(false);
            using var keys = await GetJsonAsync(DiscoveryUrl(configuration.RootElement, "jwks_uri"), token).ConfigureAwait(false);
            if (!keys.RootElement.TryGetProperty("keys", out var keySet) || keySet.ValueKind != JsonValueKind.Array)
                throw InvalidIdentity();
            var matching = keySet.EnumerateArray().Where(key => OptionalText(key, "kid") == keyId).Take(2).ToArray();
            if (matching.Length != 1 || OptionalText(matching[0], "kty") != "RSA" ||
                OptionalText(matching[0], "alg") is not (null or "RS256") || OptionalText(matching[0], "use") is not (null or "sig") ||
                OptionalText(matching[0], "n") is not { Length: <= 1400 } modulus ||
                OptionalText(matching[0], "e") is not { Length: <= 12 } exponent)
                throw InvalidIdentity();

            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = Base64Url.DecodeFromChars(modulus), Exponent = Base64Url.DecodeFromChars(exponent) });
            if (rsa.KeySize < 2048 || !rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
                Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw InvalidIdentity();

            var body = claims.RootElement;
            var now = clock.GetUtcNow().ToUnixTimeSeconds();
            if (OptionalText(body, "iss") != Issuer || !ValidAudience(body, client) ||
                !IntegerClaim(body, "exp", out var expires) || expires <= now ||
                (body.TryGetProperty("nbf", out _) && (!IntegerClaim(body, "nbf", out var available) || available > now + 30)) ||
                OptionalText(body, "nonce") is not { } signedNonce || !ChatGptLoopback.SameSecret(signedNonce, nonce) ||
                OptionalText(body, "sub") is not { Length: <= 512 } subject || subject.Any(char.IsControl))
                throw InvalidIdentity();

            var email = OptionalText(body, "email");
            return (subject, email is { Length: <= 254 } && !email.Any(char.IsControl) ? email : null);
        }
        catch (Exception error) when (error is JsonException or CryptographicException or FormatException or ArgumentException)
        {
            throw InvalidIdentity();
        }
    }

    private static bool ValidAudience(JsonElement claims, string client)
    {
        if (!claims.TryGetProperty("aud", out var audience)) return false;
        if (claims.TryGetProperty("azp", out var authorized) &&
            (authorized.ValueKind != JsonValueKind.String || authorized.GetString() != client))
            return false;
        if (audience.ValueKind == JsonValueKind.String) return audience.GetString() == client;
        if (audience.ValueKind != JsonValueKind.Array ||
            (audience.GetArrayLength() > 1 && !claims.TryGetProperty("azp", out _)))
            return false;
        return audience.EnumerateArray().Any(item => item.ValueKind == JsonValueKind.String && item.GetString() == client);
    }

    private static bool IntegerClaim(JsonElement claims, string name, out long value)
    {
        value = 0;
        return claims.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.Number && item.TryGetInt64(out value);
    }

    private static ChatGptConnectionException InvalidIdentity() =>
        new("OpenAI returned a ChatGPT identity that ezlog could not verify.");

    private async Task<JsonDocument> DiscoverAsync(CancellationToken token)
    {
        var configuration = await GetJsonAsync(DiscoveryEndpoint, token).ConfigureAwait(false);
        if (OptionalText(configuration.RootElement, "issuer") == Issuer) return configuration;
        configuration.Dispose();
        throw new ChatGptConnectionException("OpenAI's sign-in configuration returned an unexpected issuer.");
    }

    private static Uri DiscoveryUrl(JsonElement configuration, string name)
    {
        if (!Uri.TryCreate(OptionalText(configuration, name), UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
            uri.IdnHost != "auth.openai.com" || uri.Port != 443 || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0)
            throw new ChatGptConnectionException("OpenAI's sign-in configuration returned an invalid endpoint.");
        return uri;
    }

    private async Task<bool> RevokeAsync(string client, string refreshToken, CancellationToken token)
    {
        using var configuration = await DiscoverAsync(token).ConfigureAwait(false);
        var endpoint = DiscoveryUrl(configuration.RootElement, "revocation_endpoint");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(10));
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["client_id"] = client, ["token"] = refreshToken, ["token_type_hint"] = "refresh_token"
                })
            };
            try
            {
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
                if (response.StatusCode == HttpStatusCode.OK) return true;
                if ((int)response.StatusCode < 500) return false;
            }
            catch (Exception error) when (!token.IsCancellationRequested && error is HttpRequestException or IOException or OperationCanceledException) { }
            if (attempt < 2)
                await Task.Delay(TimeSpan.FromMilliseconds(250 * (attempt + 1)), token).ConfigureAwait(false);
        }
        return false;
    }

    private async Task<JsonDocument> GetJsonAsync(Uri uri, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        return await SendJsonAsync(request, token).ConfigureAwait(false);
    }

    private async Task<JsonDocument> PostTokenAsync(Dictionary<string, string> fields, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, TokenEndpoint) { Content = new FormUrlEncodedContent(fields) };
        return await SendJsonAsync(request, token).ConfigureAwait(false);
    }

    private async Task<JsonDocument> SendJsonAsync(HttpRequestMessage request, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            using var body = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            using var data = new MemoryStream();
            const int maximumBytes = 256 * 1024;
            var buffer = new byte[8192];
            int count;
            while ((count = await body.ReadAsync(buffer, deadline.Token).ConfigureAwait(false)) != 0)
            {
                if (data.Length + count > maximumBytes)
                    throw new ChatGptConnectionException("The ChatGPT sign-in service returned too much data.");
                data.Write(buffer, 0, count);
            }
            var bytes = data.GetBuffer().AsMemory(0, checked((int)data.Length));
            if (!response.IsSuccessStatusCode)
                throw RequestError(response.StatusCode, bytes);
            return JsonDocument.Parse(bytes);
        }
        catch (JsonException)
        {
            throw new ChatGptConnectionException("The ChatGPT sign-in service returned an unreadable response.");
        }
        catch (Exception error) when (error is HttpRequestException or IOException)
        {
            throw new ChatGptConnectionException("The ChatGPT sign-in service could not be reached. Try again when you are connected.");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new ChatGptConnectionException("The ChatGPT sign-in service did not respond in time. Try again shortly.");
        }
    }

    private static TokenRequestException RequestError(HttpStatusCode status, ReadOnlyMemory<byte> data)
    {
        var code = "";
        try
        {
            using var body = JsonDocument.Parse(data);
            code = OptionalText(body.RootElement, "error") ?? "";
        }
        catch (JsonException) { }

        var detail = status switch
        {
            HttpStatusCode.TooManyRequests => "The ChatGPT sign-in service is limiting requests. Try again shortly.",
            _ when (int)status >= 500 => "The ChatGPT sign-in service is temporarily unavailable. Try again shortly.",
            _ when code == "invalid_client" => "OpenAI did not accept this ezlog registration. Select another saved account or add a new account.",
            _ => "OpenAI did not accept the ChatGPT sign-in or renewal request. Review account access and try again."
        };
        return new TokenRequestException(code, detail);
    }

    private static string RequiredText(JsonElement element, string property) => OptionalText(element, property) ??
        throw new ChatGptConnectionException("The ChatGPT sign-in response omitted required data.");

    private static string? OptionalText(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var item) && item.ValueKind == JsonValueKind.String &&
        item.GetString() is { Length: > 0 and <= 65536 } result ? result : null;
}
