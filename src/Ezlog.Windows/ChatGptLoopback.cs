using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Ezlog.Windows;

internal static class ChatGptLoopback
{
    private const string Path = "/auth/callback";
    private const int MaximumHeaderLength = 16 * 1024;

    internal static async Task<(Uri Redirect, IReadOnlyDictionary<string, string> Fields)> ReceiveAsync(
        Func<Uri, Uri> authorizeUrl, Func<Uri, CancellationToken, Task> launchBrowser, string state, CancellationToken token)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start(4);
        var redirect = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{Path}");
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var callback = AcceptAsync(listener, redirect, state, stop.Token);
        try
        {
            await launchBrowser(authorizeUrl(redirect), stop.Token).WaitAsync(stop.Token).ConfigureAwait(false);
            return (redirect, await callback.ConfigureAwait(false));
        }
        catch
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await ((Task)callback).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            throw;
        }
    }

    private static async Task<IReadOnlyDictionary<string, string>> AcceptAsync(TcpListener listener, Uri redirect,
        string state, CancellationToken token)
    {
        while (true)
        {
            using var socket = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
            using var connectionLimit = CancellationTokenSource.CreateLinkedTokenSource(token);
            connectionLimit.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                using var stream = socket.GetStream();
                var header = await ReadHeaderAsync(stream, connectionLimit.Token).ConfigureAwait(false);
                if (header is null)
                    continue;

                var request = header[0].Split(' ');
                var hosts = header.Skip(1).Where(line => line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)).ToArray();
                if (request.Length != 3 || request[0] != "GET" || request[2] is not ("HTTP/1.1" or "HTTP/1.0") ||
                    hosts.Length != 1 || hosts[0][5..].Trim() != redirect.Authority ||
                    !request[1].StartsWith(Path + "?", StringComparison.Ordinal))
                {
                    await ReplyAsync(stream, "404 Not Found", "No ezlog authorization callback at this address.", connectionLimit.Token)
                        .ConfigureAwait(false);
                    continue;
                }

                var fields = Decode(request[1][(Path.Length + 1)..]);
                if (fields is null || !fields.TryGetValue("state", out var returnedState) || !SameSecret(state, returnedState))
                {
                    await ReplyAsync(stream, "400 Bad Request", "This callback does not match the pending ezlog sign-in.", connectionLimit.Token)
                        .ConfigureAwait(false);
                    throw new ChatGptConnectionException("The ChatGPT callback did not match the sign-in attempt.");
                }

                await ReplyAsync(stream, "200 OK", "Return to ezlog to see the result of your ChatGPT sign-in.", connectionLimit.Token)
                    .ConfigureAwait(false);
                return fields;
            }
            catch (IOException) { }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        }
    }

    private static async Task<string[]?> ReadHeaderAsync(NetworkStream stream, CancellationToken token)
    {
        var bytes = new byte[MaximumHeaderLength];
        var end = 0;
        while (end < bytes.Length)
        {
            var count = await stream.ReadAsync(bytes.AsMemory(end), token).ConfigureAwait(false);
            if (count == 0) return null;
            var after = end + count;
            for (var index = Math.Max(end - 3, 0); index + 3 < after; index++)
            {
                if (bytes[index] == '\r' && bytes[index + 1] == '\n' && bytes[index + 2] == '\r' && bytes[index + 3] == '\n')
                    return Encoding.ASCII.GetString(bytes, 0, index).Split("\r\n");
            }
            end = after;
        }
        return null;
    }

    private static Dictionary<string, string>? Decode(string query)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in query.Split('&'))
        {
            var pair = item.Split('=', 2);
            if (pair.Length != 2 || !fields.TryAdd(WebUtility.UrlDecode(pair[0]), WebUtility.UrlDecode(pair[1])))
                return null;
        }
        return fields;
    }

    private static Task ReplyAsync(NetworkStream stream, string status, string body, CancellationToken token) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n"
            + $"Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"), token)
            .AsTask();

    internal static bool SameSecret(string left, string right) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));
}
