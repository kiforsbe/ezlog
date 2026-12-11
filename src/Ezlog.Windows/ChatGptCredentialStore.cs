using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Ezlog.Windows;

internal sealed class ChatGptCredentialStore(string directory)
{
    private const int MaximumSize = 2 * 1024 * 1024;
    private const uint NoCredentialPrompt = 1;

    private string PathToCatalog => Path.Combine(directory, "chatgpt-accounts.dat");

    internal async Task<FileStream> LockAsync(CancellationToken token)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "chatgpt-accounts.lock");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromMinutes(3));
        while (true)
        {
            limit.Token.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException error) when ((error.HResult & 0xFFFF) is 32 or 33)
            {
                try { await Task.Delay(TimeSpan.FromMilliseconds(100), limit.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                {
                    throw new ChatGptConnectionException("Another ezlog window is using the ChatGPT account. Try again shortly.");
                }
            }
        }
    }

    internal T? Read<T>() where T : class
    {
        var path = PathToCatalog;
        byte[] ciphertext;
        try
        {
            using var stream = File.OpenRead(path);
            if (stream.Length is < 1 or > MaximumSize)
                throw new ChatGptConnectionException("The protected ChatGPT account file is invalid.");
            ciphertext = new byte[checked((int)stream.Length)];
            stream.ReadExactly(ciphertext);
        }
        catch (FileNotFoundException) { return null; }
        var plaintext = Transform(ciphertext, encrypt: false);
        try
        {
            return JsonSerializer.Deserialize<T>(plaintext) ??
                throw new ChatGptConnectionException("The protected ChatGPT account file is invalid.");
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal void Write<T>(T value)
    {
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(value);
        byte[] ciphertext;
        try { ciphertext = Transform(plaintext, encrypt: true); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
        var temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(ciphertext);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, PathToCatalog, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    private static byte[] Transform(byte[] input, bool encrypt)
    {
        if (input.Length is < 1 or > MaximumSize)
            throw new ChatGptConnectionException("The protected ChatGPT account file exceeds its storage limit.");
        var pin = GCHandle.Alloc(input, GCHandleType.Pinned);
        DataBlob output = default;
        try
        {
            var source = new DataBlob { Length = input.Length, Address = pin.AddrOfPinnedObject() };
            // With no machine flag, Windows DPAPI binds the data to the current Windows user.
            var ok = encrypt
                ? CryptProtectData(ref source, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NoCredentialPrompt, out output)
                : CryptUnprotectData(ref source, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NoCredentialPrompt, out output);
            if (!ok) throw new Win32Exception(Marshal.GetLastPInvokeError());
            if (output.Length is < 1 or > MaximumSize)
                throw new ChatGptConnectionException("The protected ChatGPT account file exceeds its storage limit.");
            var data = new byte[output.Length];
            Marshal.Copy(output.Address, data, 0, output.Length);
            return data;
        }
        finally
        {
            if (output.Address != IntPtr.Zero)
            {
                if (!encrypt)
                {
                    var zeros = new byte[4096];
                    for (var offset = 0; offset < output.Length; offset += zeros.Length)
                        Marshal.Copy(zeros, 0, IntPtr.Add(output.Address, offset), Math.Min(zeros.Length, output.Length - offset));
                }
                _ = LocalFree(output.Address);
            }
            pin.Free();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        internal int Length;
        internal IntPtr Address;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob dataIn, string? description, IntPtr optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, IntPtr optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
