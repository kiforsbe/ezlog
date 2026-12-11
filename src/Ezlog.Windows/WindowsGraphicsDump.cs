using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed partial class WindowsGraphicsDump
{
    private const int ReadLimit = 4;
    private readonly Dictionary<(string File, string Code), (GraphicsDumpEvidence? Evidence, string? Limitation)> cache = [];

    internal GraphicsReportEvidence Enrich(EventRecord report, GraphicsReportEvidence evidence, CancellationToken token)
    {
        if (GraphicsReportEvidence.ReadAttachmentName(report) is not { } name ||
            !report.Fields.TryGetValue("P1", out var code))
            return evidence;

        if (!cache.TryGetValue((name, code), out var result))
        {
            if (cache.Count == ReadLimit)
                return evidence with
                {
                    Limitation = evidence.Limitation ?? "Local dump analysis reached its per-read limit."
                };
            result = Read(name, code, report.Fields["AttachedFiles"], token);
            cache.Add((name, code), result);
        }

        return evidence with
        {
            Dump = result.Evidence,
            Limitation = string.Join(" ", new[] { evidence.Limitation, result.Limitation }.OfType<string>()) is { Length: > 0 } limits
                ? limits
                : null
        };
    }

    private static (GraphicsDumpEvidence? Evidence, string? Limitation) Read(string file, string code, string attachments, CancellationToken token)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var kits = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (windows.Length == 0 || kits.Length == 0)
            return (null, "Windows debugger locations are unavailable.");

        var debugger = Path.Combine(kits, "Windows Kits", "10", "Debuggers", "x64", "kd.exe");
        if (ResolvePath(windows, file, attachments) is not { } path)
            return (null, "The report did not reference this system's live-dump directory.");

        try
        {
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { }
            if (!File.Exists(debugger))
                return (null, "A local Windows kernel debugger is unavailable.");

            var start = new ProcessStartInfo
            {
                FileName = debugger,
                WorkingDirectory = Path.GetDirectoryName(debugger)!,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var argument in new[] { "-sins", "-y", Environment.SystemDirectory,
                         "-i", Environment.SystemDirectory, "-z", path, "-c", "!analyze -v; q" })
                start.ArgumentList.Add(argument);

            using var debuggerProcess = Process.Start(start);
            if (debuggerProcess is null)
                return (null, "Windows could not start the local kernel debugger.");

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                var output = debuggerProcess.StandardOutput.ReadToEndAsync(timeout.Token);
                var stderr = debuggerProcess.StandardError.ReadToEndAsync(timeout.Token);
                debuggerProcess.WaitForExitAsync(timeout.Token).GetAwaiter().GetResult();
                _ = stderr.GetAwaiter().GetResult();
                var parsed = Parse(output.GetAwaiter().GetResult(), code);
                return parsed is null ? (null, "Local dump analysis did not identify a matching image or process.") : (parsed, null);
            }
            finally
            {
                if (!debuggerProcess.HasExited)
                    debuggerProcess.Kill(entireProcessTree: true);
            }
        }
        catch (UnauthorizedAccessException)
        {
            return (null, "Windows denied access to the graphics dump.");
        }
        catch (Exception error) when (error is IOException or Win32Exception)
        {
            return (null, "The referenced graphics dump could not be opened.");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return (null, "The local debugger reached the graphics analysis time limit.");
        }
    }

    internal static string? ResolvePath(string windows, string file, string attachments)
    {
        if (windows.Length == 0)
            return null;
        var path = Path.Combine(windows, "LiveKernelReports", file.Split('-', 2)[0], file);
        return attachments.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Any(line =>
                line.Trim().Equals(path, StringComparison.OrdinalIgnoreCase) ||
                line.Trim().Equals(@"\\?\" + path, StringComparison.OrdinalIgnoreCase)) ? path : null;
    }

    internal static GraphicsDumpEvidence? Parse(string output, string expectedCode)
    {
        var code = DiagnosticCode().Match(output).Groups[1].Value;
        if (!TryCode(code, out var actual) || !TryCode(expectedCode, out var expected) || actual != expected)
            return null;

        var image = Image().Match(output).Groups[1].Value;
        var process = ProcessName().Match(output).Groups[1].Value;
        return image.Length + process.Length == 0 ? null
            : new(image.Length == 0 ? null : image, process.Length == 0 ? null : process);
    }

    private static bool TryCode(string value, out uint code) => uint.TryParse(
        value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value.AsSpan(2) : value.AsSpan(),
        NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out code);

    [GeneratedRegex(@"^BUGCHECK_CODE:[ \t]*(?:0x)?([0-9a-f]{1,8})[ \t\r]*$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DiagnosticCode();

    [GeneratedRegex(@"^IMAGE_NAME:[ \t]*([a-z0-9_.\-]{1,120}\.(?:sys|dll|exe))[ \t\r]*$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex Image();

    [GeneratedRegex(@"^PROCESS_NAME:[ \t]*([a-z0-9_. \-]{1,120}\.exe)[ \t\r]*$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex ProcessName();
}
