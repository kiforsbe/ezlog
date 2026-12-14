using System.Security.Cryptography;
using System.Text;

namespace Ezlog.Core;

public sealed record HostedWorkload(string Kind, string? Name, string? Identity, string Evidence, Guid? ComAppId = null);

public static class ProcessHost
{
    public static string? DisplayName(string? executable) => executable?.ToLowerInvariant() switch
    {
        "dllhost.exe" => "COM Surrogate",
        "rundll32.exe" => "Windows DLL launcher",
        "regsvr32.exe" => "Windows DLL registration",
        "py.exe" or "pyw.exe" => "Python launcher",
        "python.exe" or "pythonw.exe" => "Python",
        "pwsh.exe" or "powershell.exe" => "PowerShell",
        "node.exe" or "node_repl.exe" => "Node.js",
        "dotnet.exe" => ".NET host",
        "wscript.exe" or "cscript.exe" => "Windows Script Host",
        "java.exe" or "javaw.exe" => "Java",
        "svchost.exe" => "Windows Service Host",
        "cmd.exe" => "Command Prompt",
        "mshta.exe" => "HTML Application Host",
        "taskhostw.exe" or "taskhost.exe" => "Windows Task Host",
        _ => null
    };

    public static HostedWorkload? Resolve(string executable, IReadOnlyList<string> arguments, string evidence)
    {
        var host = executable.ToLowerInvariant();
        if (arguments.Count == 0)
            return null;

        var first = arguments[0];
        return host switch
        {
            "dllhost.exe" when first.StartsWith("/processid:", StringComparison.OrdinalIgnoreCase) &&
                Guid.TryParseExact(first[11..], "B", out var appId) =>
                new("COM application", null, $"com:{appId:N}", evidence, appId),
            "rundll32.exe" when first.LastIndexOf(',') is > 0 and var comma =>
                File("DLL", first[..comma], [".dll", ".cpl"]),
            "regsvr32.exe" => File("DLL", arguments.FirstOrDefault(arg => !arg.StartsWith('/')), [".dll", ".ocx"]),
            "wscript.exe" or "cscript.exe" => File("Script", arguments.FirstOrDefault(arg => !arg.StartsWith("//")),
                [".vbs", ".vbe", ".js", ".jse", ".wsf"]),
            "mshta.exe" => File("HTML application", first, [".hta"]),
            "svchost.exe" when OptionValue(arguments, "-s") is { } service && IsIdentifier(service) =>
                Named("Windows service", service, service),
            "svchost.exe" when OptionValue(arguments, "-k") is { } group && IsIdentifier(group) =>
                Named("Windows service group", group, group),
            "pwsh.exe" or "powershell.exe" => PowerShell(),
            "py.exe" or "pyw.exe" or "python.exe" or "pythonw.exe" => Runtime(python: true, node: false),
            "node.exe" or "node_repl.exe" => Runtime(python: false, node: true),
            "dotnet.exe" => Runtime(python: false, node: false),
            "java.exe" or "javaw.exe" => Java(),
            "cmd.exe" => CommandScript(),
            _ => null
        };

        HostedWorkload? Runtime(bool python, bool node)
        {
            var start = !python && !node && first == "exec" ? 1 : 0;
            string[] extensions = python ? [".py", ".pyw", ".pyz"] : node ? [".js", ".mjs", ".cjs", ".ts"] : [".dll"];
            for (var index = start; index < arguments.Count; index++)
            {
                var arg = arguments[index];
                if (arg == "--")
                    return File("Entry point", arguments.ElementAtOrDefault(index + 1), extensions);
                if (python && arg == "-m" && arguments.ElementAtOrDefault(index + 1) is { } module && IsIdentifier(module))
                    return Named("Python module", module, module);
                if ((python && arg == "-c") || (node && (arg is "-e" or "--eval" or "-p" or "--print" ||
                    arg.StartsWith("--eval=", StringComparison.Ordinal) || arg.StartsWith("--print=", StringComparison.Ordinal))))
                    return new("Inline code", null, null, evidence + " The command runs inline code.", null);
                if (!arg.StartsWith('-'))
                {
                    var entry = File(python || node ? "Script" : ".NET assembly", arg, extensions);
                    if (entry is not null && (python || node) && IsScriptRunner(arg) &&
                        File("Hosted script", arguments.ElementAtOrDefault(index + 1), extensions) is { } hosted)
                        return hosted;
                    return entry;
                }
                if ((python && arg is "-W" or "-X") || (node && arg is "-r" or "--require" or "--import" or "--loader") ||
                    (!python && !node && arg is "--depsfile" or "--runtimeconfig" or "--roll-forward" or "--fx-version"))
                {
                    index++;
                    continue;
                }
                if (python && (arg is "-u" or "-B" or "-O" or "-OO" or "-E" or "-I" or "-s" or "-S" or "-q" ||
                    ((host is "py.exe" or "pyw.exe") && arg.Length > 1 && char.IsAsciiDigit(arg[1]) &&
                        arg[1..].All(c => char.IsAsciiDigit(c) || c == '.'))))
                    continue;
                if (node && arg is "--inspect" or "--inspect-brk" or "--no-warnings")
                    continue;
                return null;
            }
            return null;
        }

        HostedWorkload? PowerShell()
        {
            for (var index = 0; index < arguments.Count; index++)
            {
                switch (arguments[index].ToLowerInvariant())
                {
                    case "-file": case "-f":
                        return File("PowerShell script", arguments.ElementAtOrDefault(index + 1), [".ps1"]);
                    case "-command": case "-c": case "-encodedcommand": case "-enc":
                        return new("Inline code", null, null, evidence + " The command runs inline PowerShell code.");
                    case "-executionpolicy": case "-ep": case "-windowstyle": case "-workingdirectory":
                        index++;
                        break;
                    case "-noprofile": case "-nologo": case "-noninteractive": case "-noexit":
                        break;
                    default:
                        return null;
                }
            }
            return null;
        }

        HostedWorkload? CommandScript()
        {
            var remainder = arguments.SkipWhile(arg => arg.ToLowerInvariant() is "/d" or "/s" or "/q" or "/a" or "/u").ToArray();
            if (remainder.Length < 2 || remainder[0].ToLowerInvariant() is not ("/c" or "/k") ||
                remainder.Skip(1).Any(arg => arg.IndexOfAny(['&', '|', '<', '>', '^', '%', '!', '\r', '\n']) >= 0))
                return null;
            return File("Batch script", remainder[1], [".cmd", ".bat"]);
        }

        HostedWorkload? Java()
        {
            for (var index = 0; index < arguments.Count; index++)
            {
                var arg = arguments[index];
                if (arg == "-jar")
                    return File("Java archive", arguments.ElementAtOrDefault(index + 1), [".jar"]);
                if (arg is "-cp" or "-classpath" or "--class-path")
                    index++;
                else if (!arg.StartsWith("-D", StringComparison.Ordinal) && !arg.StartsWith("-X", StringComparison.Ordinal))
                    return null;
            }
            return null;
        }

        HostedWorkload? File(string kind, string? value, string[] extensions)
        {
            if (value is null || value.StartsWith('-') || value.Contains('=') ||
                value.Contains("://", StringComparison.Ordinal) || value.StartsWith(@"\\", StringComparison.Ordinal))
                return null;
            var name = value.Split('\\', '/')[^1];
            if (name.Length is 0 or > 100 || !extensions.Any(extension => name.EndsWith(extension, StringComparison.OrdinalIgnoreCase)) ||
                name.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ||
                    c is '"' or '%' or '=' or '!' or ':' or '?' or '*' or '<' or '>' or '|' or '&'))
                return null;
            return Named(kind, name, value);
        }

        HostedWorkload Named(string kind, string name, string identity) => new(kind, name,
            "hosted:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{host}|{kind}|{identity.ToUpperInvariant()}"))),
            evidence);
    }

    private static bool IsIdentifier(string value) =>
        value.Length is > 0 and <= 100 && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-');

    private static bool IsScriptRunner(string value)
    {
        var name = value.Split('\\', '/')[^1];
        var extension = name.LastIndexOf('.');
        return extension > 0 && name[..extension].ToLowerInvariant() is
            "runner" or "launcher" or "bootstrap" or "script_runner" or "script-runner" or "plugin_runner" or "plugin-runner";
    }

    private static string? OptionValue(IReadOnlyList<string> arguments, string option)
    {
        for (var index = 0; index < arguments.Count - 1; index++)
            if (string.Equals(arguments[index], option, StringComparison.OrdinalIgnoreCase))
                return arguments[index + 1];
        return null;
    }
}
