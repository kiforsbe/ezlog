using System.Text.RegularExpressions;

namespace Ezlog.Core;

public static partial class PackageLabels
{
    public static string? StorePackageName(string? updateTitle) => updateTitle is not null &&
        StoreTitle().Match(updateTitle) is { Success: true } match ? match.Groups[1].Value : null;

    internal static string? FriendlyName(string? identity, string? installedName)
    {
        if (identity is null)
            return null;

        var runtime = AppRuntime().Match(identity);
        if (runtime.Success)
        {
            var version = runtime.Groups[1].Value;
            return $"Windows App Runtime {version}";
        }

        if (!string.IsNullOrWhiteSpace(installedName) &&
            !installedName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) &&
            !installedName.Equals(identity, StringComparison.OrdinalIgnoreCase))
            return installedName.Trim();

        return identity.ToUpperInvariant() switch
        {
            "MICROSOFT.DESKTOPAPPINSTALLER" => "App Installer",
            "MICROSOFT.WINDOWSSTORE" => "Microsoft Store",
            "OPENAI.CODEX" => "Codex",
            _ when CodexRuntime().IsMatch(identity) => "Codex Runtime",
            _ => identity
        };
    }

    [GeneratedRegex(@"\A9[A-Z0-9]{11}-([A-Z0-9][A-Z0-9.-]{2,49})\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex StoreTitle();

    [GeneratedRegex(@"\AMicrosoft\.WindowsAppRuntime\.(?:CBS\.)?(\d+(?:\.\d+)?)\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex AppRuntime();

    [GeneratedRegex(@"\AOpenAI\.CodexPrimaryRuntime\.v\d[\d-]*\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex CodexRuntime();
}
