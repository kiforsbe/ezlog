using System.Security;
using System.Text.Json;
using Ezlog.Core;
using Microsoft.Win32;

namespace Ezlog.Windows;

public sealed record AnalysisConnection(DiagnosticConnectionKind Kind, string AccountId, DiagnosticModel Model,
    string? Effort = null);

public sealed record AnalysisPreferences(AnalysisConnection? Connection, int AcceptedSharingPolicy);

public sealed class DiagnosticAnalysisPreferences(string registryPath)
{
    public AnalysisPreferences? Load()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(registryPath);
            if (key?.GetValue("Preferences") is string { Length: > 0 and <= 8192 } json)
            {
                var saved = JsonSerializer.Deserialize<AnalysisPreferences>(json);
                var connection = saved?.Connection;
                return connection is
                    { AccountId.Length: > 0 and <= 256, Model.Id.Length: > 0 and <= 200, Model.DisplayName.Length: > 0 and <= 256 }
                    && Enum.IsDefined(connection.Kind) && connection.Model.Efforts is not null
                    && connection.Model.Efforts.All(effort => effort is { Length: > 0 and <= 12 }) ? saved : null;
            }

            if (key?.GetValue("Account") is string { Length: > 0 and <= 256 } account &&
                key.GetValue("Model") is string { Length: > 0 and <= 256 } model &&
                key.GetValue("ModelName") is string { Length: > 0 and <= 256 } label)
            {
                var legacy = new AnalysisConnection(DiagnosticConnectionKind.ChatGptPlan, account,
                    new DiagnosticModel(model, label));
                return new(legacy, key.GetValue("SharingPolicy") is int accepted ? accepted : 0);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException or JsonException)
        {
        }

        return null;
    }

    public bool Save(AnalysisPreferences preferences)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(registryPath);
            key.SetValue("Preferences", JsonSerializer.Serialize(preferences));
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }
}
