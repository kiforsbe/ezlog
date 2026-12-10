using Ezlog.Core;

internal static class AppDeploymentChecks
{
    public static void Run()
    {
        var current = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
        var runtime = new EventRecord("Application", ".NET Runtime", 1026, 0, 1, current,
            new Dictionary<string, string>
            {
                ["ExecutionProcessId"] = "409",
                ["param1"] = "Application: Editor.exe\n.NET Version: 10.0.1\n" +
                    "Exception Info: System.IO.FileNotFoundException\n   at Test.SecretStackPath()"
            });
        var crash = new EventRecord("Application", "Application Error", 1000, 0, 2, current.AddSeconds(1),
            new Dictionary<string, string>
            {
                ["AppName"] = "EDITOR.EXE", ["ProcessId"] = "0x199", ["ExceptionCode"] = "e0434352"
            });
        var incidents = IncidentBuilder.Build([runtime, crash]);
        Expect(incidents.Count == 1 && incidents[0].Key == crash.Key && incidents[0].Records.Count == 2,
            "The same application and faulting PID attach to one crash");
        var range = new DateRange(current.AddMinutes(-1), current.AddMinutes(2));
        Expect(IncidentAnalysis.Analyze(incidents, incidents, range).Any(item =>
                item.Title.Contains("required file", StringComparison.OrdinalIgnoreCase)),
            "Explain the managed exception");
        Expect(!incidents[0].Description.Contains("SecretStackPath", StringComparison.Ordinal),
            "Avoid putting stack traces in descriptions");
        var competingCrash = crash with { RecordId = 3 };
        Expect(IncidentBuilder.Build([runtime, crash, competingCrash]).Count == 3, "Preserve ambiguous PID matches");
        Expect(IncidentBuilder.Build([runtime, crash with { Generation = "fresh" }]).Count == 2,
            "Never cross a log generation");
        Expect(IncidentBuilder.Build([runtime, crash with
        {
            Fields = new Dictionary<string, string>(crash.Fields) { ["ProcessId"] = "0x200" }
        }]).Count == 2, "Unrelated PIDs stay separate");

        var appx = new EventRecord("Microsoft-Windows-AppXDeploymentServer/Operational",
            "Microsoft-Windows-AppXDeployment-Server", 404, 0, 1, current,
            new Dictionary<string, string>
            {
                ["PackageFullName"] = "Example.Editor_1.7.0.0_x64__publisher",
                ["ErrorCode"] = "0x80073D02",
                ["SystemActivityId"] = "da40594e-2cde-44e1-af9b-cf585e662d66"
            });
        var related = appx with { Id = 401, RecordId = 2, Timestamp = current.AddSeconds(-1) };
        var other = related with
        {
            RecordId = 3,
            Fields = new Dictionary<string, string>(appx.Fields) { ["PackageFullName"] = "Other.App_1.7.0.0_x64__publisher" }
        };
        incidents = IncidentBuilder.Build([appx, related, other]);
        Expect(incidents.Count == 2 && incidents.Single(item => item.Key == appx.Key).Records.Count == 2,
            "Pair only matching AppX activity, package and status");
        Expect(IncidentAnalysis.Analyze(incidents, [incidents.Single(item => item.Key == appx.Key)], range)
            .Any(item => item.Title == "App files were in use"), "Explain the exact package failure");
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
