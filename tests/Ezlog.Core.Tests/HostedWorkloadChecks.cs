using Ezlog.Core;

internal static class HostedWorkloadChecks
{
    public static void Run()
    {
        const string evidence = "Matched process creation.";
        var python = ProcessHost.Resolve("py.exe", ["-3.13", @"C:\Example\daily report.py", "--option", "private.py"], evidence);
        var dll = ProcessHost.Resolve("rundll32.exe", [@"C:\Example\Preview.dll,Preview"], evidence);
        var surrogate = ProcessHost.Resolve("dllhost.exe", ["/Processid:{12345678-9abc-4def-a123-123456789abc}"], evidence);
        var runner = ProcessHost.Resolve("node.exe", ["runner.js", "worker.js", "private.js"], evidence);
        if (python?.Name != "daily report.py" || dll?.Name != "Preview.dll" || surrogate?.ComAppId is null ||
            runner?.Name != "worker.js" ||
            ProcessHost.Resolve("py.exe", ["-m", "reports.worker", "private.py"], evidence)?.Name != "reports.worker" ||
            ProcessHost.Resolve("py.exe", ["-c", "use('private.py')"], evidence)?.Name is not null ||
            ProcessHost.Resolve("node.exe", ["--unknown", "private.js"], evidence) is not null ||
            ProcessHost.Resolve("java.exe", ["ReportRunner", "-jar", "private.jar"], evidence) is not null)
            throw new InvalidOperationException("The launch parser must use the runtime's entry point and ignore opaque arguments.");

        var hang = new EventRecord("Application", "Application Hang", 1002, 0, 1, DateTimeOffset.UnixEpoch,
            new Dictionary<string, string> { ["AppName"] = "py.exe", ["ExeFileName"] = @"C:\Python\py.exe" });
        var incident = IncidentBuilder.Build([hang]).Single();
        var refreshed = IncidentBuilder.RefreshDiagnosticEvidence([incident], [incident],
            [hang with { HostedWorkload = python }]).Selected.Single();
        if (incident.Title != "Python launcher stopped responding" ||
            refreshed.Title != "daily report.py stopped responding · Python launcher" ||
            !refreshed.Description.Contains("Host executable: py.exe", StringComparison.Ordinal) ||
            refreshed.Description.Contains("private.py", StringComparison.Ordinal) ||
            refreshed.Key != incident.Key)
            throw new InvalidOperationException("The headline must identify the workload and the details must preserve the evidence source and host.");
    }
}
