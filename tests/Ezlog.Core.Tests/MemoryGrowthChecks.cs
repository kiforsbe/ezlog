using Ezlog.Core;

internal static class MemoryGrowthChecks
{
    internal static void Run()
    {
        var time = new DateTimeOffset(2026, 12, 10, 10, 20, 0, TimeSpan.Zero);
        var report = new EventRecord("Application", "Windows Error Reporting", 1001, 0, 1, time,
            new Dictionary<string, string> { ["EventName"] = "RADAR_PRE_LEAK_64", ["P1"] = "Example.exe" });
        var creation = time.AddHours(-2);
        var samples = new[] { Pressure(2, 20, "100000000"), Pressure(3, 10, "200000000"), Pressure(4, 1, "300000000") };
        var range = new DateRange(time.AddDays(-1), time.AddSeconds(1));
        if (!Analyze(samples).Any(item => item.Basis == CauseBasis.Recurring &&
                item.Title == "Committed memory kept increasing" && item.ContextKeys.Count == 3))
            throw new InvalidOperationException("Three rising readings from the same process instance can support a leak report.");

        samples[2] = Pressure(4, 1, "300000000", creation.AddMinutes(2));
        if (Analyze(samples).Any(item => item.Basis == CauseBasis.Recurring))
            throw new InvalidOperationException("A reused PID cannot corroborate memory growth across process instances.");

        EventRecord Pressure(long id, int minutes, string commit, DateTimeOffset? started = null) =>
            new("System", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, 0, id, time.AddMinutes(-minutes),
                new Dictionary<string, string>
                {
                    ["Process_1_Name"] = "example.exe",
                    ["Process_1_ID"] = "1024",
                    ["Process_1_CreationTime"] = (started ?? creation).ToString("O"),
                    ["Process_1_CommitCharge"] = commit
                });

        IReadOnlyList<CauseFinding> Analyze(EventRecord[] evidence)
        {
            var incidents = IncidentBuilder.Build([report, .. evidence]);
            return IncidentAnalysis.Analyze(incidents, [incidents.Single(item => item.Key == report.Key)], range);
        }
    }
}
