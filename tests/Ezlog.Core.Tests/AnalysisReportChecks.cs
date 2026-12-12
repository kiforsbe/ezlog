using Ezlog.App;
using Ezlog.Core;

internal static class AnalysisReportChecks
{
    internal static void Run()
    {
        var now = DateTimeOffset.UnixEpoch.AddDays(1);
        var range = new DateRange(now.AddMinutes(-1), now.AddMinutes(1));
        var bundle = DiagnosticBundle.Create([], [], [], range, range, [], [], null, now);
        var report = AnalysisReport.Create(new DiagnosticModel("fixture", "Fixture"), bundle, new HashSet<string>(),
            new DiagnosticAnalysisResult("## Diagnosis\n### Immediate reason\nWindows retried the operation.\n## Next steps", []));

        if (!report.Sections.Select(section => (section.HeadingLevel, section.Heading))
                .SequenceEqual([(2, "Diagnosis"), (3, "Immediate reason"), (2, "Next steps")]) ||
            !report.ToHtml().Contains("<h2>Diagnosis</h2>", StringComparison.Ordinal))
            throw new InvalidOperationException("The section hierarchy must survive in the HTML report.");
    }
}
