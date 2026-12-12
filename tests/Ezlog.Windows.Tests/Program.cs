using Ezlog.Core;
using Ezlog.Windows;
using Ezlog.Windows.Tests;
using Microsoft.Win32;

ServicingChecks.Run();
ServicingChecks.CheckGraphicsDebuggerOutput();
ChatGptConnectionChecks.Run();
CheckDiagnosticPreferences();

static void CheckDiagnosticPreferences()
{
    var path = $@"Software\ezlog\Test-{Guid.NewGuid():N}";
    try
    {
        using (var key = Registry.CurrentUser.CreateSubKey(path))
        {
            key.SetValue("Account", "test-account");
            key.SetValue("Model", "gpt-5.5");
            key.SetValue("ModelName", "GPT-5.5");
            key.SetValue("SharingPolicy", 1);
        }
        var storage = new DiagnosticAnalysisPreferences(path);
        var legacy = storage.Load();
        Equal("gpt-5.5", legacy?.Connection?.Model.Id, "Read the previously saved ChatGPT model");
        Equal(1, legacy?.AcceptedSharingPolicy, "Read legacy sharing approval");

        var model = new DiagnosticModel("gpt-6.2-sol", "GPT-6.2 Sol") { Efforts = ["low", "max"] };
        var selected = new AnalysisConnection(DiagnosticConnectionKind.OpenAiApiKey, "test-session", model, "max");
        Equal(true, storage.Save(new(selected, 0)), "Save API model and effort");
        var restored = new DiagnosticAnalysisPreferences(path).Load()?.Connection;
        Equal(DiagnosticConnectionKind.OpenAiApiKey, restored?.Kind, "Restore API provider across launches");
        Equal(model.Id, restored?.Model.Id, "Restore the selected API model across launches");
        Equal("max", restored?.Effort, "Restore the selected effort across launches");
        Equal("low,max", string.Join(",", restored?.Model.Efforts ?? []), "Restore the saved model's advertised choices");
        Equal(true, storage.Save(new(null, 0)), "Clear the saved model");
        Equal(null, storage.Load()?.Connection, "Clearing a new setting does not resurrect legacy preferences");
    }
    finally
    {
        Registry.CurrentUser.DeleteSubKey(path, throwOnMissingSubKey: false);
    }
}

var usb = new UsbInterfaceState();
var officeHeadset = new UsbDeviceIdentity("container-a", "USB headset", true);
var secondHeadset = new UsbDeviceIdentity("container-b", "USB headset", true);
var expiredDevice = new UsbDeviceIdentity("link-only", "Unknown USB device", false);

usb.Seed("one", officeHeadset);
Equal(null, usb.Apply("one", true, officeHeadset), "Existing interface is not a new arrival");
Equal(null, usb.Apply("two", true, officeHeadset), "Additional composite interface is not a new device");
Equal(secondHeadset, usb.Apply("three", true, secondHeadset), "Separate physical device has its own identity");
Equal(null, usb.Apply("one", false, expiredDevice), "Partial composite removal is not a device departure");
Equal(officeHeadset, usb.Apply("two", false, expiredDevice), "Final removal retains the cached name");
Equal(officeHeadset, usb.Apply("two", true, officeHeadset), "Reconnect counts again");
Equal(expiredDevice, usb.Apply("other", false, expiredDevice), "Unknown removal is still an observation");

const string payload = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <TimeCreated SystemTime="2026-12-09T14:32:00.1234567Z"/>
        <Level>2</Level>
      </System>
      <EventData>
        <Data Name="AppName">Photo Editor.exe</Data>
        <Data>second positional field</Data>
      </EventData>
      <UserData><Trace xmlns="urn:example"><Status>failed</Status></Trace></UserData>
    </Event>
    """;
var fields = WindowsEventProjection.Decode(payload);
Equal("Photo Editor.exe", fields.Fields["AppName"], "Named payload");
Equal("second positional field", fields.Fields["param2"], "Positional payload retains its ordinal");
Equal("failed", fields.Fields["Status"], "UserData payload");
Equal("2", fields.Fields["WindowsLevel"], "Evidence retains the raw Windows level");
Equal(DateTimeOffset.Parse("2026-12-09T14:32:00.1234567Z"), fields.Timestamp, "Native timestamp preserves UTC ticks");

var productCode = new Guid("12345678-9abc-4def-8123-456789abcdef");
var productBytes = Convert.ToHexString(System.Text.Encoding.ASCII.GetBytes(productCode.ToString("B")));
var msiXml = $"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="MsiInstaller"/><EventID Qualifiers="0">1033</EventID>
        <Version>0</Version><Execution ProcessID="4242"/><Channel>Application</Channel>
      </System>
      <EventData><Data>Example App</Data><Binary>{productBytes}0000</Binary></EventData>
    </Event>
    """;
var msi = WindowsEventProjection.Decode(msiXml);
Equal(productCode.ToString("D"), msi.Fields["MsiProductCode"], "MSI product identity from a valid classic prefix");
Equal("4242", msi.Fields["ExecutionProcessId"], "MSI process identity");
var unrelated = WindowsEventProjection.Decode(msiXml.Replace("MsiInstaller", "Other installer", StringComparison.Ordinal));
Equal(false, unrelated.Fields.ContainsKey("MsiProductCode"), "An unrelated event must not get an MSI identity");

var runtimeXml = $"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name=".NET Runtime"/><EventID>1026</EventID>
        <Version>0</Version><Execution ProcessID="4243"/><Channel>Application</Channel>
        <Correlation ActivityID="{productCode:B}"/>
      </System>
      <EventData><Data Name="SystemActivityId">other</Data><Data Name="ExecutionProcessId">999</Data></EventData>
    </Event>
    """;
var runtimeFields = WindowsEventProjection.Decode(runtimeXml).Fields;
Equal("4243", runtimeFields["ExecutionProcessId"], "Runtime process is the Windows writer, not a payload field");
Equal(productCode.ToString("D"), runtimeFields["SystemActivityId"], "Correlation activity must come from the System element");

var source = new WindowsEventSource();
var end = DateTimeOffset.UtcNow;
var range = new DateRange(end.AddDays(-7), end);
var page = await source.ReadAsync(range, CancellationToken.None);
if (!page.Coverage.Any(source => source.Channel == "Application" && source.Limitation?.Contains("could not", StringComparison.OrdinalIgnoreCase) != true))
    throw new InvalidOperationException("Application log was not queryable.");
if (page.Records.Any(record => !range.Contains(record.Timestamp)))
    throw new InvalidOperationException("History contains a timestamp outside the requested range.");
if (!page.Records.SequenceEqual(page.Records.OrderByDescending(record => record.Timestamp)))
    throw new InvalidOperationException("History is not ordered newest first.");
Console.WriteLine($"History smoke read {page.Records.Count} records across {page.Coverage.Count} source statuses.");
Console.WriteLine($"WER matched {page.Records.Count(record => record.WerEvidence is not null)} event records to accessible report metadata. " +
    $"CBS matched {page.Records.Count(record => record.ServicingEvidence is not null)} servicing records.");
var incidents = IncidentBuilder.Build(page.Records);
DiagnosticExportChecks.VerifyOriginalWindowsRecord(incidents, page.Coverage, range);
var appx = incidents.Where(incident => incident.Kind == "App package deployment failed").ToArray();
Console.WriteLine($"App package history found {appx.Length} failures, including {appx.Count(incident => incident.Records.Count > 1)} paired records.");
var appxFindings = IncidentAnalysis.Analyze(appx, appx, range);
Console.WriteLine($"App package evidence named blocking apps in {appxFindings.SelectMany(item => item.Details)
    .Where(detail => detail.Label is "App Windows asked to close" or "Apps Windows asked to close")
    .Sum(detail => detail.AffectedCount)} app references across deployment failures.");
var graphicsIncidents = incidents.Where(incident => incident.Category == Categories.Display).ToArray();
var linkedGraphicsReports = graphicsIncidents.Where(incident => IncidentAnalysis.GraphicsEvidenceFor(incident) is not null).ToArray();
var graphicsFindings = IncidentAnalysis.Analyze(graphicsIncidents, linkedGraphicsReports, range);
Equal(false, linkedGraphicsReports.Any(incident => IncidentAnalysis.GraphicsEvidenceFor(incident)!.CaptureHint > incident.Timestamp),
    "Graphics capture hints are no later than their report records");
Console.WriteLine($"Graphics history resolved {linkedGraphicsReports.Length} capture-time hints. " +
    $"{graphicsFindings.Where(item => item.Basis == CauseBasis.Corroborated).Sum(item => item.AffectedCount)} report matches have corroborating evidence.");
var deploymentSample = appx.FirstOrDefault(incident => incident.Records.Any(record =>
    record.Id == 401 && record.Fields.TryGetValue("SystemActivityId", out var value) && Guid.TryParse(value, out _)));
var inspectionSelection = new[] { deploymentSample, linkedGraphicsReports.FirstOrDefault() }.OfType<Incident>().ToArray();
if (inspectionSelection.Length == 0)
    inspectionSelection = incidents.Where(incident => incident.Records.Count > 0).Take(1).ToArray();
if (inspectionSelection.Length > 0)
{
    var inspection = await WindowsDiagnosticInspection.CollectAsync(inspectionSelection, CancellationToken.None);
    Equal(true, inspection.Inspections.Any(item => item.Title == "Surrounding Windows events"),
        "Automatic diagnosis reads retained Windows history near selected events");
    if (deploymentSample is not null)
    {
        var anchor = deploymentSample.Records.First(record => record.Id == 401);
        var activity = Guid.Parse(anchor.Fields["SystemActivityId"]);
        var deployment = inspection.Inspections.Single(item => item.Title == "App package deployment history");
        Equal(true, deployment.Records.Any(record => record.Key == anchor.Key),
            "Automatic deployment diagnosis rereads the originating activity");
        Equal(true, deployment.Records.Where(record => record.Id != 400).All(record =>
            Guid.TryParse(record.Fields.GetValueOrDefault("SystemActivityId"), out var linked) && linked == activity),
            "Deployment activity evidence uses the exact Windows activity ID");
        Equal(false, deployment.Result.Contains("could not", StringComparison.OrdinalIgnoreCase),
            "Exact activity and possible recovery are both valid queries");
        var selectedBeforeInspection = deploymentSample with { Records = [anchor] };
        var (refreshed, diagnosticHistory) = IncidentBuilder.RefreshDiagnosticEvidence([selectedBeforeInspection],
            [selectedBeforeInspection], inspection.Records);
        Equal(selectedBeforeInspection.Key, refreshed.Single().Key,
            "The local diagnosis retains the selected Timeline identity");
        if (deploymentSample.Records.Count > 1)
            Equal(true, refreshed.Single().Records.Count > 1, "The selected event absorbs newly retrieved companion evidence");
        var findings = IncidentAnalysis.Analyze(diagnosticHistory, refreshed, range);
        Equal(true, findings.Any(finding => finding.EvidenceRecords?.Any(record => record.Key == anchor.Key) == true),
            "Built-in root causes cite the selected deployment evidence");
        Console.WriteLine($"Automatic deployment inspection linked {deployment.Records.Count} Windows records.");
    }
    if (linkedGraphicsReports.Length > 0)
    {
        var graphics = inspection.Inspections.Single(item => item.Title == "Graphics capture evidence");
        Equal(true, graphics.Result.Contains("original capture times", StringComparison.Ordinal),
            "Graphics inspection distinguishes the original capture from the report time");
        Console.WriteLine($"Automatic graphics inspection linked {graphics.Records.Count} capture-time records.");
    }
}

var graphicsDrivers = await Task.Run(DisplayDriverInventory.Read);
Equal(false, graphicsDrivers.Any(driver => string.IsNullOrWhiteSpace(driver.Device)), "Driver inventory reports named adapters");
Console.WriteLine($"Current graphics inventory read {graphicsDrivers.Count} adapters.");

using var stopLive = new CancellationTokenSource(TimeSpan.FromSeconds(3));
var interruptions = 0;
source.CoverageChanged += _ => Interlocked.Increment(ref interruptions);
var observation = Task.Run(async () =>
{
    try
    {
        await foreach (var _ in source.ObserveAsync(stopLive.Token))
            stopLive.Token.ThrowIfCancellationRequested();
    }
    catch (OperationCanceledException) when (stopLive.IsCancellationRequested)
    {
    }
});
await source.LiveReady.WaitAsync(stopLive.Token);
await stopLive.CancelAsync();
await observation;
Equal(0, interruptions, "Initial unavailable channels do not count as an interrupted subscription");
Console.WriteLine("Windows Event Log subscriptions started and released on cancellation.");

using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(600));
try
{
    await foreach (var _ in new UsbDeviceObserver().ObserveAsync(stop.Token))
    {
        stop.Token.ThrowIfCancellationRequested();
    }
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    Console.WriteLine("USB subscription registered and released on cancellation.");
}

Console.WriteLine("Windows source checks passed.");

static void Equal<T>(T expected, T actual, string label)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"{label}: expected {expected}, got {actual}");
}
