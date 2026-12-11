using Ezlog.Core;

namespace Ezlog.App;

internal static class DemoEvents
{
    public static EventReadResult Build(DateTimeOffset now)
    {
        var records = new List<EventRecord>();
        var newest = now.AddMinutes(-8);
        var photoCrashes = new[]
        {
            newest.AddDays(-5), newest.AddDays(-2).AddMinutes(-25), newest.AddDays(-2),
            newest.AddDays(-1), newest.AddHours(-2), newest.AddMinutes(-25), newest
        };
        foreach (var time in photoCrashes)
            AddCrash(time, "Photo Editor", "PhotoEditor.exe");

        foreach (var day in new[] { 1, 3, 5 })
            AddCrash(newest.AddDays(-day).AddMinutes(-12), "Music Player", "MusicPlayer.exe");

        foreach (var day in new[] { 2, 4 })
            AddCrash(newest.AddDays(-day).AddMinutes(-40), "PDF Reader", "PdfReader.exe");

        foreach (var index in new[] { 0, 2, 6 })
            Add("System", "Display", 4101, photoCrashes[index].AddMinutes(index == 6 ? 1 : -2));

        foreach (var index in new[] { 0, 3 })
            Add("System", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004,
                photoCrashes[index].AddMinutes(-1), ("Process_1_Name", "PhotoEditor.exe"));

        AddDevice(1, -3, "demo-headset", "USB headset");
        AddDevice(2, -44, "demo-headset", "USB headset");
        AddDevice(1, -50, "demo-headset", "USB headset");
        AddDevice(1, -67, "demo-drive", "External drive");
        AddDevice(2, -70, "demo-drive", "External drive");
        AddDevice(1, -84, "demo-drive", "External drive");

        foreach (var seconds in new[] { -30, -40, -50 })
            Add("System", "disk", 153, now.AddSeconds(seconds), ("DiskNumber", "2"),
                ("DeviceGuid", "{7e7b03d9-d61f-4106-afad-33c4baaf54f1}"));

        foreach (var minutes in new[] { -2, -10 })
            Add("Application", "Windows Error Reporting", 1001, now.AddMinutes(minutes),
                ("ReportId", "a75353c5-9382-46ac-b6d2-8a3cd091e380"), ("EventName", "LiveKernelEvent"), ("P1", "193"));

        const string wlan = "Microsoft-Windows-WLAN-AutoConfig";
        const string adapter = "{a721808b-11c6-464a-9b46-c5a4cac74444}";
        Add(wlan + "/Operational", wlan, 8003, now.AddMinutes(-20),
            ("InterfaceGuid", adapter), ("InterfaceDescription", "Wi-Fi"));
        Add(wlan + "/Operational", wlan, 8001, now.AddMinutes(-19),
            ("InterfaceGuid", adapter), ("InterfaceDescription", "Wi-Fi"));
        Add("System", "Microsoft-Windows-WindowsUpdateClient", 19, newest.AddDays(-2).AddHours(-1),
            ("updateTitle", "Example update (KB0000001)"));

        var coverage = records.Select(record => record.Channel)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(channel => new SourceCoverage(channel, now.AddDays(-28), null))
            .ToArray();
        return new EventReadResult(records, coverage);

        void AddCrash(DateTimeOffset time, string app, string executable)
        {
            var report = new Guid(records.Count + 1, 42, 17, new byte[8]).ToString();
            Add("Application", "Application Error", 1000, time, ("AppName", app),
                ("AppPath", @"C:\Demo\" + executable), ("AppVersion", "1.5.0"),
                ("ExceptionCode", "c0000005"), ("ModuleName", "render.dll"), ("IntegratorReportId", report));
            Add("Application", "Windows Error Reporting", 1001, time.AddSeconds(3),
                ("ReportId", report), ("EventName", "APPCRASH"));
        }

        void AddDevice(int id, int minutes, string key, string name) =>
            Add("ezlog/Device", "Ezlog.USB", id, now.AddMinutes(minutes),
                ("DeviceKey", key), ("DeviceName", name));

        void Add(string channel, string provider, int id, DateTimeOffset time,
            params (string Key, string Value)[] fields) =>
            records.Add(new EventRecord(channel, provider, id, 0, records.Count + 1,
                time.ToUniversalTime(), fields.ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase),
                "Example event for demonstration."));
    }
}
