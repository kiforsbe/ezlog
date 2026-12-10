using Ezlog.App;
using Ezlog.Core;

internal static class DemoChecks
{
    public static void Run()
    {
        var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
        var read = DemoEvents.Build(now);
        var incidents = IncidentBuilder.Build(read.Records);
        var range = new DateRange(now.AddDays(-7), now);
        var crashes = incidents.Where(i => i.Kind == "App crash").ToArray();
        var photos = crashes.Where(i => i.EntityName == "Photo Editor").ToArray();
        if (crashes.Length != 12 || photos.Length != 7 || photos.Any(i => i.Records.Count != 2))
            throw new InvalidOperationException("The demo must contain 12 crash incidents and 7 matched Photo Editor reports.");

        var report = IncidentStatistics.Build(incidents, range, Categories.Apps,
            photos[0].EntityKey, TimeZoneInfo.Utc);
        if (report.Count != 7 || report.AffectedDays != 4 ||
            !report.IncidentKeys.ToHashSet().SetEquals(photos.Select(photo => photo.Key)))
            throw new InvalidOperationException("The demo grouped view must open the same seven crashes in Timeline.");

        if (report.Nearby.Single(item => item.Kind == "Graphics driver recovery").Count != 3 ||
            report.Nearby.Single(item => item.Kind == "Low virtual memory").Count != 2)
            throw new InvalidOperationException("The demo must match the planned three display and two memory coincidences.");

        if (!incidents.Any(i => i.Kind == "USB connected" && i.EntityName == "USB headset"))
            throw new InvalidOperationException("The demo must show a native-shaped USB observation.");
    }
}
