namespace Ezlog.Windows.Tests;

internal static class ServicingChecks
{
    internal static void Run()
    {
        var timestamp = new DateTimeOffset(2026, 12, 10, 20, 04, 07, TimeSpan.Zero);
        const string failure = "2026-12-10 20:04:06, Error CBS Session: 31295704_1511713665 failed to perform store corruption detect and repair operation. [HRESULT = 0x800f0915 - CBS_E_REPAIR_CONTENT_MISSING]";
        const string component = "2026-12-10 20:04:05, Error CBS Session: 31295704_1511713665 Package: Package_for_KB123456~31bf3856ad364e35~amd64~~10.0.1.0 [HRESULT = 0x800f0915]";
        var match = WindowsServicingEvidence.Find([failure, component], timestamp, "0x800F0915", TimeZoneInfo.Utc);
        if (match?.Session != "31295704_1511713665" || match.Component?.StartsWith("Package_for_KB123456") != true)
            throw new InvalidOperationException("Use one same-time CBS failure and corroborating package from that session.");

        var competing = failure.Replace("31295704_1511713665", "31295704_1511713666", StringComparison.Ordinal);
        if (WindowsServicingEvidence.Find([failure, competing], timestamp, "0x800F0915", TimeZoneInfo.Utc) is not null)
            throw new InvalidOperationException("Do not identify a session if two closely timed sessions returned the same error.");
        if (WindowsServicingEvidence.Find([failure], timestamp.AddMinutes(2), "0x800F0915", TimeZoneInfo.Utc) is not null ||
            WindowsServicingEvidence.Find([failure], timestamp, "0x800F081F", TimeZoneInfo.Utc) is not null)
            throw new InvalidOperationException("An earlier failure or different HRESULT is not companion evidence.");
    }

    internal static void CheckGraphicsDebuggerOutput()
    {
        const string output = "BUGCHECK_CODE:  141\nPROCESS_NAME:  SampleApp.exe\nIMAGE_NAME:  nvlddmkm.sys\n";
        var result = WindowsGraphicsDump.Parse(output, "141");
        if (result?.Image != "nvlddmkm.sys" || result?.Process != "SampleApp.exe")
            throw new InvalidOperationException("An exact kernel diagnostic code allows the debugger's image and process context.");
        if (WindowsGraphicsDump.Parse(output, "193") is not null ||
            WindowsGraphicsDump.Parse(output.Replace("nvlddmkm.sys", @"C:\temp\file.sys"), "141")?.Image is not null)
            throw new InvalidOperationException("A mismatched code or untrusted image path cannot supply a diagnostic lead.");
    }
}
