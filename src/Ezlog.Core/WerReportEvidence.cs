namespace Ezlog.Core;

public sealed record WerReportEvidence(Guid ReportId, string EventName, DateTimeOffset Created, string? Application,
    bool HasDumpAttachment);
