namespace Ezlog.Core;

public sealed record ServicingEvidence(DateTimeOffset Timestamp, string Session, string ErrorCode, string? Component)
{
    public IReadOnlyList<string> Excerpts { get; init; } = [];
}
