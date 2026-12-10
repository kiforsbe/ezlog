using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed class WindowsSystemEvidence(bool live = false)
{
    private readonly WindowsGraphicsEvidence graphics = new(live);
    private readonly WindowsServicingEvidence servicing = new();
    private readonly WindowsWerEvidence wer = new();
    private readonly WindowsSleepCapabilities sleep = WindowsSleepCapabilities.Capture();
    private readonly WindowsStorageEvidence storage = new();

    internal EventRecord Enrich(EventRecord record, CancellationToken cancellationToken)
    {
        record = wer.Enrich(record, cancellationToken);
        record = servicing.Enrich(record, cancellationToken);
        record = graphics.Enrich(record, cancellationToken);
        record = sleep.Enrich(record);
        return storage.Enrich(record, cancellationToken);
    }
}
