using Ezlog.Core;

namespace Ezlog.Windows;

internal sealed class WindowsSystemEvidence(bool live = false)
{
    private readonly WindowsGraphicsEvidence graphics = new(live);
    private readonly WindowsServicingEvidence servicing = new();
    private readonly WindowsWerEvidence wer = new();
    private readonly WindowsHostedWorkload hosted = new();
    private readonly WindowsSleepCapabilities sleep = WindowsSleepCapabilities.Capture();
    private readonly WindowsStorageEvidence storage = new();
    private readonly WindowsPackageLabels packages = new();

    internal EventRecord Enrich(EventRecord record, CancellationToken cancellationToken)
    {
        record = wer.Enrich(record, cancellationToken);
        record = hosted.Enrich(record, cancellationToken);
        record = servicing.Enrich(record, cancellationToken);
        record = graphics.Enrich(record, cancellationToken);
        record = sleep.Enrich(record);
        record = packages.Enrich(record);
        return storage.Enrich(record, cancellationToken);
    }
}
