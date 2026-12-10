using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Ezlog.Core;
using CoreEventRecord = Ezlog.Core.EventRecord;

namespace Ezlog.Windows;

public sealed class WindowsEventSource
{
    private const int HistoryLimit = 6_000;
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ResubscribeDelay = TimeSpan.FromSeconds(8);
    private readonly TaskCompletionSource liveReady = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public event Action<SourceCoverage>? CoverageChanged;
    public Task LiveReady => liveReady.Task;

    public Task<EventReadResult> ReadAsync(DateRange range, CancellationToken cancellationToken)
    {
        if (range.End <= range.Start)
            throw new ArgumentOutOfRangeException(nameof(range), "The end of the range must follow its start.");

        return Task.Run(() => Read(range, cancellationToken), cancellationToken);
    }

    public async IAsyncEnumerable<CoreEventRecord> ObserveAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var buffer = Channel.CreateBounded<CoreEventRecord>(new BoundedChannelOptions(1024)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        var producer = Task.Run(() => MaintainSubscriptionsAsync(buffer.Writer, lifetime.Token));

        try
        {
            var evidence = new WindowsSystemEvidence(live: true);
            await foreach (var record in buffer.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                yield return evidence.Enrich(record, cancellationToken);
        }
        finally
        {
            await lifetime.CancelAsync().ConfigureAwait(false);
            await producer.ConfigureAwait(false);
        }
    }

    private static EventReadResult Read(DateRange range, CancellationToken cancellationToken)
    {
        var records = new List<CoreEventRecord>();
        var statuses = new Dictionary<string, SourceCoverage>(StringComparer.Ordinal);
        var cursors = new List<HistoryCursor>();
        var newest = new PriorityQueue<HistoryCursor, long>();

        try
        {
            foreach (var query in WindowsLogQuery.Catalog)
            {
                cancellationToken.ThrowIfCancellationRequested();
                DateTimeOffset? oldest = null;
                try
                {
                    if (!ChannelEnabled(query.Channel))
                    {
                        statuses[query.Channel] = new(query.Channel, null, "Windows has disabled this channel.");
                        continue;
                    }

                    oldest = GetOldest(query.Channel);
                    statuses[query.Channel] = new(query.Channel, oldest, null);
                    var cursor = new HistoryCursor(query, range);
                    cursors.Add(cursor);
                    if (cursor.Advance(cancellationToken))
                        newest.Enqueue(cursor, -cursor.Current.Timestamp.UtcTicks);
                }
                catch (Exception exception) when (IsReadFailure(exception))
                {
                    statuses[query.Channel] = new(query.Channel, oldest, ExplainReadFailure(exception));
                }
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (newest.TryDequeue(out var cursor, out _))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (seen.Add(cursor.Current.Key))
                    records.Add(cursor.Current);

                try
                {
                    if (cursor.Advance(cancellationToken))
                        newest.Enqueue(cursor, -cursor.Current.Timestamp.UtcTicks);
                }
                catch (Exception exception) when (IsReadFailure(exception))
                {
                    var status = statuses[cursor.Channel];
                    statuses[cursor.Channel] = status with { Limitation = ExplainReadFailure(exception) };
                }

                if (records.Count < HistoryLimit)
                    continue;

                foreach (var pending in newest.UnorderedItems)
                {
                    var status = statuses[pending.Element.Channel];
                    statuses[pending.Element.Channel] = status with
                    {
                        Limitation = $"This range exceeded the {HistoryLimit:N0}-record limit. Narrow the date range to see older records."
                    };
                }
                break;
            }
        }
        finally
        {
            foreach (var cursor in cursors)
                cursor.Dispose();
        }

        var evidence = new WindowsSystemEvidence();
        return new EventReadResult(records.OrderByDescending(record => record.Timestamp)
                .Select(record => evidence.Enrich(record, cancellationToken))
                .ToArray(),
            WindowsLogQuery.Catalog.Select(query => statuses[query.Channel]).ToArray());
    }

    private async Task MaintainSubscriptionsAsync(ChannelWriter<CoreEventRecord> output, CancellationToken cancellationToken)
    {
        var watchers = new Dictionary<string, EventLogWatcher>(StringComparer.Ordinal);
        var faults = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        var publishedFaults = new Dictionary<string, string>(StringComparer.Ordinal);
        var knownLiveChannels = new HashSet<string>(StringComparer.Ordinal);

        try
        {
            while (true)
            {
                foreach (var query in WindowsLogQuery.Catalog)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (faults.TryRemove(query.Channel, out var fault))
                    {
                        if (watchers.Remove(query.Channel, out var oldWatcher))
                            oldWatcher.Dispose();
                        PublishFault(query.Channel, fault);
                    }

                    if (watchers.ContainsKey(query.Channel))
                        continue;

                    EventLogWatcher? watcher = null;
                    try
                    {
                        if (!ChannelEnabled(query.Channel))
                        {
                            PublishFault(query.Channel, "Live updates are unavailable because Windows has disabled this channel.");
                            continue;
                        }

                        watcher = new EventLogWatcher(query.Create(null));
                        watcher.EventRecordWritten += (_, args) =>
                            AcceptLiveEvent(query.Channel, args, output, faults, cancellationToken);
                        watcher.Enabled = true;
                        watchers.Add(query.Channel, watcher);
                        knownLiveChannels.Add(query.Channel);
                        if (publishedFaults.Remove(query.Channel))
                            CoverageChanged?.Invoke(new(query.Channel, null, null));
                    }
                    catch (Exception exception) when (IsReadFailure(exception))
                    {
                        watcher?.Dispose();
                        PublishFault(query.Channel, ExplainReadFailure(exception));
                    }
                }

                liveReady.TrySetResult();
                await Task.Delay(ResubscribeDelay, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            liveReady.TrySetResult();
            foreach (var watcher in watchers.Values)
                watcher.Dispose();
            output.TryComplete();
        }

        void PublishFault(string channel, string message)
        {
            // Initial unavailable channels are shown by ReadAsync. Only interrupted watches imply a new live gap.
            if (!knownLiveChannels.Contains(channel))
                return;
            if (publishedFaults.TryGetValue(channel, out var previous) && previous == message)
                return;
            publishedFaults[channel] = message;
            CoverageChanged?.Invoke(new(channel, null, message));
        }
    }

    private static void AcceptLiveEvent(string channel, EventRecordWrittenEventArgs args,
        ChannelWriter<CoreEventRecord> output, ConcurrentDictionary<string, string> faults,
        CancellationToken cancellationToken)
    {
        using var native = args.EventRecord;
        if (cancellationToken.IsCancellationRequested)
            return;

        if (args.EventException is { } failure)
        {
            faults.TryAdd(channel, ExplainReadFailure(failure));
            return;
        }

        try
        {
            if (native is not null && WindowsEventProjection.Convert(native, channel) is { } record && !output.TryWrite(record))
                faults.TryAdd(channel, "Live updates fell behind. Refresh the time range to read from Windows history.");
        }
        catch (Exception exception) when (IsReadFailure(exception))
        {
            faults.TryAdd(channel, ExplainReadFailure(exception));
        }
    }

    private static bool ChannelEnabled(string channel)
    {
        using var configuration = new EventLogConfiguration(channel);
        return configuration.IsEnabled;
    }

    private static DateTimeOffset? GetOldest(string channel)
    {
        using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName));
        using var native = reader.ReadEvent(ReadTimeout);
        return native is not null ? WindowsEventProjection.ReadTimestamp(native) : null;
    }

    private static bool IsReadFailure(Exception exception) =>
        exception is EventLogException or UnauthorizedAccessException or TimeoutException;

    private static string ExplainReadFailure(Exception exception) => exception switch
    {
        EventLogNotFoundException => "This Windows channel is unavailable.",
        UnauthorizedAccessException or EventLogReadingException { HResult: unchecked((int)0x80070005) } =>
            "Windows denied access to this channel.",
        TimeoutException => "Windows did not return this channel in time. Try a narrower range.",
        _ => "This Windows channel could not be read completely. Refresh the time range to try again."
    };

    private sealed class HistoryCursor(WindowsLogQuery query, DateRange range) : IDisposable
    {
        private readonly EventLogReader reader = new(query.Create(range)) { BatchSize = 32 };
        public string Channel => query.Channel;
        public CoreEventRecord Current { get; private set; } = null!;

        public bool Advance(CancellationToken cancellationToken)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var native = reader.ReadEvent(ReadTimeout);
                if (native is null)
                    return false;
                if (WindowsEventProjection.Convert(native, query.Channel) is { } record && range.Contains(record.Timestamp))
                {
                    Current = record;
                    return true;
                }
            }
        }

        public void Dispose() => reader.Dispose();
    }
}
