using System.Collections.Concurrent;
using Ezlog.Core;
using Ezlog.Windows;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Ezlog.App;

public sealed partial class MainWindow
{
    private const int SessionLimit = 12_000;
    private const int PendingLimit = 2_000;
    private readonly WindowsEventSource source = new();
    private readonly ConcurrentQueue<EventRecord> pendingLive = new();
    private readonly Dictionary<string, EventRecord> live = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ObservationGap> interruptedSources = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Incident> marks = [];
    private IReadOnlyList<EventRecord> history = [];
    private IReadOnlyList<SourceCoverage> coverage = [];
    private DateRange? loadedRange;
    private DispatcherQueueTimer? observationTimer;
    private DispatcherQueueTimer? searchTimer;
    private CancellationTokenSource? readCancellation;
    private bool building;
    private bool rebuildPending;
    private int readGeneration;
    private int historyRevision;
    private int pendingCount;
    private int lost;
    private bool reading;
    private DateTimeOffset lastRoll;
    private DateTimeOffset? usbObservationStarted;
    private string? loadError;
    private string? watchError;
    private string? usbError;
    private bool boundedSession;
    private bool usbHistoryInterrupted;
    private DateTimeOffset? lostWindowsSince;
    private bool repairAfterRead;

    private async Task StartCollectionAsync()
    {
        searchTimer = DispatcherQueue.CreateTimer();
        searchTimer.IsRepeating = false;
        searchTimer.Interval = TimeSpan.FromMilliseconds(180);
        searchTimer.Tick += (_, _) => ResetTimelinePage();

        if (demoMode)
        {
            await ReadSelectedRangeAsync();
            return;
        }

        observationTimer = DispatcherQueue.CreateTimer();
        observationTimer.Interval = TimeSpan.FromMilliseconds(750);
        observationTimer.Tick += (_, _) => ReceiveObservations();
        observationTimer.Start();

        source.CoverageChanged += Source_CoverageChanged;
        _ = LoadDisplayDriversAsync();
        usbObservationStarted = DateTimeOffset.Now;
        _ = Task.Run(() => CaptureAsync(source.ObserveAsync, false));
        _ = Task.Run(() => CaptureAsync(new UsbDeviceObserver().ObserveAsync, true));
        try
        {
            await source.LiveReady.WaitAsync(lifetime.Token);
            await ReadSelectedRangeAsync();
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
    }

    private void Source_CoverageChanged(SourceCoverage report)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            if (lifetime.IsCancellationRequested)
                return;

            if (report.Limitation is { } limitation)
            {
                var started = interruptedSources.TryGetValue(report.Channel, out var previous)
                    ? previous.Started : loadedRange?.End ?? DateTimeOffset.UtcNow;
                interruptedSources[report.Channel] = new ObservationGap(started, limitation, false);
            }
            else if (interruptedSources.TryGetValue(report.Channel, out var gap))
                interruptedSources[report.Channel] = gap with { Resumed = true };
            else
                return;

            UpdateStatus();
            RequestHistoryRepair();
        });
    }

    private async Task CaptureAsync(Func<CancellationToken, IAsyncEnumerable<EventRecord>> stream, bool usb)
    {
        try
        {
            await foreach (var record in stream(lifetime.Token).ConfigureAwait(false))
            {
                if (Interlocked.Increment(ref pendingCount) > PendingLimit)
                {
                    Interlocked.Decrement(ref pendingCount);
                    Interlocked.Or(ref lost, usb ? 2 : 1);
                    continue;
                }

                pendingLive.Enqueue(record);
            }

            if (!lifetime.IsCancellationRequested)
                SetObservationError(usb);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            SetObservationError(usb);
        }
    }

    private void SetObservationError(bool usb) =>
        DispatcherQueue.TryEnqueue(() =>
        {
            if (usb)
                usbError = "Live USB observation stopped or could not start.";
            else
                watchError = "Live Windows event observation stopped.";
            UpdateStatus();
        });

    private void StopCollection()
    {
        lifetime.Cancel();
        readCancellation?.Cancel();
        observationTimer?.Stop();
        searchTimer?.Stop();
        source.CoverageChanged -= Source_CoverageChanged;
    }

    private void ReceiveObservations()
    {
        var changed = false;
        while (pendingLive.TryDequeue(out var record))
        {
            Interlocked.Decrement(ref pendingCount);
            live[record.Key] = record;
            changed = true;
        }

        if (live.Count > SessionLimit)
        {
            foreach (var oldest in live.Values.OrderBy(record => record.Timestamp).Take(live.Count - SessionLimit).ToArray())
                live.Remove(oldest.Key);
            boundedSession = true;
        }

        var lostSources = Interlocked.Exchange(ref lost, 0);
        if ((lostSources & 1) != 0)
        {
            lostWindowsSince ??= loadedRange?.End ?? DateTimeOffset.UtcNow;
            RequestHistoryRepair();
        }
        if ((lostSources & 2) != 0)
            usbHistoryInterrupted = true;
        if (lostSources > 0)
            UpdateStatus();

        var now = DateTimeOffset.UtcNow;
        if ((changed || now - lastRoll > TimeSpan.FromMinutes(1)) && acceptedRangeIndex < 3)
        {
            var duration = acceptedRangeIndex switch
            {
                0 => TimeSpan.FromMinutes(15),
                2 => TimeSpan.FromDays(7),
                _ => TimeSpan.FromDays(1)
            };
            range = new DateRange(now - duration, now);
            if (loadedRange is { } queried && watchError is null && lostWindowsSince is null
                && source.LiveReady.IsCompletedSuccessfully)
            {
                loadedRange = new DateRange(queried.Start, Max(queried.End, now));
            }
            changed = true;
            lastRoll = now;
        }

        if (changed)
            RequestInterpretation();
    }

    private void RequestHistoryRepair()
    {
        if (reading)
            repairAfterRead = true;
        else
            _ = ReadSelectedRangeAsync();
    }

    private async Task ReadSelectedRangeAsync()
    {
        readCancellation?.Cancel();
        using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        readCancellation = request;
        var generation = ++readGeneration;
        var current = range;
        reading = true;
        loadError = null;
        UpdateStatus();

        try
        {
            // Read the previous interval and the proximity margins once so statistics and
            // Timeline can reference exactly the same underlying records.
            var earliest = current.Start - (current.End - current.Start) - NearbyWindow;
            if (earliest < DateTimeOffset.UnixEpoch)
                earliest = DateTimeOffset.UnixEpoch;
            var queried = new DateRange(earliest, Min(current.End + NearbyWindow,
                (demoMode ? demoNow : DateTimeOffset.UtcNow).AddTicks(1)));
            var interruptedAtReadStart = interruptedSources.Where(pair => pair.Value.Resumed).ToArray();
            var lostWindowsAtReadStart = lostWindowsSince;
            var results = demoMode
                ? DemoEvents.Build(demoNow)
                : await source.ReadAsync(queried, request.Token);
            if (generation != readGeneration || request.IsCancellationRequested)
                return;

            var byChannel = results.Coverage.ToDictionary(item => item.Channel, StringComparer.OrdinalIgnoreCase);
            var previouslyRead = history.Where(item => queried.Contains(item.Timestamp)
                && byChannel.TryGetValue(item.Channel, out var currentCoverage)
                && (currentCoverage.Limitation is not null || item.Timestamp < currentCoverage.OldestAvailable));
            history = results.Records.Concat(previouslyRead).DistinctBy(item => item.Key)
                .OrderByDescending(item => item.Timestamp).Take(SessionLimit).ToArray();
            historyRevision++;
            coverage = results.Coverage;
            loadedRange = queried;
            foreach (var (channel, gap) in interruptedAtReadStart)
            {
                if (interruptedSources.TryGetValue(channel, out var active) && active == gap
                    && byChannel.TryGetValue(channel, out var restored) && restored.Limitation is null
                    && queried.Contains(gap.Started) && restored.OldestAvailable <= gap.Started)
                {
                    interruptedSources.Remove(channel);
                }
            }

            if (lostWindowsAtReadStart is { } lostAt && lostWindowsSince == lostAt && queried.Contains(lostAt))
            {
                // Subsequent statistics still check each channel's history and retention limits.
                lostWindowsSince = null;
            }
            RequestInterpretation();
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            if (generation == readGeneration)
                loadError = "Some Windows event history could not be loaded.";
        }
        finally
        {
            if (ReferenceEquals(readCancellation, request))
                readCancellation = null;

            if (generation == readGeneration && !lifetime.IsCancellationRequested)
            {
                reading = false;
                UpdateStatus();
                if (repairAfterRead)
                {
                    repairAfterRead = false;
                    _ = ReadSelectedRangeAsync();
                }
            }
        }
    }

    private async void RequestInterpretation()
    {
        if (building)
        {
            rebuildPending = true;
            return;
        }

        building = true;
        try
        {
            do
            {
                rebuildPending = false;
                var buffered = live.Values.ToArray();
                var recentHistory = history;
                var revision = historyRevision;
                var markers = marks.ToArray();
                var interpreted = await Task.Run<IReadOnlyList<Incident>>(() =>
                {
                    var records = recentHistory.Concat(buffered).DistinctBy(record => record.Key).ToArray();
                    return IncidentBuilder.Build(records).Concat(markers)
                        .OrderByDescending(incident => incident.Timestamp).ToArray();
                }, lifetime.Token);

                // Live arrivals queue the next snapshot. Publish this one unless its history was replaced.
                if (!lifetime.IsCancellationRequested && revision == historyRevision)
                {
                    incidents = interpreted;
                    RefreshVisiblePage();
                }
            }
            while (rebuildPending && !lifetime.IsCancellationRequested);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            loadError = "Some records could not be interpreted.";
            UpdateStatus();
        }
        finally
        {
            building = false;
        }
    }

    private void UpdateStatus()
    {
        if (lifetime.IsCancellationRequested)
            return;

        var parts = new List<string>();
        if (demoMode)
            parts.Add("Demo data");
        if (reading)
            parts.Add("Reading Windows events…");
        if (loadError is not null)
            parts.Add(loadError);
        if (watchError is not null)
            parts.Add(watchError);
        if (CurrentCoverage().Any(source => source.Limitation is not null || source.OldestAvailable > range.Start))
        {
            parts.Add("Some event history is limited.");
        }
        if (usbError is not null)
            parts.Add(usbError);
        else if (usbObservationStarted is { } started)
            parts.Add($"USB observation started at {LocalTime(started)}");
        StatusLine.Text = string.Join("  ·  ", parts);
    }

    private IReadOnlyList<SourceCoverage> CurrentCoverage()
    {
        var known = coverage.Select(item =>
        {
            var limitation = interruptedSources.TryGetValue(item.Channel, out var interruption)
                ? (interruption.Resumed ? "Live updates resumed. Earlier coverage is incomplete." : interruption.Message)
                : watchError ?? (lostWindowsSince.HasValue || boundedSession ? "Some live records may be missing." : null);
            return limitation is null ? item : item with
            {
                Limitation = string.Join(" ", new[] { item.Limitation, limitation }.Where(text => text is not null))
            };
        }).ToList();
        if (!demoMode && usbObservationStarted is { } started)
        {
            var limitation = usbError ?? (usbHistoryInterrupted || boundedSession ? "Some live USB observations may be missing." : null);
            known.Add(new SourceCoverage("ezlog/Device", started, limitation));
        }
        return known;
    }

    private void MarkButton_Click(object sender, RoutedEventArgs e)
    {
        var now = DateTimeOffset.UtcNow;
        if (acceptedRangeIndex < 3)
            range = new DateRange(range.Start, now.AddTicks(1));
        var marker = new Incident($"marker:{Guid.NewGuid():N}", now, Categories.Markers, "Marker",
            "Moment marked", "marker", "Moment marked",
            "A local bookmark for comparing nearby events during this session.", []);
        marks.Add(marker);
        if (marks.Count > 250)
            marks.RemoveAt(0);

        if (!range.Contains(now) || drill is not null || !string.IsNullOrWhiteSpace(SearchBox.Text))
        {
            drill = null;
            ResetTimelineControls();
            RangeBox.SelectedIndex = 1;
            range = EndingNow(TimeSpan.FromDays(1));
            ApplyDashboardFilter();
        }

        syncingControls = true;
        if (selectedTopics is { } topics && !topics.Contains(Categories.Markers))
            setTopicFilter(topics.Append(Categories.Markers).ToHashSet());
        if (!IncidentSeverityClassifier.Matches(marker, selectedSeverities))
            setSeverityFilter(null);
        syncingControls = false;

        pendingTimelineKey = marker.Key;
        RequestInterpretation();
    }

    private readonly DateTimeOffset demoNow = DateTimeOffset.UtcNow;
    private sealed record ObservationGap(DateTimeOffset Started, string Message, bool Resumed);
}
