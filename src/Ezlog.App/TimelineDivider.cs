using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Ezlog.App;

public sealed partial class TimelineDivider : UserControl
{
    public TimelineDivider() => ProtectedCursor = InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);

    protected override AutomationPeer OnCreateAutomationPeer() => new FrameworkElementAutomationPeer(this);
}

public sealed partial class MainWindow
{
    private double timelineListWeight = 0.6;
    private uint? timelineSplitPointer;
    private double timelineGrabOffset;

    private void TimelineSplit_PointerPressed(object sender, PointerRoutedEventArgs args)
    {
        var point = args.GetCurrentPoint(TimelinePage);
        if (timelineSplitPointer is not null || !point.Properties.IsLeftButtonPressed || !TimelineSplit.CapturePointer(args.Pointer))
            return;

        timelineSplitPointer = args.Pointer.PointerId;
        timelineGrabOffset = point.Position.X - TimelineListColumn.ActualWidth;
        TimelineSplit.Focus(FocusState.Pointer);
        args.Handled = true;
    }

    private void TimelineSplit_PointerMoved(object sender, PointerRoutedEventArgs args)
    {
        if (args.Pointer.PointerId != timelineSplitPointer)
            return;

        SetTimelineSplit(args.GetCurrentPoint(TimelinePage).Position.X - timelineGrabOffset);
        args.Handled = true;
    }

    private void TimelineSplit_PointerReleased(object sender, PointerRoutedEventArgs args)
    {
        if (args.Pointer.PointerId != timelineSplitPointer)
            return;

        TimelineSplit_PointerMoved(sender, args);
        TimelineSplit.ReleasePointerCapture(args.Pointer);
    }

    private void TimelineSplit_PointerCaptureLost(object sender, PointerRoutedEventArgs args)
    {
        if (args.Pointer.PointerId == timelineSplitPointer)
            timelineSplitPointer = null;
    }

    private void TimelineSplit_KeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key is not (VirtualKey.Left or VirtualKey.Right))
            return;

        SetTimelineSplit(TimelineListColumn.ActualWidth + (args.Key == VirtualKey.Left ? -24 : 24));
        args.Handled = true;
    }

    private void SetTimelineSplit(double listWidth)
    {
        var available = TimelinePage.ActualWidth - TimelineSplit.ActualWidth;
        var minimum = TimelineListColumn.MinWidth;
        var maximum = available - TimelineDetailsColumn.MinWidth;
        if (narrow || maximum <= minimum)
            return;

        timelineListWeight = System.Math.Clamp(listWidth, minimum, maximum) / available;
        TimelineListColumn.Width = new GridLength(timelineListWeight, GridUnitType.Star);
        TimelineDetailsColumn.Width = new GridLength(1 - timelineListWeight, GridUnitType.Star);
    }
}
