using System.Collections;
using System.Collections.Specialized;
using System.Windows;
using System.Windows.Media;

namespace NetSentinel.UI;

public sealed class Sparkline : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = DependencyProperty.Register(nameof(Values), typeof(IEnumerable), typeof(Sparkline), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender, OnValuesChanged));
    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(nameof(Stroke), typeof(System.Windows.Media.Brush), typeof(Sparkline), new FrameworkPropertyMetadata(System.Windows.Media.Brushes.DodgerBlue, FrameworkPropertyMetadataOptions.AffectsRender));
    private INotifyCollectionChanged? _notifyingValues;
    public IEnumerable? Values { get => (IEnumerable?)GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public System.Windows.Media.Brush Stroke { get => (System.Windows.Media.Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    protected override System.Windows.Size MeasureOverride(System.Windows.Size availableSize) => new(double.IsInfinity(availableSize.Width) ? 300 : availableSize.Width, double.IsInfinity(availableSize.Height) ? 100 : availableSize.Height);
    protected override void OnRender(DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);
        var values = Values?.Cast<object>().OfType<double>().ToArray() ?? [];
        if (values.Length < 2 || ActualWidth <= 1 || ActualHeight <= 1) return;
        var min = values.Min(); var max = values.Max(); var range = Math.Max(1, max - min);
        var geometry = new StreamGeometry();
        using (var context = geometry.Open())
        {
            for (var index = 0; index < values.Length; index++)
            {
                var x = index * ActualWidth / (values.Length - 1d);
                var y = ActualHeight - 4 - (values[index] - min) / range * Math.Max(1, ActualHeight - 8);
                if (index == 0) context.BeginFigure(new System.Windows.Point(x, y), false, false); else context.LineTo(new System.Windows.Point(x, y), true, false);
            }
        }
        geometry.Freeze(); drawingContext.DrawGeometry(null, new System.Windows.Media.Pen(Stroke, 2), geometry);
    }
    private static void OnValuesChanged(DependencyObject target, DependencyPropertyChangedEventArgs args)
    {
        var chart = (Sparkline)target;
        if (chart._notifyingValues is not null) chart._notifyingValues.CollectionChanged -= chart.ValuesChanged;
        chart._notifyingValues = args.NewValue as INotifyCollectionChanged;
        if (chart._notifyingValues is not null) chart._notifyingValues.CollectionChanged += chart.ValuesChanged;
    }
    private void ValuesChanged(object? sender, NotifyCollectionChangedEventArgs e) => InvalidateVisual();
}
