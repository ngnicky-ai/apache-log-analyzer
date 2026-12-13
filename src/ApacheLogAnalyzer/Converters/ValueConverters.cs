using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Converters;

public sealed class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is ThreatSeverity sev)
            return GetBrush(sev);

        if (value is string label)
        {
            return label switch
            {
                "심각" => Brush("#DC2626"),
                "높음" => Brush("#EA580C"),
                "보통" => Brush("#D97706"),
                "낮음" => Brush("#2563EB"),
                "양호" or "정상" => Brush("#10B981"),
                _ => Brush("#64748B")
            };
        }

        return Brush("#94A3B8");
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static SolidColorBrush GetBrush(ThreatSeverity sev) => sev switch
    {
        ThreatSeverity.Critical => Brush("#DC2626"),
        ThreatSeverity.High => Brush("#EA580C"),
        ThreatSeverity.Medium => Brush("#D97706"),
        ThreatSeverity.Low => Brush("#2563EB"),
        _ => Brush("#64748B")
    };

    private static SolidColorBrush Brush(string hex)
    {
        var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        b.Freeze();
        return b;
    }
}

public sealed class StatusCodeToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        int code = value switch
        {
            int i => i,
            string s when int.TryParse(s, out var parsed) => parsed,
            _ => 0
        };

        string hex = code switch
        {
            >= 500 => "#DC2626",
            >= 400 => "#D97706",
            >= 300 => "#2563EB",
            >= 200 => "#059669",
            _ => "#64748B"
        };

        var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        b.Freeze();
        return b;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class HexToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is string hex && !string.IsNullOrWhiteSpace(hex))
        {
            try
            {
                var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
                b.Freeze();
                return b;
            }
            catch { }
        }
        return Brushes.SteelBlue;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool hasValue = value is not null && (value is not string s || !string.IsNullOrWhiteSpace(s));
        if (Invert) hasValue = !hasValue;
        return hasValue ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool flag = value is bool b && b;
        if (Invert) flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class RatioToPixelWidthConverter : IValueConverter
{
    public double MaxWidth { get; set; } = 120.0;

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        double ratio = value switch
        {
            double d => d,
            float f => f,
            _ => 0.0
        };

        double max = MaxWidth;
        if (parameter is string p && double.TryParse(p, NumberStyles.Any, CultureInfo.InvariantCulture, out var parsedMax))
            max = parsedMax;

        return Math.Clamp(ratio, 0.0, 1.0) * max;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public sealed class CountGreaterThanZeroToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        int count = value is int i ? i : 0;
        return count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
