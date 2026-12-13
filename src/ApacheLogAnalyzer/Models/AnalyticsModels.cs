namespace ApacheLogAnalyzer.Models;

public sealed class IpStatItem
{
    public int Rank { get; set; }
    public string IpAddress { get; set; } = string.Empty;
    public int RequestCount { get; set; }
    public int ThreatCount { get; set; }
    public int Count2xx { get; set; }
    public int Count3xx { get; set; }
    public int Count4xx { get; set; }
    public int Count5xx { get; set; }
    public double ErrorRate { get; set; }
    public int UniqueUrlCount { get; set; }
    public long TotalBytes { get; set; }
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public string TopUserAgent { get; set; } = "-";
    public double BarRatio { get; set; }
    public ThreatSeverity? HighestSeverity { get; set; }

    public string ErrorRateText => $"{ErrorRate:F1}%";
    public string TotalBytesText => ApacheLogEntry.FormatBytes(TotalBytes);
    public string FirstSeenText => FirstSeen == default ? "-" : FirstSeen.ToString("yyyy-MM-dd HH:mm:ss");
    public string LastSeenText => LastSeen == default ? "-" : LastSeen.ToString("yyyy-MM-dd HH:mm:ss");
    public string RiskLabel => HighestSeverity switch
    {
        ThreatSeverity.Critical => "심각",
        ThreatSeverity.High => "높음",
        ThreatSeverity.Medium => "보통",
        ThreatSeverity.Low => "낮음",
        _ => "정상"
    };
}

public sealed class UrlStatItem
{
    public int Rank { get; set; }
    public string Path { get; set; } = string.Empty;
    public string PrimaryMethod { get; set; } = "GET";
    public int RequestCount { get; set; }
    public int ThreatCount { get; set; }
    public int UniqueIpCount { get; set; }
    public int Count2xx { get; set; }
    public int Count3xx { get; set; }
    public int Count4xx { get; set; }
    public int Count5xx { get; set; }
    public double ErrorRate { get; set; }
    public long TotalBytes { get; set; }
    public double BarRatio { get; set; }

    public string ErrorRateText => $"{ErrorRate:F1}%";
    public string TotalBytesText => ApacheLogEntry.FormatBytes(TotalBytes);
    public long AverageBytes => RequestCount > 0 ? TotalBytes / RequestCount : 0;
    public string AverageBytesText => ApacheLogEntry.FormatBytes(AverageBytes);
}

public sealed class StatusCodeStatItem
{
    public int StatusCode { get; set; }
    public string Category { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
    public int ThreatCount { get; set; }
    public string SampleUrl { get; set; } = string.Empty;
    public double BarRatio { get; set; }

    public string PercentageText => $"{Percentage:F1}%";
}

public sealed class StatusGroupSummary
{
    public string GroupName { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
    public string AccentHex { get; set; } = "#2563EB";

    public string PercentageText => $"{Percentage:F1}%";
    public double BarRatio => Math.Clamp(Percentage / 100.0, 0.0, 1.0);
}

public sealed class TimelineBucket
{
    public string Label { get; set; } = string.Empty;
    public string FullRangeLabel { get; set; } = string.Empty;
    public DateTimeOffset BucketStart { get; set; }
    public int NormalCount { get; set; }
    public int ThreatCount { get; set; }
    public int TotalCount => NormalCount + ThreatCount;
    public double NormalBarHeight { get; set; }
    public double ThreatBarHeight { get; set; }

    public string TooltipText =>
        $"{FullRangeLabel}\n전체 요청: {TotalCount:N0}건\n정상 요청: {NormalCount:N0}건\n보안 위협: {ThreatCount:N0}건";
}

public sealed class LoadedFileInfo
{
    public string FileName { get; set; } = string.Empty;
    public string FullPath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public int ParsedLines { get; set; }
    public int SkippedLines { get; set; }

    public string FileSizeText => ApacheLogEntry.FormatBytes(FileSizeBytes);
}
