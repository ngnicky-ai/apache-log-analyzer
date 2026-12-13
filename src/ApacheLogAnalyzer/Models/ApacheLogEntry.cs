namespace ApacheLogAnalyzer.Models;

public enum ThreatSeverity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public sealed class ApacheLogEntry
{
    public long GlobalIndex { get; set; }
    public int LineNumber { get; set; }
    public string SourceFile { get; set; } = string.Empty;
    public string SourceFilePath { get; set; } = string.Empty;

    public string ClientIp { get; set; } = string.Empty;
    public string Ident { get; set; } = "-";
    public string AuthUser { get; set; } = "-";
    public DateTimeOffset Timestamp { get; set; }

    public string Method { get; set; } = string.Empty;
    public string RawUrl { get; set; } = string.Empty;
    public string DecodedUrl { get; set; } = string.Empty;
    public string PathOnly { get; set; } = string.Empty;
    public string QueryString { get; set; } = string.Empty;
    public string Protocol { get; set; } = string.Empty;

    public int StatusCode { get; set; }
    public long ResponseBytes { get; set; }
    public string Referer { get; set; } = "-";
    public string UserAgent { get; set; } = "-";
    public string RawLine { get; set; } = string.Empty;

    public List<string> ThreatTags { get; } = [];
    public ThreatSeverity? HighestThreatSeverity { get; set; }

    public string TimestampText => Timestamp == default
        ? "-"
        : Timestamp.ToString("yyyy-MM-dd HH:mm:ss");

    public string TimestampWithOffsetText => Timestamp == default
        ? "-"
        : Timestamp.ToString("yyyy-MM-dd HH:mm:ss zzz");

    public string StatusCategory => StatusCode switch
    {
        >= 500 => "5xx",
        >= 400 => "4xx",
        >= 300 => "3xx",
        >= 200 => "2xx",
        >= 100 => "1xx",
        _ => "기타"
    };

    public bool IsError => StatusCode >= 400;
    public bool IsThreat => ThreatTags.Count > 0;

    public string ThreatTagSummary => ThreatTags.Count == 0
        ? "-"
        : string.Join(", ", ThreatTags.Distinct());

    public string SeverityLabel => HighestThreatSeverity switch
    {
        ThreatSeverity.Critical => "심각",
        ThreatSeverity.High => "높음",
        ThreatSeverity.Medium => "보통",
        ThreatSeverity.Low => "낮음",
        _ => "-"
    };

    public string ResponseBytesText => FormatBytes(ResponseBytes);

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) return "-";
        if (bytes < 1024) return $"{bytes:N0} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:N1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):N2} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):N2} GB";
    }
}
