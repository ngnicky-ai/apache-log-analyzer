namespace ApacheLogAnalyzer.Models;

public sealed class AnalysisResult
{
    public string SourceDisplayName { get; set; } = string.Empty;
    public List<LoadedFileInfo> LoadedFiles { get; set; } = [];
    public List<ApacheLogEntry> AllParsedEntries { get; set; } = [];
    public List<ApacheLogEntry> Entries { get; set; } = [];
    public List<ThreatDetection> Detections { get; set; } = [];
    public LogTimeFilter ActiveTimeFilter { get; set; } = new();
    public string ActiveTimeFilterSummary { get; set; } = "전체 기간 · 모든 요일";

    public List<IpStatItem> IpStats { get; set; } = [];
    public List<UrlStatItem> UrlStats { get; set; } = [];
    public List<StatusCodeStatItem> StatusStats { get; set; } = [];
    public List<StatusGroupSummary> StatusGroups { get; set; } = [];
    public List<TimelineBucket> Timeline { get; set; } = [];

    public int UnfilteredTotalRequests => AllParsedEntries.Count;
    public int TotalRequests => Entries.Count;
    public int TotalSkippedLines => LoadedFiles.Sum(f => f.SkippedLines);
    public long TotalFileBytes => LoadedFiles.Sum(f => f.FileSizeBytes);
    public long TotalTrafficBytes { get; set; }
    public int UniqueIpCount => IpStats.Count;
    public int UniqueUrlCount => UrlStats.Count;

    public int ThreatLogCount => Entries.Count(e => e.IsThreat);
    public int ThreatGroupCount => Detections.Count;
    public int CriticalCount => Detections.Count(d => d.Severity == ThreatSeverity.Critical);
    public int HighCount => Detections.Count(d => d.Severity == ThreatSeverity.High);
    public int MediumCount => Detections.Count(d => d.Severity == ThreatSeverity.Medium);
    public int LowCount => Detections.Count(d => d.Severity == ThreatSeverity.Low);

    public int Error4xxCount { get; set; }
    public int Error5xxCount { get; set; }
    public double ErrorRate => TotalRequests > 0
        ? (Error4xxCount + Error5xxCount) * 100.0 / TotalRequests
        : 0.0;

    public DateTimeOffset? FirstTimestamp { get; set; }
    public DateTimeOffset? LastTimestamp { get; set; }
    public long ElapsedMilliseconds { get; set; }
    public int CustomRulesLoadedCount { get; set; }

    public string TimeRangeText => FirstTimestamp.HasValue && LastTimestamp.HasValue
        ? $"{FirstTimestamp.Value:yyyy-MM-dd HH:mm:ss} ~ {LastTimestamp.Value:yyyy-MM-dd HH:mm:ss}"
        : "-";

    public string OverallRiskLevel
    {
        get
        {
            if (CriticalCount > 0) return "심각";
            if (HighCount > 0) return "높음";
            if (MediumCount > 0) return "보통";
            if (LowCount > 0) return "낮음";
            return "양호";
        }
    }
}

public sealed record AnalysisProgress(string Message, double Percentage);
