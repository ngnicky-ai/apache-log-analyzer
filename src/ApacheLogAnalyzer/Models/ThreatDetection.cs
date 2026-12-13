namespace ApacheLogAnalyzer.Models;

public sealed class ThreatDetection
{
    public int Index { get; set; }
    public string Id { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public ThreatSeverity Severity { get; set; }
    public string Category { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string SourceIp { get; set; } = string.Empty;
    public string TargetSummary { get; set; } = string.Empty;
    public string MitreAttack { get; set; } = string.Empty;
    public string StatusSummary { get; set; } = string.Empty;
    public int Count { get; set; }

    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }

    public string Description { get; set; } = string.Empty;
    public List<string> Evidence { get; set; } = [];
    public string Recommendation { get; set; } = string.Empty;
    public List<long> RelatedLogIndices { get; set; } = [];

    public string SeverityLabel => Severity switch
    {
        ThreatSeverity.Critical => "심각",
        ThreatSeverity.High => "높음",
        ThreatSeverity.Medium => "보통",
        ThreatSeverity.Low => "낮음",
        _ => "정보"
    };

    public string FirstSeenText => FirstSeen == default
        ? "-"
        : FirstSeen.ToString("yyyy-MM-dd HH:mm:ss");

    public string TimeRangeText => FirstSeen == default
        ? "-"
        : FirstSeen == LastSeen
            ? FirstSeen.ToString("yyyy-MM-dd HH:mm:ss")
            : $"{FirstSeen:yyyy-MM-dd HH:mm:ss} ~ {LastSeen:yyyy-MM-dd HH:mm:ss}";

    public string MetaLine => $"{Category}  ·  {TimeRangeText}";
}
