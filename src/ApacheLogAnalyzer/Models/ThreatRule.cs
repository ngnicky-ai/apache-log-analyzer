using System.Text.Json.Serialization;

namespace ApacheLogAnalyzer.Models;

public sealed class CustomThreatRule
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "사용자 정의 규칙";

    [JsonConverter(typeof(JsonStringEnumConverter))]
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Medium;

    /// <summary>
    /// Target field to inspect: Url, UserAgent, Referer, Method, RawLine
    /// </summary>
    public string TargetField { get; set; } = "Url";

    public string Pattern { get; set; } = string.Empty;
    public string MitreAttack { get; set; } = "T1190 Exploit Public-Facing Application";
    public string DescriptionTemplate { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
}

public sealed class CustomRuleSet
{
    public string Version { get; set; } = "1.0";
    public string Description { get; set; } = string.Empty;
    public List<CustomThreatRule> Rules { get; set; } = [];
}
