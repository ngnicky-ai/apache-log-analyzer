using System.IO;
using System.Net;
using System.Text;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class ReportExportService
{
    public async Task ExportHtmlReportAsync(AnalysisResult result, string outputPath)
    {
        var html = BuildHtmlReport(result);
        await File.WriteAllTextAsync(outputPath, html, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    public async Task ExportDetectionsCsvAsync(IEnumerable<ThreatDetection> detections, string outputPath)
    {
        var sb = new StringBuilder();
        sb.AppendLine("번호,심각도,분류,제목,공격자IP,대상경로,MITRE_ATTACK,건수,상태코드요약,최초관측,최종관측,설명,대응권고");
        foreach (var d in detections)
        {
            sb.AppendLine(string.Join(",",
                d.Index,
                Csv(d.SeverityLabel),
                Csv(d.Category),
                Csv(d.Title),
                Csv(d.SourceIp),
                Csv(d.TargetSummary),
                Csv(d.MitreAttack),
                d.Count,
                Csv(d.StatusSummary),
                Csv(d.FirstSeenText),
                Csv(d.LastSeen.ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(d.Description),
                Csv(d.Recommendation)));
        }

        await File.WriteAllTextAsync(outputPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    public async Task ExportLogsCsvAsync(IEnumerable<ApacheLogEntry> logs, string outputPath)
    {
        var sb = new StringBuilder();
        sb.AppendLine("번호,시각,IP,메서드,URL,상태코드,응답크기,위협등급,위협태그,UserAgent,Referer,파일명");
        foreach (var e in logs)
        {
            sb.AppendLine(string.Join(",",
                e.GlobalIndex,
                Csv(e.TimestampText),
                Csv(e.ClientIp),
                Csv(e.Method),
                Csv(e.RawUrl),
                e.StatusCode,
                e.ResponseBytes,
                Csv(e.SeverityLabel),
                Csv(e.ThreatTagSummary),
                Csv(e.UserAgent),
                Csv(e.Referer),
                Csv(e.SourceFile)));
        }

        await File.WriteAllTextAsync(outputPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    private static string Csv(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "\"\"";
        var cleaned = value.Replace("\r\n", " ").Replace("\n", " ").Replace("\"", "\"\"");
        return $"\"{cleaned}\"";
    }

    private static string Html(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

    private static string SeverityBadgeColor(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Critical => "#DC2626",
        ThreatSeverity.High => "#EA580C",
        ThreatSeverity.Medium => "#D97706",
        ThreatSeverity.Low => "#2563EB",
        _ => "#64748B"
    };

    private static string BuildHtmlReport(AnalysisResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"ko\"><head><meta charset=\"UTF-8\">");
        sb.AppendLine("<title>Apache 보안 위협 로그 분석 보고서</title>");
        sb.AppendLine("""
<style>
  body { font-family: 'Malgun Gothic', 'Segoe UI', sans-serif; background: #F4F6F9; color: #1E293B; margin: 0; padding: 24px; line-height: 1.55; }
  .container { max-width: 1200px; margin: 0 auto; }
  .header { background: #141C2F; color: #fff; padding: 24px 28px; border-radius: 10px; margin-bottom: 20px; }
  .header h1 { margin: 0 0 6px 0; font-size: 22px; }
  .header .meta { color: #CBD5E1; font-size: 13px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }
  .kpi { background: #fff; border: 1px solid #E2E8F0; border-radius: 8px; padding: 16px; }
  .kpi .label { font-size: 12px; color: #64748B; font-weight: 600; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; color: #0F172A; }
  .kpi .sub { font-size: 12px; color: #64748B; margin-top: 4px; }
  .card { background: #fff; border: 1px solid #E2E8F0; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
  .card h2 { margin: 0 0 14px 0; font-size: 17px; border-bottom: 2px solid #E2E8F0; padding-bottom: 8px; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 4px; color: #fff; font-size: 11px; font-weight: 700; }
  .threat-item { border: 1px solid #E2E8F0; border-radius: 8px; padding: 16px; margin-bottom: 14px; background: #FCFDFE; }
  .threat-title { font-size: 15px; font-weight: 700; margin: 6px 0 4px 0; }
  .threat-meta { font-size: 12px; color: #64748B; margin-bottom: 10px; }
  .kv { display: grid; grid-template-columns: 120px 1fr; gap: 4px 12px; font-size: 13px; margin-bottom: 12px; }
  .kv .k { color: #64748B; font-weight: 600; }
  .sec-title { font-size: 13px; font-weight: 700; margin: 10px 0 4px 0; color: #0F172A; }
  .evidence { background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 6px; padding: 10px 14px; font-family: Consolas, monospace; font-size: 12px; }
  .evidence li { margin-bottom: 4px; word-break: break-all; }
  .rec { background: #ECFDF5; border: 1px solid #A7F3D0; border-radius: 6px; padding: 10px 14px; font-size: 13px; color: #065F46; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #E2E8F0; }
  th { background: #F8FAFC; font-weight: 700; color: #475569; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
</style>
""");
        sb.AppendLine("</head><body><div class=\"container\">");

        sb.AppendLine($"<div class=\"header\"><h1>Apache 보안 위협 로그 분석 보고서</h1>");
        sb.AppendLine($"<div class=\"meta\">분석 대상: {Html(r.SourceDisplayName)} &nbsp;|&nbsp; 로그 기간: {Html(r.TimeRangeText)} &nbsp;|&nbsp; 생성 시각: {DateTime.Now:yyyy-MM-dd HH:mm:ss}</div></div>");

        sb.AppendLine("<div class=\"kpis\">");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">전체 로그 요청</div><div class=\"val\">{r.TotalRequests:N0}건</div><div class=\"sub\">파일 {r.LoadedFiles.Count}개 · 전송량 {ApacheLogEntry.FormatBytes(r.TotalTrafficBytes)}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">탐지된 보안 위협 그룹</div><div class=\"val\" style=\"color:#DC2626\">{r.ThreatGroupCount:N0}건</div><div class=\"sub\">심각 {r.CriticalCount} · 높음 {r.HighCount} · 보통 {r.MediumCount} · 낮음 {r.LowCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">고유 접속 IP</div><div class=\"val\">{r.UniqueIpCount:N0}개</div><div class=\"sub\">고유 URL 경로 {r.UniqueUrlCount:N0}개</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"label\">오류 응답률 (4xx/5xx)</div><div class=\"val\">{r.ErrorRate:F1}%</div><div class=\"sub\">4xx {r.Error4xxCount:N0}건 · 5xx {r.Error5xxCount:N0}건</div></div>");
        sb.AppendLine("</div>");

        // Threat Interpretations
        sb.AppendLine($"<div class=\"card\"><h2>보안 위협 탐지 및 상세 해석 ({r.Detections.Count}건)</h2>");
        if (r.Detections.Count == 0)
        {
            sb.AppendLine("<p>탐지된 주요 보안 위협이 없습니다.</p>");
        }
        else
        {
            foreach (var d in r.Detections)
            {
                var bg = SeverityBadgeColor(d.Severity);
                sb.AppendLine("<div class=\"threat-item\">");
                sb.AppendLine($"<span class=\"badge\" style=\"background:{bg}\">{Html(d.SeverityLabel)}</span>");
                sb.AppendLine($"<div class=\"threat-title\">#{d.Index}. {Html(d.Title)}</div>");
                sb.AppendLine($"<div class=\"threat-meta\">{Html(d.MetaLine)} · 탐지 건수 {d.Count:N0}건</div>");
                sb.AppendLine("<div class=\"kv\">");
                sb.AppendLine($"<div class=\"k\">공격자 IP</div><div>{Html(d.SourceIp)}</div>");
                sb.AppendLine($"<div class=\"k\">대상 경로</div><div>{Html(d.TargetSummary)}</div>");
                sb.AppendLine($"<div class=\"k\">MITRE ATT&amp;CK</div><div>{Html(d.MitreAttack)}</div>");
                sb.AppendLine($"<div class=\"k\">HTTP 상태</div><div>{Html(d.StatusSummary)}</div>");
                sb.AppendLine("</div>");
                sb.AppendLine($"<div class=\"sec-title\">설명</div><p style=\"margin:4px 0 10px 0;\">{Html(d.Description)}</p>");
                sb.AppendLine("<div class=\"sec-title\">근거</div><ul class=\"evidence\">");
                foreach (var ev in d.Evidence)
                    sb.AppendLine($"<li>{Html(ev)}</li>");
                sb.AppendLine("</ul>");
                sb.AppendLine($"<div class=\"sec-title\">대응 권고</div><div class=\"rec\">{Html(d.Recommendation)}</div>");
                sb.AppendLine("</div>");
            }
        }
        sb.AppendLine("</div>");

        // IP & Status Code Summary
        sb.AppendLine("<div class=\"grid2\">");
        sb.AppendLine("<div class=\"card\"><h2>상위 접속 IP (Top 15)</h2><table><thead><tr><th>IP</th><th>요청</th><th>위협</th><th>오류율</th><th>전송량</th></tr></thead><tbody>");
        foreach (var ip in r.IpStats.Take(15))
            sb.AppendLine($"<tr><td>{Html(ip.IpAddress)}</td><td>{ip.RequestCount:N0}</td><td>{ip.ThreatCount:N0}</td><td>{ip.ErrorRateText}</td><td>{Html(ip.TotalBytesText)}</td></tr>");
        sb.AppendLine("</tbody></table></div>");

        sb.AppendLine("<div class=\"card\"><h2>상태 코드 분포</h2><table><thead><tr><th>코드</th><th>설명</th><th>건수</th><th>비율</th></tr></thead><tbody>");
        foreach (var s in r.StatusStats)
            sb.AppendLine($"<tr><td><strong>{s.StatusCode}</strong></td><td>{Html(s.Description)}</td><td>{s.Count:N0}</td><td>{s.PercentageText}</td></tr>");
        sb.AppendLine("</tbody></table></div>");
        sb.AppendLine("</div>");

        // Top URLs
        sb.AppendLine("<div class=\"card\"><h2>상위 접속 URL (Top 20)</h2><table><thead><tr><th>메서드</th><th>URL 경로</th><th>요청</th><th>위협</th><th>고유 IP</th><th>오류율</th></tr></thead><tbody>");
        foreach (var u in r.UrlStats.Take(20))
            sb.AppendLine($"<tr><td>{Html(u.PrimaryMethod)}</td><td style=\"word-break:break-all\">{Html(u.Path)}</td><td>{u.RequestCount:N0}</td><td>{u.ThreatCount:N0}</td><td>{u.UniqueIpCount:N0}</td><td>{u.ErrorRateText}</td></tr>");
        sb.AppendLine("</tbody></table></div>");

        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }
}
