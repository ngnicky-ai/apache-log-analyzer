using System.Diagnostics;
using System.IO;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class AnalyticsService
{
    private readonly ApacheLogParser _parser = new();
    private readonly ThreatDetectionEngine _threatEngine = new();
    private readonly CustomRuleLoader _ruleLoader = new();

    public async Task<AnalysisResult> AnalyzePathsAsync(
        IEnumerable<string> inputPaths,
        bool includeSubdirectories = true,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default,
        string? customSourceDisplayName = null,
        LogTimeFilter? initialTimeFilter = null)
    {
        var sw = Stopwatch.StartNew();
        var pathList = inputPaths.ToList();
        var logFiles = ApacheLogParser.DiscoverLogFiles(pathList, includeSubdirectories);

        if (logFiles.Count == 0)
            throw new FileNotFoundException("지정한 경로에서 분석 가능한 Apache 로그 파일을 찾지 못했습니다.");

        var (entries, fileInfos) = await _parser.ParseFilesAsync(logFiles, progress, cancellationToken);

        var sourceName = !string.IsNullOrWhiteSpace(customSourceDisplayName)
            ? customSourceDisplayName
            : pathList.Count == 1
                ? (Directory.Exists(pathList[0])
                    ? $"{Path.GetFileName(pathList[0].TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))} (폴더 · {fileInfos.Count}개 파일)"
                    : Path.GetFileName(pathList[0]))
                : $"{Path.GetFileName(logFiles[0])} 외 {logFiles.Count - 1}개 파일";

        var filter = initialTimeFilter?.Clone() ?? new LogTimeFilter();
        var result = await BuildAnalysisResultAsync(
            sourceName,
            entries,
            fileInfos,
            filter,
            sw,
            progress,
            cancellationToken);

        return result;
    }

    public async Task<AnalysisResult> ReapplyRulesAsync(
        AnalysisResult existing,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        return await BuildAnalysisResultAsync(
            existing.SourceDisplayName,
            existing.AllParsedEntries.Count > 0 ? existing.AllParsedEntries : existing.Entries,
            existing.LoadedFiles,
            existing.ActiveTimeFilter.Clone(),
            sw,
            progress,
            cancellationToken);
    }

    public async Task<AnalysisResult> ApplyTimeFilterAsync(
        AnalysisResult existing,
        LogTimeFilter timeFilter,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        return await BuildAnalysisResultAsync(
            existing.SourceDisplayName,
            existing.AllParsedEntries.Count > 0 ? existing.AllParsedEntries : existing.Entries,
            existing.LoadedFiles,
            timeFilter.Clone(),
            sw,
            progress,
            cancellationToken);
    }

    private async Task<AnalysisResult> BuildAnalysisResultAsync(
        string sourceDisplayName,
        List<ApacheLogEntry> allParsedEntries,
        List<LoadedFileInfo> fileInfos,
        LogTimeFilter timeFilter,
        Stopwatch sw,
        IProgress<AnalysisProgress>? progress,
        CancellationToken cancellationToken)
    {
        var entries = timeFilter.Apply(allParsedEntries, out var filterSummary);
        var customRules = _ruleLoader.LoadRules();

        var detections = await Task.Run(
            () => _threatEngine.Analyze(entries, customRules, progress, cancellationToken),
            cancellationToken);

        progress?.Report(new AnalysisProgress("IP · URL · 상태 코드 · 시계열 통계 집계 중...", 86));

        var result = await Task.Run(() =>
        {
            var r = new AnalysisResult
            {
                SourceDisplayName = sourceDisplayName,
                LoadedFiles = fileInfos,
                AllParsedEntries = allParsedEntries,
                Entries = entries,
                Detections = detections,
                ActiveTimeFilter = timeFilter,
                ActiveTimeFilterSummary = filterSummary,
                CustomRulesLoadedCount = customRules.Count
            };

            if (entries.Count == 0)
                return r;

            long totalTraffic = 0;
            int err4xx = 0;
            int err5xx = 0;
            DateTimeOffset? firstTs = null;
            DateTimeOffset? lastTs = null;

            foreach (var e in entries)
            {
                totalTraffic += e.ResponseBytes;
                if (e.StatusCode is >= 400 and < 500) err4xx++;
                else if (e.StatusCode >= 500) err5xx++;

                if (e.Timestamp != default)
                {
                    if (!firstTs.HasValue || e.Timestamp < firstTs.Value) firstTs = e.Timestamp;
                    if (!lastTs.HasValue || e.Timestamp > lastTs.Value) lastTs = e.Timestamp;
                }
            }

            r.TotalTrafficBytes = totalTraffic;
            r.Error4xxCount = err4xx;
            r.Error5xxCount = err5xx;
            r.FirstTimestamp = firstTs;
            r.LastTimestamp = lastTs;

            r.IpStats = ComputeIpStats(entries);
            r.UrlStats = ComputeUrlStats(entries);
            r.StatusStats = ComputeStatusStats(entries);
            r.StatusGroups = ComputeStatusGroups(entries);
            r.Timeline = ComputeTimeline(entries, firstTs, lastTs);

            return r;
        }, cancellationToken);

        sw.Stop();
        result.ElapsedMilliseconds = sw.ElapsedMilliseconds;
        progress?.Report(new AnalysisProgress("분석 완료", 100));
        return result;
    }

    private static List<IpStatItem> ComputeIpStats(IReadOnlyList<ApacheLogEntry> entries)
    {
        var stats = entries
            .GroupBy(e => e.ClientIp)
            .Select(g =>
            {
                int total = g.Count();
                int c2 = 0, c3 = 0, c4 = 0, c5 = 0, threats = 0;
                long bytes = 0;
                DateTimeOffset first = default, last = default;
                ThreatSeverity? highestSev = null;
                var uniqueUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var uaCounts = new Dictionary<string, int>(StringComparer.Ordinal);

                foreach (var e in g)
                {
                    if (e.StatusCode is >= 200 and < 300) c2++;
                    else if (e.StatusCode is >= 300 and < 400) c3++;
                    else if (e.StatusCode is >= 400 and < 500) c4++;
                    else if (e.StatusCode >= 500) c5++;

                    if (e.IsThreat) threats++;
                    if (e.HighestThreatSeverity.HasValue &&
                        (!highestSev.HasValue || e.HighestThreatSeverity.Value > highestSev.Value))
                    {
                        highestSev = e.HighestThreatSeverity;
                    }

                    bytes += e.ResponseBytes;
                    uniqueUrls.Add(e.PathOnly);

                    if (e.Timestamp != default)
                    {
                        if (first == default || e.Timestamp < first) first = e.Timestamp;
                        if (last == default || e.Timestamp > last) last = e.Timestamp;
                    }

                    if (!string.IsNullOrEmpty(e.UserAgent) && e.UserAgent != "-")
                    {
                        uaCounts.TryGetValue(e.UserAgent, out var uac);
                        uaCounts[e.UserAgent] = uac + 1;
                    }
                }

                string topUa = uaCounts.Count > 0
                    ? uaCounts.MaxBy(kv => kv.Value).Key
                    : "-";

                return new IpStatItem
                {
                    IpAddress = g.Key,
                    RequestCount = total,
                    ThreatCount = threats,
                    Count2xx = c2,
                    Count3xx = c3,
                    Count4xx = c4,
                    Count5xx = c5,
                    ErrorRate = total > 0 ? (c4 + c5) * 100.0 / total : 0.0,
                    UniqueUrlCount = uniqueUrls.Count,
                    TotalBytes = bytes,
                    FirstSeen = first,
                    LastSeen = last,
                    TopUserAgent = topUa,
                    HighestSeverity = highestSev
                };
            })
            .OrderByDescending(x => x.RequestCount)
            .ThenByDescending(x => x.ThreatCount)
            .ToList();

        int maxReq = stats.FirstOrDefault()?.RequestCount ?? 1;
        for (int i = 0; i < stats.Count; i++)
        {
            stats[i].Rank = i + 1;
            stats[i].BarRatio = Math.Clamp((double)stats[i].RequestCount / Math.Max(1, maxReq), 0.02, 1.0);
        }

        return stats;
    }

    private static List<UrlStatItem> ComputeUrlStats(IReadOnlyList<ApacheLogEntry> entries)
    {
        var stats = entries
            .GroupBy(e => e.PathOnly)
            .Select(g =>
            {
                int total = g.Count();
                int c2 = 0, c3 = 0, c4 = 0, c5 = 0, threats = 0;
                long bytes = 0;
                var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var methods = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

                foreach (var e in g)
                {
                    if (e.StatusCode is >= 200 and < 300) c2++;
                    else if (e.StatusCode is >= 300 and < 400) c3++;
                    else if (e.StatusCode is >= 400 and < 500) c4++;
                    else if (e.StatusCode >= 500) c5++;
                    if (e.IsThreat) threats++;
                    bytes += e.ResponseBytes;
                    ips.Add(e.ClientIp);
                    methods.TryGetValue(e.Method, out var mc);
                    methods[e.Method] = mc + 1;
                }

                return new UrlStatItem
                {
                    Path = g.Key,
                    PrimaryMethod = methods.Count > 0 ? methods.MaxBy(kv => kv.Value).Key : "-",
                    RequestCount = total,
                    ThreatCount = threats,
                    UniqueIpCount = ips.Count,
                    Count2xx = c2,
                    Count3xx = c3,
                    Count4xx = c4,
                    Count5xx = c5,
                    ErrorRate = total > 0 ? (c4 + c5) * 100.0 / total : 0.0,
                    TotalBytes = bytes
                };
            })
            .OrderByDescending(x => x.RequestCount)
            .ThenByDescending(x => x.ThreatCount)
            .ToList();

        int maxReq = stats.FirstOrDefault()?.RequestCount ?? 1;
        for (int i = 0; i < stats.Count; i++)
        {
            stats[i].Rank = i + 1;
            stats[i].BarRatio = Math.Clamp((double)stats[i].RequestCount / Math.Max(1, maxReq), 0.02, 1.0);
        }

        return stats;
    }

    private static List<StatusCodeStatItem> ComputeStatusStats(IReadOnlyList<ApacheLogEntry> entries)
    {
        int total = Math.Max(1, entries.Count);
        var stats = entries
            .GroupBy(e => e.StatusCode)
            .Select(g =>
            {
                int count = g.Count();
                return new StatusCodeStatItem
                {
                    StatusCode = g.Key,
                    Category = g.Key switch
                    {
                        >= 500 => "5xx",
                        >= 400 => "4xx",
                        >= 300 => "3xx",
                        >= 200 => "2xx",
                        >= 100 => "1xx",
                        _ => "기타"
                    },
                    Description = GetStatusCodeDescription(g.Key),
                    Count = count,
                    Percentage = count * 100.0 / total,
                    ThreatCount = g.Count(e => e.IsThreat),
                    SampleUrl = g.GroupBy(e => e.PathOnly).OrderByDescending(x => x.Count()).First().Key
                };
            })
            .OrderByDescending(x => x.Count)
            .ToList();

        int maxCount = stats.FirstOrDefault()?.Count ?? 1;
        foreach (var s in stats)
            s.BarRatio = Math.Clamp((double)s.Count / Math.Max(1, maxCount), 0.02, 1.0);

        return stats;
    }

    private static List<StatusGroupSummary> ComputeStatusGroups(IReadOnlyList<ApacheLogEntry> entries)
    {
        int total = Math.Max(1, entries.Count);
        int c2 = entries.Count(e => e.StatusCode is >= 200 and < 300);
        int c3 = entries.Count(e => e.StatusCode is >= 300 and < 400);
        int c4 = entries.Count(e => e.StatusCode is >= 400 and < 500);
        int c5 = entries.Count(e => e.StatusCode >= 500);

        return
        [
            new StatusGroupSummary { GroupName = "2xx", Label = "2xx 정상 응답", Count = c2, Percentage = c2 * 100.0 / total, AccentHex = "#10B981" },
            new StatusGroupSummary { GroupName = "3xx", Label = "3xx 리다이렉션", Count = c3, Percentage = c3 * 100.0 / total, AccentHex = "#3B82F6" },
            new StatusGroupSummary { GroupName = "4xx", Label = "4xx 클라이언트 오류", Count = c4, Percentage = c4 * 100.0 / total, AccentHex = "#F59E0B" },
            new StatusGroupSummary { GroupName = "5xx", Label = "5xx 서버 오류", Count = c5, Percentage = c5 * 100.0 / total, AccentHex = "#EF4444" }
        ];
    }

    private static List<TimelineBucket> ComputeTimeline(
        IReadOnlyList<ApacheLogEntry> entries,
        DateTimeOffset? firstTs,
        DateTimeOffset? lastTs)
    {
        if (!firstTs.HasValue || !lastTs.HasValue)
            return [];

        var valid = entries.Where(e => e.Timestamp != default).ToList();
        if (valid.Count == 0)
            return [];

        var span = lastTs.Value - firstTs.Value;
        const int targetBuckets = 24;
        const double maxBarPixels = 104.0;

        long bucketTicks = span.TotalSeconds < 60
            ? TimeSpan.FromSeconds(Math.Max(5, Math.Ceiling(span.TotalSeconds / 12.0))).Ticks
            : Math.Max(TimeSpan.FromSeconds(10).Ticks, (long)Math.Ceiling((double)span.Ticks / targetBuckets));

        int bucketCount = span.Ticks == 0
            ? 1
            : Math.Clamp((int)Math.Ceiling((double)span.Ticks / bucketTicks) + 1, 1, 32);

        var buckets = new TimelineBucket[bucketCount];
        bool multiDay = span.TotalHours >= 36;

        for (int i = 0; i < bucketCount; i++)
        {
            var start = firstTs.Value.AddTicks(bucketTicks * i);
            var end = start.AddTicks(bucketTicks);
            buckets[i] = new TimelineBucket
            {
                BucketStart = start,
                Label = (i % 4 == 0 || bucketCount <= 10)
                    ? (multiDay ? start.ToString("MM-dd") : start.ToString("HH:mm"))
                    : string.Empty,
                FullRangeLabel = $"{start:yyyy-MM-dd HH:mm:ss} ~ {end:HH:mm:ss}"
            };
        }

        foreach (var e in valid)
        {
            int idx = span.Ticks == 0
                ? 0
                : Math.Clamp((int)((e.Timestamp - firstTs.Value).Ticks / bucketTicks), 0, bucketCount - 1);

            if (e.IsThreat)
                buckets[idx].ThreatCount++;
            else
                buckets[idx].NormalCount++;
        }

        int maxTotal = Math.Max(1, buckets.Max(b => b.TotalCount));
        foreach (var b in buckets)
        {
            b.NormalBarHeight = b.NormalCount > 0
                ? Math.Max(2.0, (double)b.NormalCount / maxTotal * maxBarPixels)
                : 0.0;
            b.ThreatBarHeight = b.ThreatCount > 0
                ? Math.Max(3.0, (double)b.ThreatCount / maxTotal * maxBarPixels)
                : 0.0;
        }

        return buckets.ToList();
    }

    public static string GetStatusCodeDescription(int code) => code switch
    {
        200 => "OK (정상 처리)",
        201 => "Created (생성됨)",
        204 => "No Content",
        206 => "Partial Content (부분 전송)",
        301 => "Moved Permanently (영구 이동)",
        302 => "Found (임시 이동)",
        304 => "Not Modified (캐시 유지)",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request (잘못된 요청)",
        401 => "Unauthorized (인증 실패)",
        403 => "Forbidden (접근 거부)",
        404 => "Not Found (리소스 없음)",
        405 => "Method Not Allowed (허용되지 않은 메서드)",
        408 => "Request Timeout",
        414 => "URI Too Long",
        429 => "Too Many Requests (요청 과다)",
        499 => "Client Closed Request",
        500 => "Internal Server Error (내부 서버 오류)",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => $"HTTP {code}"
    };
}
