using System.Text.RegularExpressions;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class ThreatDetectionEngine
{
    private sealed record SignatureRule(
        string Id,
        string Category,
        string ShortTag,
        string TitleTemplate,
        ThreatSeverity BaseSeverity,
        ThreatSeverity SuccessSeverity,
        string MitreAttack,
        Regex Pattern,
        Func<ApacheLogEntry, string> FieldSelector,
        Func<string, List<ApacheLogEntry>, string> DescriptionBuilder,
        Func<List<ApacheLogEntry>, string> RecommendationBuilder);

    private static readonly RegexOptions RxOpts = RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    private static readonly Regex GitStackRestRegex = new(
        @"^/rest/(user|repository|settings/general/webinterface)(/|$)", RxOpts);

    private static readonly Regex GitStackWebExploitRegex = new(
        @"/web/(exploit|shell|cmd|rce|backdoor|pwn)[a-z0-9_\-]*\.php|/web/index\.php\?p=[^&]*\.git", RxOpts);

    private static readonly Regex ThinkPhpOrDropperRegex = new(
        @"(invokefunction|call_user_func_array|vars\[\d+\]=shell_exec|vars\[\d+\]=system|pearcmd|\\x09hink|think\\app|\$\{jndi:|%24%7bjndi|(?:wget|curl)\s+https?://|chmod\s+(?:777|\+x)|/bin/(?:ba)?sh\b|cmd\.exe|powershell(?:\.exe)?\s|-enc\s+[a-z0-9+/=]{16,}|(?:;|\||&&)\s*(?:id|whoami|uname|cat\s+/etc/passwd|nc\s+-e))",
        RxOpts);

    private static readonly Regex MalwareUaRegex = new(
        @"\b(Yowai|Mirai|Mozi|Muhstik|Tsunami|XMRig)\b", RxOpts);

    private static readonly Regex WebShellRegex = new(
        @"(/(?:[a-z0-9_\-]*(?:exploit|webshell|backdoor|c99|r57|b374k|wso|alfa)[a-z0-9_\-]*|(?:shell|cmd|pwn|hack|up|eval|mini)[a-z0-9_\-]*)\.(?:php\d?|phtml|jsp|jspx|asp|aspx)\b|/(?:images?|img|uploads?|files?|media|avatars?|tmp)/[^/?]+\.(?:php\d?|phtml|jsp|jspx|asp|aspx)\b|[?&](?:cmd|exec|shell|system|passthru|eval)=|[?&](?:c|command)=(?:ls|id|whoami|uname|cat|pwd|dir|ipconfig|net|phpinfo)\b)",
        RxOpts);

    private static readonly Regex SqlInjectionRegex = new(
        @"(\bunion(?:\s|\+)+(?:all(?:\s|\+)+)?select\b|\bselect(?:\s|\+)+[^&]{1,50}(?:\s|\+)+from(?:\s|\+)|\binformation_schema\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor(?:\s|\+)+delay\b|\bpg_sleep\s*\(|(?:'|%27)\s*(?:or|and)\s+(?:'|%27)?\d+(?:'|%27)?\s*=\s*(?:'|%27)?\d+|\bor(?:\s|\+)+1\s*=\s*1\b|\bload_file\s*\(|\binto(?:\s|\+)+(?:out|dump)file\b|\bxp_cmdshell\b|\b(?:extractvalue|updatexml)\s*\()",
        RxOpts);

    private static readonly Regex PathTraversalRegex = new(
        @"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c|\.\.%5c|%252e%252e|/etc/passwd|/etc/shadow|/proc/self/environ|boot\.ini|win\.ini|php://(?:filter|input|expect)|file:///)",
        RxOpts);

    private static readonly Regex XssRegex = new(
        @"(<script\b|%3cscript|javascript:|on(?:error|load|mouseover|focus|click)\s*=|document\.cookie|alert\s*\(|fromcharcode\s*\()",
        RxOpts);

    private static readonly Regex SensitiveFileRegex = new(
        @"(^/\.env\b|/\.git(?:/|$)|/\.svn(?:/|$)|/\.ht(?:access|passwd)\b|wp-config\.php|phpinfo\.php|/server-status\b|/server-info\b|/actuator(?:/|$)|/web\.config\b|\.sql(?:\.gz)?$|\.bak$|\.old$|\.backup(?:/|$)|/id_rsa\b|/\.aws/credentials)",
        RxOpts);

    private static readonly Regex CmsAdminProbeRegex = new(
        @"(^/wp-login\.php\b|^/wp-admin(?:/|$)|^/xmlrpc\.php\b|^/phpmyadmin(?:/|$)|^/pma(?:/|$)|^/adminer(?:\.php)?\b|^/manager/html\b|^/solr/admin|^/cgi-bin/|/vendor/phpunit/|/autodiscover/autodiscover\.xml)",
        RxOpts);

    private static readonly Regex ScannerUaRegex = new(
        @"\b(sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|dirbuster|gobuster|ffuf|wfuzz|hydra|nuclei|wpscan|commix|havij|metasploit|w3af|netsparker|appscan|paros|grabber|qualys)\b",
        RxOpts);

    private static readonly Regex DangerousMethodRegex = new(
        @"^(PUT|DELETE|TRACE|TRACK|CONNECT|PROPFIND|MKCOL|COPY|MOVE)$", RxOpts);

    private static readonly Regex LoginPathRegex = new(
        @"/(login|signin|auth|session|wp-login|xmlrpc|admin/login|registration/login)", RxOpts);

    private static readonly Regex KnownGoodBotUaRegex = new(
        @"(Googlebot|bingbot|YandexBot|Baiduspider|DuckDuckBot|Slurp|Sogou|AhrefsBot|SemrushBot|Applebot|facebookexternalhit)",
        RxOpts);

    private readonly List<SignatureRule> _builtInRules;

    public ThreatDetectionEngine()
    {
        _builtInRules = BuildSignatureRules();
    }

    public List<ThreatDetection> Analyze(
        IReadOnlyList<ApacheLogEntry> entries,
        IReadOnlyList<CustomThreatRule>? customRules = null,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        // Clear previous tags when re-running rules
        foreach (var e in entries)
        {
            e.ThreatTags.Clear();
            e.HighestThreatSeverity = null;
        }

        var detections = new List<ThreatDetection>();
        if (entries.Count == 0)
            return detections;

        progress?.Report(new AnalysisProgress("공격 체인 및 시그니처 위협 탐지 중...", 60));

        // 1. Multi-stage Attack Chain Detection: GitStack CVE-2018-5955 RCE + WebShell
        var gitStackHandledIps = DetectGitStackRceChains(entries, detections);

        // 2. Built-in Signature Detections grouped by (RuleId, ClientIp)
        var sigBuckets = new Dictionary<(string RuleId, string Ip), List<ApacheLogEntry>>();

        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();

            foreach (var rule in _builtInRules)
            {
                // Avoid duplicate WebShell / DangerousMethod noise already captured by GitStack RCE chain
                if (gitStackHandledIps.Contains(entry.ClientIp) &&
                    (rule.Id is "SIG-WEBSHELL" or "SIG-DANGEROUS-METHOD") &&
                    (GitStackRestRegex.IsMatch(entry.PathOnly) || GitStackWebExploitRegex.IsMatch(entry.RawUrl)))
                {
                    continue;
                }

                var targetText = rule.FieldSelector(entry);
                if (string.IsNullOrEmpty(targetText) || targetText == "-")
                    continue;

                if (rule.Pattern.IsMatch(targetText))
                {
                    var key = (rule.Id, entry.ClientIp);
                    if (!sigBuckets.TryGetValue(key, out var list))
                    {
                        list = [];
                        sigBuckets[key] = list;
                    }
                    list.Add(entry);
                }
            }
        }

        foreach (var ((ruleId, ip), matchedEntries) in sigBuckets)
        {
            var rule = _builtInRules.First(r => r.Id == ruleId);
            bool hasSuccess = matchedEntries.Any(e => e.StatusCode is >= 200 and < 300);
            var severity = hasSuccess ? rule.SuccessSeverity : rule.BaseSeverity;

            // Escalate repeated high-volume attempts
            if (rule.Id == "SIG-XSS" && matchedEntries.Count >= 5 && severity < ThreatSeverity.High)
                severity = ThreatSeverity.High;
            if (rule.Id == "SIG-CMS-PROBE" && matchedEntries.Any(e => e.Method == "POST") && severity < ThreatSeverity.High)
                severity = ThreatSeverity.High;

            foreach (var e in matchedEntries)
                TagEntry(e, rule.ShortTag, severity);

            var topTargets = matchedEntries
                .Select(e => e.PathOnly)
                .GroupBy(p => p)
                .OrderByDescending(g => g.Count())
                .Take(3)
                .Select(g => g.Key)
                .ToList();

            var targetSummary = string.Join(", ", topTargets);
            var title = rule.TitleTemplate
                .Replace("{IP}", ip)
                .Replace("{TARGET}", topTargets.FirstOrDefault() ?? "-");

            detections.Add(new ThreatDetection
            {
                Id = $"{rule.Id}:{ip}",
                RuleId = rule.Id,
                Severity = severity,
                Category = rule.Category,
                Title = title,
                SourceIp = ip,
                TargetSummary = targetSummary,
                MitreAttack = rule.MitreAttack,
                StatusSummary = BuildStatusSummary(matchedEntries),
                Count = matchedEntries.Count,
                FirstSeen = matchedEntries.Min(e => e.Timestamp),
                LastSeen = matchedEntries.Max(e => e.Timestamp),
                Description = rule.DescriptionBuilder(ip, matchedEntries),
                Evidence = BuildEvidenceBullets(matchedEntries, maxItems: 8),
                Recommendation = rule.RecommendationBuilder(matchedEntries),
                RelatedLogIndices = matchedEntries.Select(e => e.GlobalIndex).Distinct().ToList()
            });
        }

        progress?.Report(new AnalysisProgress("행위 기반 이상 징후 상관 분석 중...", 72));

        // 3. Behavioral / Anomaly Detections per IP
        DetectBehavioralAnomalies(entries, detections, cancellationToken);

        // 4. Custom JSON Rules
        if (customRules is { Count: > 0 })
        {
            progress?.Report(new AnalysisProgress("사용자 정의 규칙 적용 중...", 80));
            ApplyCustomRules(entries, customRules, detections, cancellationToken);
        }

        // 5. Sort by Severity desc -> Count desc -> FirstSeen asc, assign sequential index
        detections.Sort((a, b) =>
        {
            int sev = b.Severity.CompareTo(a.Severity);
            if (sev != 0) return sev;
            int cnt = b.Count.CompareTo(a.Count);
            if (cnt != 0) return cnt;
            return a.FirstSeen.CompareTo(b.FirstSeen);
        });

        for (int i = 0; i < detections.Count; i++)
            detections[i].Index = i + 1;

        return detections;
    }

    private HashSet<string> DetectGitStackRceChains(
        IReadOnlyList<ApacheLogEntry> entries,
        List<ThreatDetection> detections)
    {
        var handledIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var byIp = entries.GroupBy(e => e.ClientIp);
        foreach (var group in byIp)
        {
            var ip = group.Key;
            var ipEntries = group.OrderBy(e => e.Timestamp).ThenBy(e => e.GlobalIndex).ToList();

            var restMutations = ipEntries
                .Where(e => GitStackRestRegex.IsMatch(e.PathOnly) && e.Method is "POST" or "DELETE" or "PUT")
                .ToList();
            var webExploits = ipEntries
                .Where(e => GitStackWebExploitRegex.IsMatch(e.RawUrl))
                .ToList();

            if (restMutations.Count == 0 || webExploits.Count == 0)
                continue;

            // Gather full chain logs for this IP
            var chainLogs = ipEntries
                .Where(e => GitStackRestRegex.IsMatch(e.PathOnly) || GitStackWebExploitRegex.IsMatch(e.RawUrl))
                .ToList();

            handledIps.Add(ip);
            foreach (var e in chainLogs)
                TagEntry(e, "GitStack RCE/웹셸 체인", ThreatSeverity.Critical);

            var webshellHits = webExploits.Where(e => e.PathOnly.EndsWith(".php", StringComparison.OrdinalIgnoreCase) && !e.PathOnly.EndsWith("index.php", StringComparison.OrdinalIgnoreCase)).ToList();
            var webshellPath = webshellHits.FirstOrDefault()?.PathOnly ?? webExploits.First().PathOnly;
            int webshell200Count = webshellHits.Count(e => e.StatusCode == 200);

            var evidence = new List<string>();
            foreach (var e in chainLogs.Take(12))
            {
                string stage = e.PathOnly.Contains("/rest/user", StringComparison.OrdinalIgnoreCase)
                    ? "계정 조작(REST API)"
                    : e.PathOnly.Contains("/rest/repository", StringComparison.OrdinalIgnoreCase)
                        ? "저장소/권한 조작(REST API)"
                        : e.PathOnly.Contains("index.php", StringComparison.OrdinalIgnoreCase)
                            ? "웹 인터페이스 트리거"
                            : "웹셸 원격 명령 실행";

                evidence.Add($"[{e.TimestampText}] {stage}: {e.Method} {e.RawUrl} → HTTP {e.StatusCode} ({e.ResponseBytesText})");
            }
            if (chainLogs.Count > 12)
                evidence.Add($"… 외 관련 체인 요청 {chainLogs.Count - 12}건 추가 관측됨");

            detections.Add(new ThreatDetection
            {
                Id = $"CHAIN-GITSTACK-RCE:{ip}",
                RuleId = "CHAIN-GITSTACK-RCE",
                Severity = ThreatSeverity.Critical,
                Category = "원격 코드 실행(RCE) 체인",
                Title = $"GitStack 원격 코드 실행 및 웹셸 감염 체인 의심: {ip} → {webshellPath}",
                SourceIp = ip,
                TargetSummary = $"/rest/user/, /rest/repository/, {webshellPath}",
                MitreAttack = "T1190 Exploit Public-Facing Application / T1505.003 Web Shell",
                StatusSummary = BuildStatusSummary(chainLogs),
                Count = chainLogs.Count,
                FirstSeen = chainLogs.First().Timestamp,
                LastSeen = chainLogs.Last().Timestamp,
                Description =
                    $"{ip}이(가) GitStack REST API(`/rest/user/`, `/rest/repository/` 등)에 인증 없이 접근해 계정·저장소를 생성/변경한 뒤 " +
                    $"`{webshellPath}` 웹셸에 반복 POST 요청을 수행했습니다. 이는 **GitStack CVE-2018-5955** 취약점을 악용해 웹셸을 업로드하고 원격 명령을 실행하는 전형적인 침해 체인입니다." +
                    (webshell200Count > 0
                        ? $" 특히 웹셸 경로에서 `HTTP 200` 응답이 {webshell200Count}회(최대 {webshellHits.Max(x => x.ResponseBytes):N0} B) 반환되어 실제 침해 및 명령 실행 성공 가능성이 매우 높습니다."
                        : string.Empty),
                Evidence = evidence,
                Recommendation =
                    $"피해 웹 서버를 즉시 네트워크에서 격리하고 `{webshellPath}` 등 비인가 웹셸 파일 및 무단 생성된 GitStack 계정·저장소(`rce` 등)를 점검/삭제하십시오. " +
                    "이후 메모리·디스크 포렌식을 통해 추가 백도어 및 측면 이동 여부를 확인하고, GitStack REST API 외부 노출을 즉시 차단해야 합니다.",
                RelatedLogIndices = chainLogs.Select(e => e.GlobalIndex).Distinct().ToList()
            });
        }

        return handledIps;
    }

    private void DetectBehavioralAnomalies(
        IReadOnlyList<ApacheLogEntry> entries,
        List<ThreatDetection> detections,
        CancellationToken cancellationToken)
    {
        foreach (var group in entries.GroupBy(e => e.ClientIp))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var ip = group.Key;
            var ipEntries = group.OrderBy(e => e.Timestamp).ThenBy(e => e.GlobalIndex).ToList();

            // A. Brute Force / Repeated 401 or Login POST bursts
            var auth401 = ipEntries.Where(e => e.StatusCode == 401).ToList();
            var loginPosts = ipEntries.Where(e => e.Method == "POST" && LoginPathRegex.IsMatch(e.PathOnly)).ToList();
            if (auth401.Count >= 5 || loginPosts.Count >= 8)
            {
                var combined = auth401.Concat(loginPosts).DistinctBy(e => e.GlobalIndex).OrderBy(e => e.Timestamp).ToList();
                var sev = (auth401.Count >= 20 || loginPosts.Count >= 20) ? ThreatSeverity.Critical : ThreatSeverity.High;
                foreach (var e in combined) TagEntry(e, "무차별 대입 의심", sev);

                detections.Add(new ThreatDetection
                {
                    Id = $"BEHAV-BRUTEFORCE:{ip}",
                    RuleId = "BEHAV-BRUTEFORCE",
                    Severity = sev,
                    Category = "무차별 대입 / 인증 공격",
                    Title = $"반복 인증 실패 및 로그인 무차별 대입 의심: {ip} ({combined.Count}건)",
                    SourceIp = ip,
                    TargetSummary = string.Join(", ", combined.Select(e => e.PathOnly).Distinct().Take(3)),
                    MitreAttack = "T1110 Brute Force / T1110.001 Password Guessing",
                    StatusSummary = BuildStatusSummary(combined),
                    Count = combined.Count,
                    FirstSeen = combined.First().Timestamp,
                    LastSeen = combined.Last().Timestamp,
                    Description =
                        $"{ip}에서 짧은 시간 동안 HTTP 401 인증 실패({auth401.Count}건) 또는 로그인 엔드포인트 POST 시도({loginPosts.Count}건)가 반복적으로 관측되었습니다. " +
                        "계정 탈취를 노린 패스워드 추측(Brute Force) 또는 크리덴셜 스터핑 공격일 가능성이 높습니다.",
                    Evidence = BuildEvidenceBullets(combined, 8),
                    Recommendation =
                        $"방화벽/WAF에서 {ip}의 로그인 엔드포인트 접근을 제한(Rate Limiting 또는 Fail2ban 차단)하고, 대상 계정의 로그인 성공 이력 및 비밀번호 변경 여부를 확인하십시오.",
                    RelatedLogIndices = combined.Select(e => e.GlobalIndex).ToList()
                });
            }

            // B. Directory Enumeration / High 404 or 403 Scanning
            var notFoundUnique = ipEntries.Where(e => e.StatusCode == 404).ToList();
            int unique404Paths = notFoundUnique.Select(e => e.PathOnly).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (unique404Paths >= 15)
            {
                var sev = unique404Paths >= 60 ? ThreatSeverity.High : ThreatSeverity.Medium;
                foreach (var e in notFoundUnique) TagEntry(e, "디렉터리 스캔(404)", sev);

                detections.Add(new ThreatDetection
                {
                    Id = $"BEHAV-404-SCAN:{ip}",
                    RuleId = "BEHAV-404-SCAN",
                    Severity = sev,
                    Category = "정찰 / 디렉터리 열거",
                    Title = $"다수 경로 탐색(404 스캔) 의심: {ip} (고유 경로 {unique404Paths}개 / 총 {notFoundUnique.Count}건)",
                    SourceIp = ip,
                    TargetSummary = string.Join(", ", notFoundUnique.Select(e => e.PathOnly).Distinct().Take(4)),
                    MitreAttack = "T1595.003 Active Scanning: Wordlist Scanning",
                    StatusSummary = BuildStatusSummary(notFoundUnique),
                    Count = notFoundUnique.Count,
                    FirstSeen = notFoundUnique.First().Timestamp,
                    LastSeen = notFoundUnique.Last().Timestamp,
                    Description =
                        $"{ip}가 존재하지 않는 서로 다른 경로 {unique404Paths}개(총 {notFoundUnique.Count}건)를 연속적으로 요청하여 HTTP 404 응답을 유발했습니다. " +
                        "숨겨진 관리자 페이지, 백업 파일 또는 취약한 엔드포인트를 찾기 위한 자동화 디렉터리 열거(Directory Bruteforce) 정찰 행위로 판단됩니다.",
                    Evidence = BuildEvidenceBullets(notFoundUnique, 8),
                    Recommendation =
                        "해당 IP의 이후 200 OK 응답 이력을 교차 확인하여 실제 노출된 민감 경로가 없는지 점검하고, 비정상 404 다량 유발 IP에 대한 자동 차단 정책(WAF/Fail2ban)을 적용하십시오.",
                    RelatedLogIndices = notFoundUnique.Select(e => e.GlobalIndex).ToList()
                });
            }

            // C. Repeated 403 Forbidden Access Attempts
            var forbidden = ipEntries.Where(e => e.StatusCode == 403).ToList();
            if (forbidden.Count >= 15)
            {
                bool isKnownBot = forbidden.Any(e => KnownGoodBotUaRegex.IsMatch(e.UserAgent));
                var sev = isKnownBot ? ThreatSeverity.Low : (forbidden.Count >= 50 ? ThreatSeverity.High : ThreatSeverity.Medium);
                foreach (var e in forbidden) TagEntry(e, "접근 거부(403) 반복", sev);

                detections.Add(new ThreatDetection
                {
                    Id = $"BEHAV-403-REPEAT:{ip}",
                    RuleId = "BEHAV-403-REPEAT",
                    Severity = sev,
                    Category = "접근 통제 위반 시도",
                    Title = $"반복 403 접근 거부 관측: {ip} ({forbidden.Count}건{(isKnownBot ? ", 크롤러/봇 UA" : "")})",
                    SourceIp = ip,
                    TargetSummary = string.Join(", ", forbidden.Select(e => e.PathOnly).Distinct().Take(3)),
                    MitreAttack = "T1595 Active Scanning / T1190 Exploit Public-Facing Application",
                    StatusSummary = BuildStatusSummary(forbidden),
                    Count = forbidden.Count,
                    FirstSeen = forbidden.First().Timestamp,
                    LastSeen = forbidden.Last().Timestamp,
                    Description =
                        $"{ip}에서 접근이 금지된 리소스 또는 WAF/서버 정책에 의해 차단된 요청(HTTP 403)이 총 {forbidden.Count}회 반복 발생했습니다." +
                        (isKnownBot
                            ? " User-Agent 상 검색/수집 봇으로 식별되나 차단 정책을 무시하고 지속 접근 중이므로 리버스 DNS 검증 및 차단 유지 여부를 확인해야 합니다."
                            : " 권한 우회 시도나 차단된 스크래퍼·공격자의 지속적인 탐색 행위일 가능성이 있습니다."),
                    Evidence = BuildEvidenceBullets(forbidden, 8),
                    Recommendation =
                        "403 차단 사유(WAF 룰, .htaccess, 권한 제한)를 확인하고, 정당한 크롤러가 아닌 경우 IP 대역 차단 또는 속도 제한을 적용하십시오.",
                    RelatedLogIndices = forbidden.Select(e => e.GlobalIndex).ToList()
                });
            }

            // D. Server 5xx Error Spike triggered by single IP
            var serverErrors = ipEntries.Where(e => e.StatusCode >= 500).ToList();
            if (serverErrors.Count >= 5)
            {
                var sev = serverErrors.Count >= 15 ? ThreatSeverity.High : ThreatSeverity.Medium;
                foreach (var e in serverErrors) TagEntry(e, "서버 오류(5xx) 유발", sev);

                detections.Add(new ThreatDetection
                {
                    Id = $"BEHAV-5XX-SPIKE:{ip}",
                    RuleId = "BEHAV-5XX-SPIKE",
                    Severity = sev,
                    Category = "서버 오류 / 퍼징 이상",
                    Title = $"단일 IP 서버 내부 오류(5xx) 집중 유발: {ip} ({serverErrors.Count}건)",
                    SourceIp = ip,
                    TargetSummary = string.Join(", ", serverErrors.Select(e => e.PathOnly).Distinct().Take(3)),
                    MitreAttack = "T1499 Endpoint Denial of Service / T1190 Exploit Public-Facing Application",
                    StatusSummary = BuildStatusSummary(serverErrors),
                    Count = serverErrors.Count,
                    FirstSeen = serverErrors.First().Timestamp,
                    LastSeen = serverErrors.Last().Timestamp,
                    Description =
                        $"{ip}의 요청으로 인해 서버에서 HTTP 5xx(내부 서버 오류)가 {serverErrors.Count}회 발생했습니다. " +
                        "애플리케이션 취약점 퍼징(Fuzzing), 비정상 입력값 주입, 또는 리소스 고갈로 인한 서비스 장애 징후일 수 있습니다.",
                    Evidence = BuildEvidenceBullets(serverErrors, 8),
                    Recommendation =
                        "Apache `error.log` 및 백엔드 애플리케이션 스택 트레이스를 확인하여 예외 원인을 분석하고, 입력값 검증 강화 및 비정상 요청 IP 차단을 검토하십시오.",
                    RelatedLogIndices = serverErrors.Select(e => e.GlobalIndex).ToList()
                });
            }

            // E. Burst / High-Rate HTTP Flood Detection (Sliding 60-second window)
            if (ipEntries.Count >= 80 && ipEntries[0].Timestamp != default)
            {
                int bestCount = 0;
                int bestStart = 0;
                int bestEnd = 0;
                int left = 0;

                for (int right = 0; right < ipEntries.Count; right++)
                {
                    while (left < right && (ipEntries[right].Timestamp - ipEntries[left].Timestamp).TotalSeconds > 60)
                        left++;

                    int windowSize = right - left + 1;
                    if (windowSize > bestCount)
                    {
                        bestCount = windowSize;
                        bestStart = left;
                        bestEnd = right;
                    }
                }

                if (bestCount >= 80)
                {
                    var burstLogs = ipEntries.GetRange(bestStart, bestEnd - bestStart + 1);
                    bool isKnownBot = burstLogs.Any(e => KnownGoodBotUaRegex.IsMatch(e.UserAgent));
                    var sev = isKnownBot
                        ? ThreatSeverity.Low
                        : (bestCount >= 180 ? ThreatSeverity.High : ThreatSeverity.Medium);

                    foreach (var e in burstLogs) TagEntry(e, "단시간 대량 요청", sev);

                    detections.Add(new ThreatDetection
                    {
                        Id = $"BEHAV-RATE-BURST:{ip}",
                        RuleId = "BEHAV-RATE-BURST",
                        Severity = sev,
                        Category = "비정상 트래픽 / DoS 의심",
                        Title = $"단시간 대량 요청 급증(1분 내 {bestCount}건): {ip}{(isKnownBot ? " [봇/크롤러]" : "")}",
                        SourceIp = ip,
                        TargetSummary = string.Join(", ", burstLogs.Select(e => e.PathOnly).Distinct().Take(3)),
                        MitreAttack = "T1498 Network Denial of Service / T1499.002 Service Exhaustion Flood",
                        StatusSummary = BuildStatusSummary(burstLogs),
                        Count = bestCount,
                        FirstSeen = burstLogs.First().Timestamp,
                        LastSeen = burstLogs.Last().Timestamp,
                        Description =
                            $"{ip}에서 60초 이내에 {bestCount}건의 집중 요청이 발생했습니다(전체 누적 {ipEntries.Count}건). " +
                            (isKnownBot
                                ? "User-Agent 상 알려진 검색/수집 봇으로 표기되어 있으나 과도한 크롤링이 서버 부하를 유발할 수 있으며, UA 위조 가능성도 점검해야 합니다."
                                : "애플리케이션 계층 HTTP Flood(DoS), 자동화 스크래핑 또는 취약점 스캐닝으로 인한 과부하 위험이 있습니다."),
                        Evidence = BuildEvidenceBullets(burstLogs, 8),
                        Recommendation =
                            "Apache `mod_evasive` / `mod_ratelimit` 또는 WAF Rate Limiting으로 IP당 분당 요청 임계치를 설정하고, 정당한 크롤러인 경우 `robots.txt`의 Crawl-delay 설정 및 역방향 DNS 검증을 수행하십시오.",
                        RelatedLogIndices = burstLogs.Select(e => e.GlobalIndex).ToList()
                    });
                }
            }
        }
    }

    private void ApplyCustomRules(
        IReadOnlyList<ApacheLogEntry> entries,
        IReadOnlyList<CustomThreatRule> customRules,
        List<ThreatDetection> detections,
        CancellationToken cancellationToken)
    {
        foreach (var rule in customRules)
        {
            Regex regex;
            try
            {
                regex = new Regex(rule.Pattern, RxOpts, TimeSpan.FromSeconds(1));
            }
            catch
            {
                continue;
            }

            var grouped = new Dictionary<string, List<ApacheLogEntry>>();
            foreach (var entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string value = rule.TargetField.ToLowerInvariant() switch
                {
                    "useragent" or "ua" => entry.UserAgent,
                    "referer" => entry.Referer,
                    "method" => entry.Method,
                    "rawline" => entry.RawLine,
                    _ => $"{entry.RawUrl} {entry.DecodedUrl}"
                };

                if (string.IsNullOrEmpty(value) || value == "-")
                    continue;

                bool matched;
                try { matched = regex.IsMatch(value); }
                catch (RegexMatchTimeoutException) { matched = false; }

                if (matched)
                {
                    if (!grouped.TryGetValue(entry.ClientIp, out var list))
                    {
                        list = [];
                        grouped[entry.ClientIp] = list;
                    }
                    list.Add(entry);
                }
            }

            foreach (var (ip, list) in grouped)
            {
                foreach (var e in list)
                    TagEntry(e, rule.Name, rule.Severity);

                var target = string.Join(", ", list.Select(e => e.PathOnly).Distinct().Take(3));
                detections.Add(new ThreatDetection
                {
                    Id = $"CUSTOM:{rule.Id}:{ip}",
                    RuleId = rule.Id,
                    Severity = rule.Severity,
                    Category = string.IsNullOrWhiteSpace(rule.Category) ? "사용자 정의 규칙" : rule.Category,
                    Title = $"[{rule.Id}] {rule.Name}: {ip}",
                    SourceIp = ip,
                    TargetSummary = target,
                    MitreAttack = rule.MitreAttack,
                    StatusSummary = BuildStatusSummary(list),
                    Count = list.Count,
                    FirstSeen = list.Min(e => e.Timestamp),
                    LastSeen = list.Max(e => e.Timestamp),
                    Description = string.IsNullOrWhiteSpace(rule.DescriptionTemplate)
                        ? $"{ip}에서 사용자 정의 탐지 규칙({rule.Name})에 일치하는 요청 {list.Count}건이 탐지되었습니다."
                        : rule.DescriptionTemplate.Replace("{IP}", ip).Replace("{TARGET}", target),
                    Evidence = BuildEvidenceBullets(list, 8),
                    Recommendation = string.IsNullOrWhiteSpace(rule.Recommendation)
                        ? "해당 IP의 요청 상세 내역과 서버 응답을 검토하고, 악성 행위로 확인되면 방화벽/WAF에서 즉시 차단하십시오."
                        : rule.Recommendation,
                    RelatedLogIndices = list.Select(e => e.GlobalIndex).Distinct().ToList()
                });
            }
        }
    }

    private static List<SignatureRule> BuildSignatureRules() =>
    [
        new SignatureRule(
            Id: "SIG-RCE-CMD",
            Category: "원격 코드 실행(RCE)",
            ShortTag: "원격 코드 실행(RCE)",
            TitleTemplate: "원격 코드 실행(RCE) / 악성코드 다운로드 시도: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.Critical,
            SuccessSeverity: ThreatSeverity.Critical,
            MitreAttack: "T1190 Exploit Public-Facing Application / T1059 Command & Scripting Interpreter",
            Pattern: ThinkPhpOrDropperRegex,
            FieldSelector: e => $"{e.RawUrl} {e.DecodedUrl}",
            DescriptionBuilder: (ip, logs) =>
            {
                bool has200 = logs.Any(l => l.StatusCode is >= 200 and < 300);
                bool hasDropper = logs.Any(l => l.RawUrl.Contains("wget", StringComparison.OrdinalIgnoreCase) || l.RawUrl.Contains("curl", StringComparison.OrdinalIgnoreCase));
                bool hasThinkPhp = logs.Any(l => l.RawUrl.Contains("invokefunction", StringComparison.OrdinalIgnoreCase));
                var ua = logs.Select(l => l.UserAgent).FirstOrDefault(u => u != "-") ?? "-";
                return $"{ip}에서 " +
                    (hasThinkPhp ? "ThinkPHP 프레임워크 원격 코드 실행 취약점(`invokefunction` / `call_user_func_array`)을 악용하고 " : "OS 명령어 실행 페이로드를 삽입하여 ") +
                    (hasDropper ? "외부 악성 바이너리를 다운로드·실행(`wget`/`chmod`)하려는 시도가 탐지되었습니다. " : "서버 내 임의 명령 실행을 시도했습니다. ") +
                    (ua != "-" ? $"(관측 User-Agent: `{ua}`) " : string.Empty) +
                    (has200
                        ? "응답 중 `HTTP 200`이 포함되어 있어 실제 명령 실행 성공 가능성을 즉시 검증해야 합니다."
                        : "이번 요청은 서버에서 오류 응답(400/403/404 등)으로 처리되었으나, 동일 공격자의 후속 침투 시도에 대비해야 합니다.");
            },
            RecommendationBuilder: logs =>
                logs.Any(l => l.StatusCode is >= 200 and < 300)
                    ? "서버를 즉시 격리하고 `/tmp` 등 임시 폴더의 악성 바이너리 생성 여부, 아웃바운드 C2 연결, 비정상 프로세스를 긴급 점검하십시오. 취약한 프레임워크(ThinkPHP/Log4j 등)를 즉시 패치하십시오."
                    : "공격자 IP와 페이로드 내 악성코드 유포 서버 IP를 방화벽에서 차단하고, 웹 프레임워크 보안 패치 및 WAF RCE 차단 룰이 최신 상태인지 점검하십시오."
        ),
        new SignatureRule(
            Id: "SIG-MALWARE-UA",
            Category: "악성 봇넷 / 유입 시도",
            ShortTag: "악성 봇넷 UA",
            TitleTemplate: "알려진 악성 봇넷/익스플로잇 User-Agent 탐지: {IP}",
            BaseSeverity: ThreatSeverity.High,
            SuccessSeverity: ThreatSeverity.Critical,
            MitreAttack: "T1588.001 Obtain Capabilities: Malware / T1190 Exploit Public-Facing Application",
            Pattern: MalwareUaRegex,
            FieldSelector: e => e.UserAgent,
            DescriptionBuilder: (ip, logs) =>
            {
                var uas = string.Join(", ", logs.Select(l => l.UserAgent).Distinct().Take(3));
                return $"{ip}에서 IoT/웹 서버 감염용 봇넷(Yowai/Mirai 계열 등)과 연관된 악성 User-Agent(`{uas}`)로 요청이 유입되었습니다. " +
                       "자동화된 취약점 익스플로잇 및 악성 페이로드 드롭을 시도하는 봇넷 노드로 판단됩니다.";
            },
            RecommendationBuilder: _ =>
                "해당 출발지 IP를 방화벽/IPS에서 차단하고, 동일 IP가 전송한 전체 요청 중 200 OK 응답이나 페이로드 다운로드 흔적이 없는지 확인하십시오."
        ),
        new SignatureRule(
            Id: "SIG-WEBSHELL",
            Category: "웹셸 의심",
            ShortTag: "웹셸 접근 의심",
            TitleTemplate: "웹셸(WebShell) 접근 또는 실행 시도: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.High,
            SuccessSeverity: ThreatSeverity.Critical,
            MitreAttack: "T1505.003 Server Software Component: Web Shell",
            Pattern: WebShellRegex,
            FieldSelector: e => $"{e.RawUrl} {e.DecodedUrl}",
            DescriptionBuilder: (ip, logs) =>
            {
                bool has200 = logs.Any(l => l.StatusCode is >= 200 and < 300);
                return has200
                    ? $"{ip}에서 웹셸로 의심되는 스크립트 경로에 접근하여 `HTTP 200` 정상 응답을 수신했습니다. 이미 서버에 웹셸이 업로드되어 원격 명령 실행(백도어) 통로로 악용되고 있을 가능성이 매우 높습니다."
                    : $"{ip}에서 알려진 웹셸 파일명 또는 명령 실행 파라미터(`cmd=`, `exec=` 등)를 대상으로 탐색 요청을 보냈습니다. 다행히 200 응답은 없으나 파일 업로드 취약점 악용 시도에 주의해야 합니다.";
            },
            RecommendationBuilder: logs =>
                logs.Any(l => l.StatusCode is >= 200 and < 300)
                    ? "웹 루트 디렉터리에서 해당 스크립트 파일을 즉시 채증 후 제거하고, 파일 생성 시각을 기준으로 최초 침투 경로(파일 업로드/RCE 취약점)를 역추적하십시오."
                    : "웹 루트 내 비인가 스크립트 파일 존재 여부를 점검하고, 업로드 디렉터리의 스크립트 실행 권한(PHP/JSP/ASP)을 제거하십시오."
        ),
        new SignatureRule(
            Id: "SIG-SQLI",
            Category: "SQL 인젝션",
            ShortTag: "SQL 인젝션",
            TitleTemplate: "SQL 인젝션(SQLi) 공격 시도: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.High,
            SuccessSeverity: ThreatSeverity.Critical,
            MitreAttack: "T1190 Exploit Public-Facing Application",
            Pattern: SqlInjectionRegex,
            FieldSelector: e => $"{e.RawUrl} {e.DecodedUrl}",
            DescriptionBuilder: (ip, logs) =>
            {
                bool has200 = logs.Any(l => l.StatusCode is >= 200 and < 300);
                return $"{ip}에서 SQL 구문 조작 페이로드(`UNION SELECT`, `SLEEP()`, `OR 1=1`, `information_schema` 등)를 포함한 요청 {logs.Count}건이 탐지되었습니다. " +
                       "데이터베이스 구조 탈취, 인증 우회 또는 민감 데이터 유출을 노린 SQL 인젝션 공격입니다." +
                       (has200 ? " 일부 요청에서 `HTTP 200` 응답이 반환되어 응답 크기 변화 및 DB 오류 여부를 반드시 점검해야 합니다." : string.Empty);
            },
            RecommendationBuilder: _ =>
                "대상 엔드포인트에서 Prepared Statement(파라미터 바인딩) 적용 여부를 즉시 점검하고, WAF SQLi 차단 정책을 활성화하며 DB 감사 로그에서 비정상 쿼리 실행 여부를 확인하십시오."
        ),
        new SignatureRule(
            Id: "SIG-LFI-TRAVERSAL",
            Category: "경로 탐색 / LFI",
            ShortTag: "경로 탐색(LFI)",
            TitleTemplate: "디렉터리 경로 탐색(Path Traversal / LFI) 시도: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.High,
            SuccessSeverity: ThreatSeverity.Critical,
            MitreAttack: "T1083 File and Directory Discovery / T1190 Exploit Public-Facing Application",
            Pattern: PathTraversalRegex,
            FieldSelector: e => $"{e.RawUrl} {e.DecodedUrl}",
            DescriptionBuilder: (ip, logs) =>
            {
                bool has200 = logs.Any(l => l.StatusCode is >= 200 and < 300);
                return $"{ip}에서 상위 디렉터리 이동 시퀀스(`../`, `%2e%2e%2f`) 또는 시스템 민감 파일(`/etc/passwd`, `win.ini`, `php://filter` 등) 접근을 시도했습니다." +
                       (has200 ? " `HTTP 200` 응답이 확인되어 서버 내부 파일이 실제로 노출되었을 위험이 있습니다." : string.Empty);
            },
            RecommendationBuilder: _ =>
                "파일 경로를 받는 파라미터에서 상대 경로(`..`)와 프로토콜 래퍼(`php://`, `file://`)를 차단하고, 정해진 기준 디렉터리 내 파일만 허용하도록 화이트리스트 검증을 적용하십시오."
        ),
        new SignatureRule(
            Id: "SIG-XSS",
            Category: "XSS 공격",
            ShortTag: "XSS 시도",
            TitleTemplate: "크로스사이트 스크립팅(XSS) 페이로드 탐지: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.Medium,
            SuccessSeverity: ThreatSeverity.High,
            MitreAttack: "T1189 Drive-by Compromise / T1059.007 JavaScript",
            Pattern: XssRegex,
            FieldSelector: e => $"{e.RawUrl} {e.DecodedUrl}",
            DescriptionBuilder: (ip, logs) =>
                $"{ip}에서 `<script>`, `javascript:`, 이벤트 핸들러(`onerror=`, `onload=`) 등 악성 스크립트 삽입 페이로드를 포함한 요청 {logs.Count}건이 탐지되었습니다. " +
                "사용자 세션 쿠키 탈취 또는 악성 리다이렉션을 유발하려는 XSS 공격 시도입니다.",
            RecommendationBuilder: _ =>
                "입력값 검증 및 HTML 출력 인코딩을 적용하고, 쿠키에 `HttpOnly`/`Secure` 속성과 `Content-Security-Policy(CSP)` 헤더를 설정하십시오."
        ),
        new SignatureRule(
            Id: "SIG-SENSITIVE-FILE",
            Category: "민감 파일 노출/탐색",
            ShortTag: "민감 파일 접근",
            TitleTemplate: "민감 설정·백업 파일 탐색/노출 의심: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.Medium,
            SuccessSeverity: ThreatSeverity.High,
            MitreAttack: "T1552.001 Credentials In Files / T1083 File and Directory Discovery",
            Pattern: SensitiveFileRegex,
            FieldSelector: e => e.PathOnly,
            DescriptionBuilder: (ip, logs) =>
            {
                var exposed = logs.Where(l => l.StatusCode is >= 200 and < 300).Select(l => l.PathOnly).Distinct().ToList();
                return exposed.Count > 0
                    ? $"{ip}가 민감 설정·백업 경로({string.Join(", ", exposed.Take(3))})에 접근하여 **`HTTP 200` 정상 응답**을 받았습니다. 소스코드, 자격 증명 또는 백업 아카이브가 외부에 직접 노출되어 있을 가능성이 높습니다."
                    : $"{ip}가 `.env`, `.git`, 백업 파일(`.bak`/`.backup`), `wp-config.php` 등 민감 파일 존재 여부를 탐색했습니다({logs.Count}건).";
            },
            RecommendationBuilder: logs =>
                logs.Any(l => l.StatusCode is >= 200 and < 300)
                    ? "노출된 백업/설정 파일 및 디렉터리 인덱싱(`Options -Indexes`)을 즉시 제거·차단하고, 해당 파일에 포함된 API 키·DB 비밀번호 등 자격 증명을 전면 교체하십시오."
                    : "Apache 설정에서 숨김 파일(`.*`), 백업 파일(`.bak`, `.sql`, `.backup`) 및 `server-status` 외부 접근이 모두 차단(403/404)되어 있는지 점검하십시오."
        ),
        new SignatureRule(
            Id: "SIG-CMS-PROBE",
            Category: "관리자/CMS 탐색",
            ShortTag: "관리자/CMS 탐색",
            TitleTemplate: "관리자 페이지 및 CMS 취약 경로 탐색: {IP} → {TARGET}",
            BaseSeverity: ThreatSeverity.Low,
            SuccessSeverity: ThreatSeverity.High,
            MitreAttack: "T1595.002 Vulnerability Scanning",
            Pattern: CmsAdminProbeRegex,
            FieldSelector: e => e.PathOnly,
            DescriptionBuilder: (ip, logs) =>
            {
                bool has200 = logs.Any(l => l.StatusCode is >= 200 and < 300);
                return $"{ip}에서 WordPress(`/wp-login.php`, `/xmlrpc.php`), phpMyAdmin, 관리자 콘솔 등 주요 공격 표적 경로에 대한 탐색 요청 {logs.Count}건이 관측되었습니다." +
                       (has200 ? " 일부 관리자 경로에서 `HTTP 200` 응답이 반환되어 외부 접근 통제 점검이 필요합니다." : " 대상 경로가 존재하지 않아 404/403으로 차단되었습니다.");
            },
            RecommendationBuilder: _ =>
                "실제 운영 중인 관리자 페이지가 있다면 허용 IP(ACL/VPN)로만 접근을 제한하고, 불필요한 CMS/phpMyAdmin 경로는 외부에서 비활성화하십시오."
        ),
        new SignatureRule(
            Id: "SIG-SCANNER-UA",
            Category: "취약점 스캐너",
            ShortTag: "취약점 스캐너",
            TitleTemplate: "자동화 취약점 스캐너 도구 활동 탐지: {IP}",
            BaseSeverity: ThreatSeverity.High,
            SuccessSeverity: ThreatSeverity.High,
            MitreAttack: "T1595.002 Active Scanning: Vulnerability Scanning",
            Pattern: ScannerUaRegex,
            FieldSelector: e => e.UserAgent,
            DescriptionBuilder: (ip, logs) =>
            {
                var uas = string.Join(", ", logs.Select(l => l.UserAgent).Distinct().Take(3));
                return $"{ip}에서 자동화 보안 스캐너/공격 도구(`{uas}`)의 User-Agent가 포함된 요청 {logs.Count}건이 탐지되었습니다. " +
                       "웹 서버의 알려진 취약점과 설정 오류를 수집하려는 사전 공격 단계입니다.";
            },
            RecommendationBuilder: _ =>
                "인가된 내부 보안 점검이 아닌 경우 즉시 해당 IP를 차단하고, 스캐너가 `HTTP 200` 응답을 받은 경로에 취약점이 존재하는지 확인하십시오."
        ),
        new SignatureRule(
            Id: "SIG-DANGEROUS-METHOD",
            Category: "위험 HTTP 메서드",
            ShortTag: "위험 HTTP 메서드",
            TitleTemplate: "비정상/위험 HTTP 메서드 사용 탐지: {IP} ({TARGET})",
            BaseSeverity: ThreatSeverity.Medium,
            SuccessSeverity: ThreatSeverity.High,
            MitreAttack: "T1190 Exploit Public-Facing Application",
            Pattern: DangerousMethodRegex,
            FieldSelector: e => e.Method,
            DescriptionBuilder: (ip, logs) =>
            {
                var methods = string.Join(", ", logs.Select(l => l.Method).Distinct());
                return $"{ip}에서 일반 웹 브라우징에 불필요한 위험 HTTP 메서드(`{methods}`) 요청 {logs.Count}건이 발생했습니다. " +
                       "임의 파일 업로드(PUT), 삭제(DELETE), 프록시 악용(CONNECT), XST(TRACE) 시도일 수 있습니다.";
            },
            RecommendationBuilder: _ =>
                "Apache 설정(`<LimitExcept GET POST HEAD>` 등)을 통해 서비스에 불필요한 HTTP 메서드(`TRACE`, `PUT`, `DELETE`, `CONNECT`)를 비활성화하십시오."
        )
    ];

    private static void TagEntry(ApacheLogEntry entry, string tag, ThreatSeverity severity)
    {
        if (!entry.ThreatTags.Contains(tag))
            entry.ThreatTags.Add(tag);

        if (!entry.HighestThreatSeverity.HasValue || severity > entry.HighestThreatSeverity.Value)
            entry.HighestThreatSeverity = severity;
    }

    private static string BuildStatusSummary(IReadOnlyList<ApacheLogEntry> logs)
    {
        return string.Join(", ",
            logs.GroupBy(e => e.StatusCode)
                .OrderByDescending(g => g.Count())
                .Take(4)
                .Select(g => $"HTTP {g.Key} ({g.Count()}건)"));
    }

    private static List<string> BuildEvidenceBullets(IReadOnlyList<ApacheLogEntry> logs, int maxItems)
    {
        var bullets = new List<string>();
        var distinctSamples = logs
            .OrderBy(e => e.Timestamp)
            .GroupBy(e => (e.Method, e.RawUrl, e.StatusCode))
            .Select(g => (First: g.First(), RepeatCount: g.Count()))
            .Take(maxItems)
            .ToList();

        foreach (var (entry, repeatCount) in distinctSamples)
        {
            var urlDisplay = entry.RawUrl.Length > 140 ? entry.RawUrl[..140] + "…" : entry.RawUrl;
            var repeatNote = repeatCount > 1 ? $" (동일 패턴 {repeatCount}회)" : string.Empty;
            var uaNote = entry.UserAgent != "-"
                ? $" | UA: {(entry.UserAgent.Length > 60 ? entry.UserAgent[..60] + "…" : entry.UserAgent)}"
                : string.Empty;

            bullets.Add($"[{entry.TimestampText}] {entry.Method} {urlDisplay} → HTTP {entry.StatusCode} ({entry.ResponseBytesText}){repeatNote}{uaNote}");
        }

        int shownTotal = distinctSamples.Sum(x => x.RepeatCount);
        if (logs.Count > shownTotal)
            bullets.Add($"… 외 관련 로그 {logs.Count - shownTotal}건 추가 탐지됨 ('관련 로그 보기'에서 전체 확인)");

        return bullets;
    }
}
