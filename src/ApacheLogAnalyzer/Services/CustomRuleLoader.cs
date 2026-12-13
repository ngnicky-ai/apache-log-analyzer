using System.IO;
using System.Text;
using System.Text.Json;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class CustomRuleLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private const string DefaultCustomRulesJson = """
{
  "version": "1.0",
  "description": "Apache 보안 위협 로그 분석기 사용자 정의 탐지 규칙 (편집 후 '규칙 다시 적용' 클릭)",
  "rules": [
    {
      "id": "CUSTOM-SSRF-METADATA",
      "name": "클라우드 메타데이터 SSRF 탐색 의심",
      "category": "SSRF 공격",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200)",
      "mitreAttack": "T1552.005 Cloud Instance Metadata API",
      "descriptionTemplate": "{IP}에서 클라우드 인스턴스 메타데이터 서비스(169.254.169.254 등) 주소를 포함한 요청을 전송했습니다. SSRF 취약점을 통해 IAM 자격 증명이나 임시 토큰 탈취를 시도하는 행위입니다.",
      "recommendation": "서버 측 URL 요청 파라미터에 화이트리스트 검증을 적용하고, 클라우드 메타데이터 서비스 IMDSv2 강제 또는 방화벽 차단을 검토하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-SPRING4SHELL",
      "name": "Spring4Shell / OGNL 원격 코드 실행 시도",
      "category": "원격 코드 실행(RCE)",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(class\\.module\\.classLoader|ognl\\.OgnlContext|#context\\[)",
      "mitreAttack": "T1190 Exploit Public-Facing Application",
      "descriptionTemplate": "{IP}에서 Java/Spring 또는 Struts의 ClassLoader/OGNL 표현식 조작 페이로드를 전송했습니다. 웹 애플리케이션 프레임워크 취약점을 이용한 원격 코드 실행 시도입니다.",
      "recommendation": "Spring Framework 및 Struts 버전을 최신 보안 패치로 업데이트하고, WAF에서 classLoader/OGNL 패턴을 차단하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-CRYPTO-MINER",
      "name": "암호화폐 채굴기(Cryptominer) 유입 시도",
      "category": "악성코드 유입",
      "severity": "High",
      "targetField": "RawLine",
      "pattern": "(xmrig|minerd|stratum\\+tcp|cryptonight|coinhive)",
      "mitreAttack": "T1496 Resource Hijacking",
      "descriptionTemplate": "{IP} 요청에서 암호화폐 채굴기 관련 키워드(xmrig, stratum+tcp 등)가 탐지되었습니다. 서버 자원 탈취 목적의 악성 스크립트 유입 시도일 수 있습니다.",
      "recommendation": "서버 CPU 사용률, 크론잡(crontab), /tmp 디렉터리 및 실행 중인 비인가 프로세스를 즉시 점검하십시오.",
      "enabled": true
    }
  ]
}
""";

    public static string GetRulesDirectory()
    {
        var baseDir = AppContext.BaseDirectory;
        var rulesDir = Path.Combine(baseDir, "Rules");
        Directory.CreateDirectory(rulesDir);

        // Ensure standalone single-file releases always have a starter custom_rules.json
        if (!Directory.EnumerateFiles(rulesDir, "*.json").Any())
        {
            try
            {
                File.WriteAllText(
                    Path.Combine(rulesDir, "custom_rules.json"),
                    DefaultCustomRulesJson,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch
            {
                // Ignore if directory is read-only
            }
        }

        return rulesDir;
    }

    public List<CustomThreatRule> LoadRules(string? rulesDirectory = null)
    {
        var dir = rulesDirectory ?? GetRulesDirectory();
        var loaded = new List<CustomThreatRule>();

        if (!Directory.Exists(dir))
            return loaded;

        foreach (var file in Directory.EnumerateFiles(dir, "*.json").OrderBy(f => f))
        {
            try
            {
                var json = File.ReadAllText(file);
                var ruleSet = JsonSerializer.Deserialize<CustomRuleSet>(json, JsonOptions);
                if (ruleSet?.Rules is null) continue;

                foreach (var rule in ruleSet.Rules)
                {
                    if (!rule.Enabled || string.IsNullOrWhiteSpace(rule.Pattern))
                        continue;

                    if (string.IsNullOrWhiteSpace(rule.Id))
                        rule.Id = $"CUSTOM-{loaded.Count + 1:D3}";

                    loaded.Add(rule);
                }
            }
            catch
            {
                // Skip malformed rule files without crashing analysis
            }
        }

        return loaded;
    }
}
