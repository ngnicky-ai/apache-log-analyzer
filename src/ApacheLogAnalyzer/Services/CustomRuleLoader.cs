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
  "version": "1.1",
  "description": "Apache 보안 위협 로그 분석기 사용자 정의 탐지 규칙 (PCAP 침해 패턴 반영 · 편집 후 '규칙 다시 적용' 클릭)",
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
    },
    {
      "id": "CUSTOM-HFS-MACRO-RCE",
      "name": "Rejetto HFS 매크로 인젝션 및 스크립트 드로퍼 RCE (CVE-2014-6287)",
      "category": "원격 코드 실행(RCE)",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(%00\\{\\.(?:exec|save|load|delete)|\\{\\.(?:exec|save)\\||(?:wscript|cscript|mshta)(?:\\.exe)?\\b|CreateObject\\s*\\(\\s*[\"']?(?:Microsoft\\.XMLHTTP|WScript\\.Shell|MSXML2\\.XMLHTTP))",
      "mitreAttack": "T1190 Exploit Public-Facing Application / T1059.005 Visual Basic",
      "descriptionTemplate": "{IP}에서 NULL 바이트(%00)와 HFS 매크로 구문({.save|...}, {.exec|...}) 또는 Windows 스크립트 엔진(wscript/cscript/XMLHTTP)을 악용한 원격 코드 실행 및 VBScript 드로퍼 유입 시도가 탐지되었습니다.",
      "recommendation": "취약한 HFS(HTTP File Server) 서비스를 즉시 중지·패치하고, %TEMP% 폴더의 비인가 .vbs/.ps1 스크립트 및 외부 C2(8080 포트 등) 아웃바운드 연결 이력을 긴급 점검하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-LUMMA-STEALER-C2",
      "name": "인포스틸러(Lumma 계열) 에이전트 등록 및 C2 로그 유출 의심",
      "category": "악성코드 C2 통신",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(/api/set_agent\\b|[?&]act=log\\b.*(?:token|agent)=|[?&]id=[0-9a-f]{24,}&token=[0-9a-f]{24,})",
      "mitreAttack": "T1071.001 Application Layer Protocol: Web Protocols / T1041 Exfiltration Over C2 Channel",
      "descriptionTemplate": "{IP} 요청에서 인포스틸러(Lumma Stealer 계열)가 피해 단말 등록 및 탈취 로그 전송 시 사용하는 특징적인 C2 엔드포인트(/api/set_agent, id/token/act=log 조합)가 탐지되었습니다.",
      "recommendation": "해당 출발지 호스트의 악성코드 감염 여부를 즉시 정밀 검사하고, C2 도메인·IP 통신을 방화벽/프록시에서 차단한 뒤 저장된 브라우저 자격 증명 및 세션 토큰을 전면 교체하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-AMOS-STEALER-C2",
      "name": "AMOS 스틸러/봇넷 C2 태스크 제어 및 단말 정보 유출 의심",
      "category": "악성코드 C2 통신",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(/api/bots/device-info\\b|/api/tasks/ack\\b|/api/tasks/[A-Za-z0-9_\\-]{12,}\\?v=|/api/feed/(?:register|items/[0-9a-f]{32})\\b|/api/metrics/run\\b)",
      "mitreAttack": "T1071.001 Application Layer Protocol: Web Protocols / T1082 System Information Discovery",
      "descriptionTemplate": "{IP}에서 AMOS 스틸러/봇넷 계열의 C2 제어 및 정보 수집 엔드포인트(/api/bots/device-info, /api/tasks/ack, /api/feed/register 등) 호출 패턴이 탐지되었습니다.",
      "recommendation": "해당 단말을 네트워크 격리하고 실행 중인 curl/백그라운드 악성 프로세스, 영속성(LaunchAgents/Cron) 설정 및 탈취된 계정 정보를 즉시 점검하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-CLICKFIX-STAGER",
      "name": "ClickFix / Macfinder 악성 스테이저 및 셸 에이전트 요청 의심",
      "category": "악성코드 유입",
      "severity": "Critical",
      "targetField": "Url",
      "pattern": "(^/[0-9a-f]{8,16}\\?force=1\\b|/api/shell/agent\\b)",
      "mitreAttack": "T1204.002 User Execution / T1105 Ingress Tool Transfer",
      "descriptionTemplate": "{IP}에서 ClickFix/Macfinder 공격 체인에서 관측되는 16진수 슬러그 강제 페이로드 다운로드(?force=1) 또는 원격 셸 에이전트(/api/shell/agent) 요청이 탐지되었습니다.",
      "recommendation": "피해 단말의 최근 터미널·실행 창(Win+R/Terminal) 명령 이력과 다운로드된 스테이저 스크립트를 채증·제거하고, 해당 유포 서버 IP를 차단하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-CREDENTIAL-EXFIL-C2",
      "name": "자격 증명 탈취 업로드 및 Go/curl 기반 C2 비콘 의심 (Macfinder 계열)",
      "category": "자격 증명 유출 / C2",
      "severity": "Critical",
      "targetField": "RawLine",
      "pattern": "(\"POST\\s+/api/credentials\\b|\"POST\\s+/api/(?:t|join/)\\s+HTTP/.*\"(?:curl/|Go-http-client/))",
      "mitreAttack": "T1555 Credentials from Password Stores / T1041 Exfiltration Over C2 Channel",
      "descriptionTemplate": "{IP}에서 탈취한 자격 증명을 외부 C2(/api/credentials)로 전송하거나, 자동화 CLI/Go 에이전트(curl, Go-http-client)로 C2 비콘(/api/t, /api/join/)을 송신한 흔적이 탐지되었습니다.",
      "recommendation": "출발지 호스트의 키체인·브라우저 비밀번호·SSH 키 등 자격 증명 유출 가능성을 전제로 즉시 계정 비밀번호를 초기화하고 악성 바이너리를 격리·분석하십시오.",
      "enabled": true
    },
    {
      "id": "CUSTOM-UPLOAD-ENDPOINT-ABUSE",
      "name": "파일 업로드 취약점(Unrestricted File Upload) 악용 시도 의심",
      "category": "웹셸 / 파일 업로드",
      "severity": "High",
      "targetField": "RawLine",
      "pattern": "(\"POST\\s+[^\\s\"]*(?:unrestricted_file_upload|file_upload|upload_shell|shell_upload)[^\\s\"]*\\s+HTTP/)",
      "mitreAttack": "T1190 Exploit Public-Facing Application / T1505.003 Web Shell",
      "descriptionTemplate": "{IP}에서 파일 업로드 취약점 엔드포인트로 POST 요청을 전송했습니다. 업로드 직후 images/uploads 경로 내 PHP/JSP 웹셸 실행 시도가 이어지는지 반드시 교차 확인해야 합니다.",
      "recommendation": "업로드 파일의 확장자·MIME·매직바이트 화이트리스트 검증을 적용하고, 업로드 저장 디렉터리에서 스크립트 실행 권한을 비활성화하십시오.",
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
