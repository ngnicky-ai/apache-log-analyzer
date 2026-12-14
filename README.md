# Apache 보안 위협 로그 분석기 (ApacheLogAnalyzer)

Windows 환경에서 **Apache HTTP Server 액세스 로그**를 **파일 또는 디렉터리 단위**로 빠르게 분석하여 통계 대시보드(IP · URL · 상태 코드 · 시계열), 보안 위협 자동 탐지·해석, 그리고 **Shodan 온디맨드 공격자 IP 인텔리전스 조회**를 제공하는 **C# .NET 8 WPF** 데스크톱 보안 분석 도구입니다.

---

## 주요 기능

- **유연한 로그 입력 (파일 / 디렉터리 / Linux SSH 원격 수집 / 드래그 앤 드롭)**
  - 단일/복수 로그 파일(`.log`, `.txt`, `.gz` 압축 로그 지원) 선택 또는 디렉터리 단위(하위 폴더 포함) 자동 탐색
  - **Linux SSH + Docker 컨테이너 원격 수집**: 리눅스 서버에 SSH로 연결해 호스트 대표 웹 로그 후보 경로(`/var/log/apache2`, `/var/log/httpd`, `/var/log/nginx`, `/usr/local/apache2/logs`, `/opt/lampp/logs`, `/opt/bitnami/apache2/logs` 등 + `CustomLog` 자동 추출)와 **Docker 컨테이너 내부 웹 로그 파일(`docker exec`) 및 표준 출력(`docker logs`)**을 함께 탐색·수집(`sudo` 및 `.gz` 압축 로그 지원)하고 즉시 보안 분석 실행
  - Apache Combined, Common, VHost 접두어, IPv6(`::1`), 공백 포함 공격 페이로드 URL, 포렌식 NUL 패딩 로그 파싱 지원
- **기간(5일전·10일전 등) 및 특정 요일 필터링**
  - `최근 1일/3일/5일/7일/10일/30일`, `직접 일수(N일전)`, `날짜 범위 지정` 및 **기준일 선택(`로그 최신일 기준` / `오늘 기준`)** 지원
  - **요일 선택(`월·화·수·목·금·토·일`, 평일/주말/전체)** 조합으로 대시보드, 위협 탐지, IP/URL/상태 코드 통계를 즉시 재계산
- **대시보드 (전면 통계 + 보안 위협 상세 해석)**
  - 전체 요청 수, 보안 위협 그룹(`심각 / 높음 / 보통 / 낮음`), 고유 IP/URL, 4xx/5xx 오류율 KPI 카드
  - 대시보드 전면에서 탐지된 위협에 대한 **설명 · 근거 로그 · MITRE ATT&CK 매핑 · 대응 권고**를 바로 확인
  - 시간대별 정상/위협 트래픽 추이, HTTP 상태 코드 분포, 상위 접속 IP / URL 통계 및 더블 클릭 교차 필터링
- **보안 위협 자동 탐지 및 그룹화**
  - **공격 체인 상관 분석**: GitStack RCE(CVE-2018-5955) + 웹셸 침해 체인 등 다단계 공격 그룹화
  - **시그니처 탐지**: 원격 코드 실행(ThinkPHP RCE / Rejetto HFS CVE-2014-6287 매크로·VBScript 드로퍼 / OS 명령어 삽입 / 악성 봇넷 UA), 웹셸(WebShell · 업로드/이미지 폴더 내 실행 스크립트 · 파일 업로드 악용), SQL 인젝션(SQLi), 경로 탐색(LFI), XSS, 민감 설정·백업 파일 노출(`.env`, `.git`, `.backup`), CMS/관리자 탐색, 취약점 스캐너 UA, 위험 HTTP 메서드, **인포스틸러/C2 통신 패턴(Lumma · AMOS · ClickFix/Macfinder 스테이저 및 자격 증명 유출)**
  - **행위 기반 탐지**: 인증 실패·로그인 무차별 대입(Brute Force), 대량 404 디렉터리 스캔, 반복 403 접근 거부, 5xx 서버 오류 유발, 단시간 대량 요청(HTTP Flood)
  - **사용자 정의 JSON 규칙**: `Rules/custom_rules.json` 편집 후 상단 **규칙 다시 적용** 버튼으로 즉시 재분석
- **Shodan 온디맨드 공격자 IP 위협 인텔리전스 조회 (API 비용 절감)**
  - 전체 IP를 자동 조회하지 않고 **분석가가 직접 클릭한 IP만 조회**하며, 세션 내 동일 IP 재조회 시 **캐시 결과**를 사용해 API 크레딧 소모를 최소화
  - 사설/루프백 IP 자동 제외, `.env`(`SHODAN_API`) 연동, 열린 포트·서비스·제품 버전·CVE 취약점 및 **포트별 서비스 배너/HTTP 응답 헤더 전문** 제공
- **편의 기능 및 보고서 내보내기**
  - **`Ctrl + 마우스 휠`** (및 `Ctrl + 휠 클릭` / `Ctrl + 0` / 하단 배율 버튼)을 이용한 화면·폰트 실시간 확대/축소(`70%` ~ `200%`)
  - **HTML 보안 분석 보고서** 및 **CSV 내보내기**(Excel 한글 호환 UTF-8 BOM)

---

## 화면 구성 및 사용 예시

### 1. 대시보드 — KPI 통계 및 전면 보안 위협 상세 해석

대시보드 상단에서 전체 로그 통계와 위험 등급을 한눈에 파악하고, 바로 아래 **주요 보안 위협 탐지 및 상세 해석** 영역에서 선택한 위협의 **공격자 IP · 대상 경로 · MITRE ATT&CK · 설명 · 근거 로그 · 대응 권고**를 즉시 확인할 수 있습니다. 우측 하단 배율 컨트롤 및 `Ctrl + 마우스 휠`로 화면과 폰트 크기를 자유롭게 조절할 수 있습니다.

![대시보드 및 전면 보안 위협 상세 해석](images/images01.png)

---

### 2. Shodan 공격자 IP 위협 인텔리전스 온디맨드 조회

대시보드, 탐지 결과, IP별 분석, 전체 로그 화면에서 **`Shodan IP 조회`** 버튼을 클릭하면 해당 공격자 IP의 **조직/ISP/ASN/위치, 열린 포트 목록, 태그, 알려진 CVE 취약점, 포트별 탐지 서비스 및 배너/HTTP 응답 헤더 전문**을 바로 확인할 수 있습니다. 조회된 IP는 세션에 캐시되어 중복 API 비용을 방지합니다.

![Shodan 공격자 IP 위협 인텔리전스 조회](images/images02.png)

---

### 3. 전체 로그 고속 조회 및 교차 필터링

상태 코드, IP, URL 또는 탐지 항목의 `관련 로그 보기`에서 넘어온 필터 조건이 상단 배너로 표시되며, 고속 가상화 그리드에서 수만 건의 로그를 지연 없이 탐색할 수 있습니다. 선택한 행의 **디코딩 URL · User-Agent · Referer · 위협 태그 · 원본 로그 전문**을 하단 패널에서 확인하고, 필터링된 결과를 CSV로 저장하거나 해당 IP를 바로 Shodan 조회할 수 있습니다.

![전체 로그 필터링 및 원본 상세 뷰어](images/images03.png)

---

## 설치 및 실행

### 방법 1: GitHub Releases에서 실행 파일 다운로드 (권장)

1. [Releases](https://github.com/ngnicky-ai/apache-log-analyzer/releases) 페이지에서 최신 `ApacheLogAnalyzer.exe`를 다운로드합니다.
2. 별도 설치 없이 `ApacheLogAnalyzer.exe`를 바로 실행합니다. (Windows x64 자급형 단일 실행 파일)
3. Shodan IP 조회 기능을 사용하려면 실행 파일과 같은 폴더에 `.env` 파일을 만들고 API 키를 입력합니다.
   ```env
   SHODAN_API=your_shodan_api_key_here
   ```
   > `.env`가 없어도 로그 파싱·통계·위협 탐지 및 Shodan InternetDB 공개 조회 기능은 정상 동작합니다.

### 방법 2: 소스 코드에서 직접 빌드 및 실행

**요구 사항**: Windows 10/11 (x64), [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

```powershell
git clone https://github.com/ngnicky-ai/apache-log-analyzer.git
cd apache-log-analyzer

# (선택) Shodan API 키 설정
Copy-Item .env.example .env

# 빌드 및 테스트
dotnet build ApacheLogAnalyzer.sln -c Release
dotnet test ApacheLogAnalyzer.sln -c Release

# 실행
dotnet run --project src\ApacheLogAnalyzer\ApacheLogAnalyzer.csproj -c Release
```

---

## 사용자 정의 탐지 규칙

실행 폴더의 `Rules/custom_rules.json` 파일(상단 **규칙 폴더** 버튼으로 열기)을 수정해 사내 환경에 맞는 정규식 기반 탐지 규칙을 추가할 수 있습니다. 수정 후 상단의 **규칙 다시 적용** 버튼을 누르면 로그를 다시 읽지 않고도 새 규칙이 즉시 반영됩니다.

```json
{
  "id": "CUSTOM-SSRF-METADATA",
  "name": "클라우드 메타데이터 SSRF 탐색 의심",
  "category": "SSRF 공격",
  "severity": "Critical",
  "targetField": "Url",
  "pattern": "(169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200)",
  "mitreAttack": "T1552.005 Cloud Instance Metadata API",
  "descriptionTemplate": "{IP}에서 클라우드 인스턴스 메타데이터 서비스 주소를 포함한 요청을 전송했습니다.",
  "recommendation": "서버 측 URL 요청 파라미터에 화이트리스트 검증을 적용하십시오.",
  "enabled": true
}
```

---

## 프로젝트 구조

```text
apache-log-analyzer/
├── ApacheLogAnalyzer.sln
├── .env.example
├── images/                         # README 스크린샷
├── src/ApacheLogAnalyzer/
│   ├── Controls/                   # ThreatDetailPanel (위협 상세 해석 공통 컨트롤)
│   ├── Converters/                 # WPF 값 변환기
│   ├── Models/                     # 로그, 위협 탐지, 기간/요일 필터, 통계, Shodan, SSH 모델
│   ├── Rules/                      # custom_rules.json (사용자 정의 탐지 규칙)
│   ├── Services/                   # 로그 파서, 위협 탐지 엔진, 통계, 보고서, Shodan API, SSH 수집
│   ├── Styles/                     # Theme.xaml
│   ├── ViewModels/                 # MainViewModel, RelayCommand
│   └── Views/                      # ShodanLookupWindow, SshCollectorWindow
└── tests/ApacheLogAnalyzer.Tests/  # xUnit 단위 테스트
```

---

## 단축키

| 단축키 | 동작 |
|---|---|
| `Ctrl + 마우스 휠 위/아래` | 화면 및 폰트 확대 / 축소 (`70%` ~ `200%`) |
| `Ctrl + 마우스 휠 클릭` 또는 `Ctrl + 0` | 화면 배율 `100%` 초기화 |
| `Ctrl + +` / `Ctrl + -` | 키보드 확대 / 축소 |
| IP / URL / 상태 코드 행 더블 클릭 | 해당 조건으로 `전체 로그` 탭 즉시 필터 이동 |
