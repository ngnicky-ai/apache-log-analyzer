using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class ShodanService
{
    private static readonly HttpClient SharedHttpClient = CreateHttpClient();
    private readonly ConcurrentDictionary<string, ShodanHostResult> _cache = new(StringComparer.OrdinalIgnoreCase);

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("ApacheLogAnalyzer/1.0");
        return client;
    }

    public IReadOnlyCollection<string> CachedIps => _cache.Keys.OrderBy(k => k).ToList();

    public bool TryGetCached(string ip, out ShodanHostResult? cached)
    {
        if (_cache.TryGetValue(ip, out var result))
        {
            cached = CloneAsCached(result);
            return true;
        }
        cached = null;
        return false;
    }

    public static bool IsPublicRoutableIp(string ip, out string reason)
    {
        reason = string.Empty;
        if (!IPAddress.TryParse(ip, out var addr))
        {
            reason = $"유효한 IP 주소 형식이 아닙니다: {ip}";
            return false;
        }

        if (IPAddress.IsLoopback(addr))
        {
            reason = $"루프백 IP({ip})는 Shodan 공인 조회 대상이 아닙니다.";
            return false;
        }

        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = addr.GetAddressBytes();
            if (b[0] == 10 ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 169 && b[1] == 254) ||
                b[0] == 0)
            {
                reason = $"사설/내부망 IP({ip})는 Shodan 공인 인터넷 조회 대상이 아닙니다.";
                return false;
            }
        }
        else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || addr.IsIPv6Multicast || addr.Equals(IPAddress.IPv6None))
            {
                reason = $"로컬 IPv6({ip})는 Shodan 공인 조회 대상이 아닙니다.";
                return false;
            }
        }

        return true;
    }

    public static string? LoadApiKey(out string keySource)
    {
        // 1. Process environment variables
        foreach (var envName in new[] { "SHODAN_API", "SHODAN_API_KEY" })
        {
            var envVal = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(envVal))
            {
                keySource = $"환경 변수 ({envName})";
                return envVal.Trim();
            }
        }

        // 2. Search .env starting from AppContext.BaseDirectory and CurrentDirectory upwards
        var searchRoots = new[] { AppContext.BaseDirectory, Environment.CurrentDirectory }
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (var root in searchRoots)
        {
            var current = root;
            for (int depth = 0; depth < 8 && !string.IsNullOrEmpty(current); depth++)
            {
                var envFile = Path.Combine(current, ".env");
                if (File.Exists(envFile))
                {
                    var key = ParseKeyFromEnvFile(envFile);
                    if (!string.IsNullOrWhiteSpace(key))
                    {
                        keySource = $".env ({envFile})";
                        return key;
                    }
                }
                current = Directory.GetParent(current)?.FullName;
            }
        }

        keySource = "미설정";
        return null;
    }

    private static string? ParseKeyFromEnvFile(string path)
    {
        try
        {
            foreach (var rawLine in File.ReadLines(path))
            {
                var line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#'))
                    continue;

                int eq = line.IndexOf('=');
                if (eq <= 0) continue;

                var k = line[..eq].Trim();
                if (!k.Equals("SHODAN_API", StringComparison.OrdinalIgnoreCase) &&
                    !k.Equals("SHODAN_API_KEY", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var v = line[(eq + 1)..].Trim().Trim('"', '\'');
                if (!string.IsNullOrWhiteSpace(v))
                    return v;
            }
        }
        catch
        {
            // Ignore IO errors reading .env
        }
        return null;
    }

    public async Task<ShodanHostResult> LookupHostAsync(
        string ip,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        var trimmedIp = ip.Trim();

        if (!IsPublicRoutableIp(trimmedIp, out var skipReason))
        {
            return new ShodanHostResult
            {
                IpAddress = trimmedIp,
                Success = false,
                ErrorMessage = skipReason
            };
        }

        if (!forceRefresh && _cache.TryGetValue(trimmedIp, out var cached))
        {
            return CloneAsCached(cached);
        }

        var apiKey = LoadApiKey(out _);
        ShodanHostResult? primaryFailure = null;

        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            var apiUrl = $"https://api.shodan.io/shodan/host/{Uri.EscapeDataString(trimmedIp)}?key={Uri.EscapeDataString(apiKey)}";
            try
            {
                using var response = await SharedHttpClient.GetAsync(apiUrl, cancellationToken);
                var body = await response.Content.ReadAsStringAsync(cancellationToken);

                if (response.IsSuccessStatusCode)
                {
                    var parsed = ParseShodanHostJson(trimmedIp, body);
                    _cache[trimmedIp] = parsed;
                    return parsed;
                }

                var apiErr = ExtractShodanError(body);
                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    var notFound = new ShodanHostResult
                    {
                        IpAddress = trimmedIp,
                        Success = false,
                        DataSource = "Shodan Host API",
                        ErrorMessage = $"Shodan 데이터베이스에 {trimmedIp}에 대한 스캔 정보가 없습니다. ({apiErr})"
                    };
                    _cache[trimmedIp] = notFound;
                    return notFound;
                }

                primaryFailure = new ShodanHostResult
                {
                    IpAddress = trimmedIp,
                    Success = false,
                    DataSource = "Shodan Host API",
                    ErrorMessage = $"Shodan Host API 오류 (HTTP {(int)response.StatusCode}): {apiErr}"
                };
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                primaryFailure = new ShodanHostResult
                {
                    IpAddress = trimmedIp,
                    Success = false,
                    DataSource = "Shodan Host API",
                    ErrorMessage = $"Shodan API 연결 실패: {ex.Message}"
                };
            }
        }

        // Fallback to Shodan InternetDB (free public API) if Host API key is absent or restricted (e.g. 403 free tier)
        var fallback = await TryLookupInternetDbAsync(trimmedIp, primaryFailure?.ErrorMessage, cancellationToken);
        if (fallback is not null)
        {
            _cache[trimmedIp] = fallback;
            return fallback;
        }

        return primaryFailure ?? new ShodanHostResult
        {
            IpAddress = trimmedIp,
            Success = false,
            ErrorMessage = ".env 파일에서 SHODAN_API 키를 찾지 못했고 InternetDB 조회에도 실패했습니다."
        };
    }

    private async Task<ShodanHostResult?> TryLookupInternetDbAsync(
        string ip,
        string? primaryNote,
        CancellationToken cancellationToken)
    {
        try
        {
            var url = $"https://internetdb.shodan.io/{Uri.EscapeDataString(ip)}";
            using var response = await SharedHttpClient.GetAsync(url, cancellationToken);
            if (!response.IsSuccessStatusCode)
                return null;

            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;

            var result = new ShodanHostResult
            {
                IpAddress = ip,
                Success = true,
                DataSource = string.IsNullOrEmpty(primaryNote)
                    ? "Shodan InternetDB"
                    : "Shodan InternetDB (Host API 제한으로 자동 전환)",
                ErrorMessage = primaryNote ?? string.Empty,
                QueriedAt = DateTimeOffset.Now,
                Ports = ReadIntArray(root, "ports"),
                Hostnames = ReadStringArray(root, "hostnames"),
                Tags = ReadStringArray(root, "tags"),
                Vulns = ReadStringArray(root, "vulns"),
                Cpes = ReadStringArray(root, "cpes")
            };

            foreach (var port in result.Ports.OrderBy(p => p))
            {
                result.Services.Add(new ShodanServiceInfo
                {
                    Port = port,
                    Transport = "tcp",
                    Module = GuessServiceName(port),
                    Product = GuessServiceName(port),
                    BannerHeaders = result.Cpes.Count > 0
                        ? $"식별된 CPE:\n{string.Join("\n", result.Cpes)}\n\n(상세 HTTP/서비스 배너 헤더는 유료 Shodan Host API 권한 필요)"
                        : "(InternetDB는 포트·호스트명·CPE·CVE 정보를 제공하며, 상세 배너 헤더는 Shodan Host API 멤버십에서 제공됩니다.)"
                });
            }

            return result;
        }
        catch
        {
            return null;
        }
    }

    public static ShodanHostResult ParseShodanHostJson(string ip, string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var result = new ShodanHostResult
        {
            IpAddress = ReadString(root, "ip_str", ip),
            Success = true,
            DataSource = "Shodan Host API",
            QueriedAt = DateTimeOffset.Now,
            Organization = ReadString(root, "org", "-"),
            Isp = ReadString(root, "isp", "-"),
            Asn = ReadString(root, "asn", "-"),
            CountryName = ReadString(root, "country_name", "-"),
            City = ReadString(root, "city", "-"),
            OperatingSystem = ReadString(root, "os", "-"),
            LastUpdate = ReadString(root, "last_update", "-"),
            Ports = ReadIntArray(root, "ports"),
            Hostnames = ReadStringArray(root, "hostnames"),
            Domains = ReadStringArray(root, "domains"),
            Tags = ReadStringArray(root, "tags"),
            Vulns = ReadStringArray(root, "vulns")
        };

        if (root.TryGetProperty("data", out var dataArr) && dataArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in dataArr.EnumerateArray())
            {
                var svc = new ShodanServiceInfo
                {
                    Port = item.TryGetProperty("port", out var p) && p.TryGetInt32(out var pv) ? pv : 0,
                    Transport = ReadString(item, "transport", "tcp"),
                    Product = ReadString(item, "product", "-"),
                    Version = ReadString(item, "version", string.Empty),
                    RawData = ReadString(item, "data", string.Empty),
                    Timestamp = ReadString(item, "timestamp", string.Empty)
                };

                if (item.TryGetProperty("_shodan", out var shodanMeta) && shodanMeta.ValueKind == JsonValueKind.Object)
                    svc.Module = ReadString(shodanMeta, "module", "-");

                if (item.TryGetProperty("http", out var httpObj) && httpObj.ValueKind == JsonValueKind.Object)
                {
                    svc.ServerHeader = ReadString(httpObj, "server", "-");
                    svc.HttpTitle = ReadString(httpObj, "title", string.Empty);
                    if (httpObj.TryGetProperty("status", out var st) && st.TryGetInt32(out var stv))
                        svc.HttpStatus = stv;
                }

                svc.BannerHeaders = ExtractHeadersOrBanner(svc.RawData, svc.HttpTitle, svc.ServerHeader);
                result.Services.Add(svc);

                if (svc.Port > 0 && !result.Ports.Contains(svc.Port))
                    result.Ports.Add(svc.Port);
            }

            result.Services = result.Services.OrderBy(s => s.Port).ToList();
        }

        return result;
    }

    private static string ExtractHeadersOrBanner(string rawData, string httpTitle, string serverHeader)
    {
        var sb = new StringBuilder();

        if (!string.IsNullOrWhiteSpace(httpTitle))
            sb.AppendLine($"[HTTP Title] {httpTitle}");
        if (!string.IsNullOrWhiteSpace(serverHeader) && serverHeader != "-")
            sb.AppendLine($"[Server] {serverHeader}");

        if (!string.IsNullOrWhiteSpace(rawData))
        {
            // For HTTP responses, prioritize header block before body (\r\n\r\n)
            int headerEnd = rawData.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd < 0)
                headerEnd = rawData.IndexOf("\n\n", StringComparison.Ordinal);

            string snippet = headerEnd > 0
                ? rawData[..Math.Min(headerEnd, 1400)]
                : rawData[..Math.Min(rawData.Length, 1400)];

            if (sb.Length > 0) sb.AppendLine();
            sb.Append(snippet.Trim());
        }

        return sb.ToString().Trim();
    }

    private static string ExtractShodanError(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var err))
                return err.GetString() ?? body;
        }
        catch { }
        return body.Length > 200 ? body[..200] : body;
    }

    private static string ReadString(JsonElement obj, string prop, string fallback)
    {
        if (obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String)
        {
            var s = el.GetString();
            return string.IsNullOrWhiteSpace(s) ? fallback : s;
        }
        return fallback;
    }

    private static List<string> ReadStringArray(JsonElement obj, string prop)
    {
        var list = new List<string>();
        if (obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) list.Add(s);
                }
            }
        }
        return list;
    }

    private static List<int> ReadIntArray(JsonElement obj, string prop)
    {
        var list = new List<int>();
        if (obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                if (item.TryGetInt32(out var v)) list.Add(v);
            }
        }
        return list;
    }

    private static ShodanHostResult CloneAsCached(ShodanHostResult src) => new()
    {
        IpAddress = src.IpAddress,
        Success = src.Success,
        FromCache = true,
        DataSource = src.DataSource,
        ErrorMessage = src.ErrorMessage,
        QueriedAt = src.QueriedAt,
        Organization = src.Organization,
        Isp = src.Isp,
        Asn = src.Asn,
        CountryName = src.CountryName,
        City = src.City,
        OperatingSystem = src.OperatingSystem,
        LastUpdate = src.LastUpdate,
        Ports = [.. src.Ports],
        Hostnames = [.. src.Hostnames],
        Domains = [.. src.Domains],
        Tags = [.. src.Tags],
        Vulns = [.. src.Vulns],
        Cpes = [.. src.Cpes],
        Services = [.. src.Services]
    };

    private static string GuessServiceName(int port) => port switch
    {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        6379 => "Redis",
        8080 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        _ => $"Port {port}"
    };
}
