namespace ApacheLogAnalyzer.Models;

public sealed class ShodanServiceInfo
{
    public int Port { get; set; }
    public string Transport { get; set; } = "tcp";
    public string Module { get; set; } = "-";
    public string Product { get; set; } = "-";
    public string Version { get; set; } = string.Empty;
    public string ServerHeader { get; set; } = "-";
    public string HttpTitle { get; set; } = string.Empty;
    public int? HttpStatus { get; set; }
    public string BannerHeaders { get; set; } = string.Empty;
    public string RawData { get; set; } = string.Empty;
    public string Timestamp { get; set; } = string.Empty;

    public string PortLabel => $"{Port}/{Transport}";

    public string ServiceSummary
    {
        get
        {
            if (Product != "-" && !string.IsNullOrWhiteSpace(Product))
                return string.IsNullOrWhiteSpace(Version) ? Product : $"{Product} {Version}";
            if (ServerHeader != "-" && !string.IsNullOrWhiteSpace(ServerHeader))
                return ServerHeader;
            return Module != "-" ? Module : "알 수 없음";
        }
    }

    public string HeaderDisplayText
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(BannerHeaders))
                return BannerHeaders;
            if (!string.IsNullOrWhiteSpace(RawData))
                return RawData.Length > 1500 ? RawData[..1500] + "\n… (이하 생략)" : RawData;
            return "(배너/헤더 정보 없음)";
        }
    }
}

public sealed class ShodanHostResult
{
    public string IpAddress { get; set; } = string.Empty;
    public bool Success { get; set; }
    public bool FromCache { get; set; }
    public string DataSource { get; set; } = "Shodan API";
    public string ErrorMessage { get; set; } = string.Empty;
    public DateTimeOffset QueriedAt { get; set; } = DateTimeOffset.Now;

    public string Organization { get; set; } = "-";
    public string Isp { get; set; } = "-";
    public string Asn { get; set; } = "-";
    public string CountryName { get; set; } = "-";
    public string City { get; set; } = "-";
    public string OperatingSystem { get; set; } = "-";
    public string LastUpdate { get; set; } = "-";

    public List<int> Ports { get; set; } = [];
    public List<string> Hostnames { get; set; } = [];
    public List<string> Domains { get; set; } = [];
    public List<string> Tags { get; set; } = [];
    public List<string> Vulns { get; set; } = [];
    public List<string> Cpes { get; set; } = [];
    public List<ShodanServiceInfo> Services { get; set; } = [];

    public string LocationText
    {
        get
        {
            if (CountryName == "-" && City == "-") return "-";
            if (City == "-" || string.IsNullOrWhiteSpace(City)) return CountryName;
            return $"{CountryName} / {City}";
        }
    }

    public string PortsSummaryText => Ports.Count == 0
        ? "열린 포트 정보 없음"
        : string.Join(", ", Ports.OrderBy(p => p));

    public string HostnamesText => Hostnames.Count == 0 ? "-" : string.Join(", ", Hostnames);
    public string TagsText => Tags.Count == 0 ? "-" : string.Join(", ", Tags);
    public string VulnsText => Vulns.Count == 0 ? "탐지된 CVE 없음" : string.Join(", ", Vulns.Take(15)) + (Vulns.Count > 15 ? $" 외 {Vulns.Count - 15}건" : string.Empty);

    public string StatusBadgeText => FromCache
        ? $"{DataSource} · 캐시됨 (API 비용 절감)"
        : $"{DataSource} · 실시간 조회 ({QueriedAt:HH:mm:ss})";
}
