using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Services;

public sealed class ApacheLogParser
{
    // Supports Common, Combined, Combined+extra fields, and optional VHost prefix.
    // Request field captures anything inside quotes, even when malicious payloads contain spaces.
    private static readonly Regex ApacheLineRegex = new(
        @"^(?:(?<vhost>[a-zA-Z0-9.\-:]+)\s+)?(?<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)\s+(?<ident>\S+)\s+(?<user>\S+)\s+\[(?<time>[^\]]+)\]\s+""(?<request>(?:\\""|[^""])*)""\s+(?<status>\d{3}|-)\s+(?<bytes>\d+|-)(?:\s+""(?<referer>(?:\\""|[^""])*)""\s+""(?<ua>(?:\\""|[^""])*)"")?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    // Fallback when VHost prefix isn't an IP and client IP is a hostname
    private static readonly Regex FallbackLineRegex = new(
        @"^(?<ip>\S+)\s+(?<ident>\S+)\s+(?<user>\S+)\s+\[(?<time>[^\]]+)\]\s+""(?<request>(?:\\""|[^""])*)""\s+(?<status>\d{3}|-)\s+(?<bytes>\d+|-)(?:\s+""(?<referer>(?:\\""|[^""])*)""\s+""(?<ua>(?:\\""|[^""])*)"")?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string[] TimestampFormats =
    [
        "dd/MMM/yyyy:HH:mm:ss zzz",
        "dd/MMM/yyyy:HH:mm:ss zz",
        "dd/MMM/yyyy:HH:mm:ss",
        "yyyy-MM-dd HH:mm:ss zzz",
        "yyyy-MM-dd HH:mm:ss"
    ];

    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".log", ".txt", ".gz", ".out"
    };

    public static List<string> DiscoverLogFiles(IEnumerable<string> paths, bool includeSubdirectories = true)
    {
        var files = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var path in paths)
        {
            if (File.Exists(path))
            {
                if (seen.Add(Path.GetFullPath(path)))
                    files.Add(Path.GetFullPath(path));
            }
            else if (Directory.Exists(path))
            {
                var option = includeSubdirectories ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
                foreach (var file in Directory.EnumerateFiles(path, "*", option))
                {
                    if (!IsCandidateLogFile(file)) continue;
                    var full = Path.GetFullPath(file);
                    if (seen.Add(full))
                        files.Add(full);
                }
            }
        }

        files.Sort(StringComparer.OrdinalIgnoreCase);
        return files;
    }

    private static bool IsCandidateLogFile(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        if (SupportedExtensions.Contains(ext))
            return true;

        var name = Path.GetFileName(filePath);
        // Handle rotated Apache logs like access.log.1, access_log, httpd-access.log.20250101
        if (name.Contains("access", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("apache", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("httpd", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(name, @"\.log\.\d+$", RegexOptions.IgnoreCase))
        {
            return true;
        }

        return false;
    }

    public async Task<(List<ApacheLogEntry> Entries, List<LoadedFileInfo> Files)> ParseFilesAsync(
        IReadOnlyList<string> filePaths,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var allEntries = new List<ApacheLogEntry>(capacity: 16384);
        var fileInfos = new List<LoadedFileInfo>(filePaths.Count);
        long globalIndex = 0;

        for (int i = 0; i < filePaths.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var path = filePaths[i];
            var fi = new FileInfo(path);
            var info = new LoadedFileInfo
            {
                FileName = fi.Name,
                FullPath = fi.FullName,
                FileSizeBytes = fi.Exists ? fi.Length : 0
            };

            progress?.Report(new AnalysisProgress(
                $"로그 파일 파싱 중 ({i + 1}/{filePaths.Count}): {fi.Name}",
                (double)i / Math.Max(1, filePaths.Count) * 55.0));

            await Task.Run(() =>
            {
                using Stream rawStream = File.OpenRead(path);
                using Stream stream = path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase)
                    ? new GZipStream(rawStream, CompressionMode.Decompress)
                    : rawStream;
                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 65536);

                string? line;
                int lineNumber = 0;
                while ((line = reader.ReadLine()) is not null)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    lineNumber++;
                    if (string.IsNullOrWhiteSpace(line) || line.AsSpan().Trim('\0').Trim().IsEmpty)
                        continue;

                    var parsed = ParseLine(line, lineNumber, fi.Name, fi.FullName);
                    if (parsed is not null)
                    {
                        parsed.GlobalIndex = ++globalIndex;
                        allEntries.Add(parsed);
                        info.ParsedLines++;
                    }
                    else
                    {
                        info.SkippedLines++;
                    }
                }
            }, cancellationToken);

            fileInfos.Add(info);
        }

        return (allEntries, fileInfos);
    }

    public ApacheLogEntry? ParseLine(string line, int lineNumber = 1, string sourceFile = "", string sourceFilePath = "")
    {
        if (string.IsNullOrWhiteSpace(line))
            return null;

        var match = ApacheLineRegex.Match(line);
        if (!match.Success)
        {
            match = FallbackLineRegex.Match(line);
            if (!match.Success)
                return null;
        }

        var ip = match.Groups["ip"].Value;
        var ident = match.Groups["ident"].Value;
        var user = match.Groups["user"].Value;
        var timeRaw = match.Groups["time"].Value;
        var requestRaw = match.Groups["request"].Value;
        var statusRaw = match.Groups["status"].Value;
        var bytesRaw = match.Groups["bytes"].Value;
        var referer = match.Groups["referer"].Success ? match.Groups["referer"].Value : "-";
        var ua = match.Groups["ua"].Success ? match.Groups["ua"].Value : "-";

        var timestamp = ParseTimestamp(timeRaw);
        int statusCode = int.TryParse(statusRaw, out var sc) ? sc : 0;
        long responseBytes = long.TryParse(bytesRaw, out var rb) ? rb : 0;

        ParseRequest(requestRaw, out var method, out var rawUrl, out var protocol);
        SplitUrl(rawUrl, out var pathOnly, out var queryString);

        string decodedUrl;
        try
        {
            decodedUrl = Uri.UnescapeDataString(rawUrl);
        }
        catch
        {
            decodedUrl = rawUrl;
        }

        return new ApacheLogEntry
        {
            LineNumber = lineNumber,
            SourceFile = sourceFile,
            SourceFilePath = sourceFilePath,
            ClientIp = ip,
            Ident = ident,
            AuthUser = user,
            Timestamp = timestamp,
            Method = method,
            RawUrl = rawUrl,
            DecodedUrl = decodedUrl,
            PathOnly = pathOnly,
            QueryString = queryString,
            Protocol = protocol,
            StatusCode = statusCode,
            ResponseBytes = responseBytes,
            Referer = string.IsNullOrEmpty(referer) ? "-" : referer,
            UserAgent = string.IsNullOrEmpty(ua) ? "-" : ua,
            RawLine = line
        };
    }

    private static DateTimeOffset ParseTimestamp(string raw)
    {
        if (DateTimeOffset.TryParseExact(
            raw,
            TimestampFormats,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AllowWhiteSpaces,
            out var dto))
        {
            return dto;
        }

        if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out dto))
            return dto;

        return default;
    }

    private static void ParseRequest(string request, out string method, out string url, out string protocol)
    {
        method = "-";
        url = "-";
        protocol = "-";

        if (string.IsNullOrWhiteSpace(request) || request == "-")
            return;

        var trimmed = request.Trim();
        int firstSpace = trimmed.IndexOf(' ');
        if (firstSpace < 0)
        {
            url = trimmed;
            return;
        }

        method = trimmed[..firstSpace].ToUpperInvariant();
        var rest = trimmed[(firstSpace + 1)..].Trim();

        int lastSpace = rest.LastIndexOf(' ');
        if (lastSpace > 0 && rest[(lastSpace + 1)..].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
        {
            url = rest[..lastSpace];
            protocol = rest[(lastSpace + 1)..];
        }
        else
        {
            url = rest;
        }
    }

    private static void SplitUrl(string rawUrl, out string pathOnly, out string queryString)
    {
        if (string.IsNullOrEmpty(rawUrl) || rawUrl == "-")
        {
            pathOnly = "-";
            queryString = string.Empty;
            return;
        }

        int qIndex = rawUrl.IndexOf('?');
        if (qIndex >= 0)
        {
            pathOnly = rawUrl[..qIndex];
            queryString = rawUrl[(qIndex + 1)..];
        }
        else
        {
            pathOnly = rawUrl;
            queryString = string.Empty;
        }
    }
}
