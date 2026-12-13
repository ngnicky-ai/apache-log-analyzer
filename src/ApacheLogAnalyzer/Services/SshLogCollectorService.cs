using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using ApacheLogAnalyzer.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace ApacheLogAnalyzer.Services;

public sealed class SshLogCollectorService
{
    /// <summary>
    /// Representative Linux Apache/HTTPD/Nginx web log directories across Debian/Ubuntu, RHEL/CentOS/Rocky, source builds, XAMPP, Bitnami.
    /// </summary>
    public static readonly string[] DefaultCandidateDirectories =
    [
        "/var/log/apache2",
        "/var/log/httpd",
        "/var/log/apache",
        "/var/log/nginx",
        "/usr/local/apache2/logs",
        "/usr/local/apache/logs",
        "/opt/lampp/logs",
        "/opt/bitnami/apache2/logs",
        "/opt/bitnami/apache/logs",
        "/var/log/lighttpd"
    ];

    private static readonly Regex AccessLogNameRegex = new(
        @"(access|apache|httpd).*(\.log(\.\d+)?(\.gz)?|_log(\.\d+)?(\.gz)?)$|^access\.log(\.\d+)?(\.gz)?$|^access_log(\.\d+)?(\.gz)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex ErrorLogNameRegex = new(
        @"(error|err).*(\.log|_log)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Quick detector to check whether `docker logs` stdout actually contains HTTP access log entries
    private static readonly Regex HttpAccessLineProbeRegex = new(
        @"\[[^\]]+\]\s+""(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+[^""]+HTTP/\d",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public async Task<SshDiscoveryResult> DiscoverWebLogsAsync(
        SshConnectionRequest request,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return await Task.Run(() =>
        {
            var result = new SshDiscoveryResult();
            if (string.IsNullOrWhiteSpace(request.Host) || string.IsNullOrWhiteSpace(request.Username))
            {
                result.ErrorMessage = "호스트 주소와 사용자명을 입력하십시오.";
                return result;
            }

            try
            {
                progress?.Report(new AnalysisProgress($"SSH 연결 중: {request.Username}@{request.Host}:{request.Port}...", 10));

                using var client = CreateAndConnectSshClient(request);
                cancellationToken.ThrowIfCancellationRequested();

                // 1. Gather basic system info
                result.ServerHostname = RunCommand(client, "hostname 2>/dev/null || uname -n").Trim();
                result.ServerOsInfo = RunCommand(client, "uname -sr 2>/dev/null").Trim();

                // 2. Verify sudo privilege if enabled
                bool sudoAvailable = false;
                if (request.UseSudo)
                {
                    progress?.Report(new AnalysisProgress("관리자(sudo) 권한 확인 중...", 22));
                    var whoami = RunMaybeSudo(client, "id -u", request, useSudo: true).Trim();
                    sudoAvailable = whoami == "0";
                    result.SudoStatus = sudoAvailable ? "관리자(root/sudo) 권한 활성" : "일반 사용자 권한 (sudo 불가)";
                }
                else
                {
                    var uid = RunCommand(client, "id -u").Trim();
                    sudoAvailable = uid == "0";
                    result.SudoStatus = uid == "0" ? "root 계정 직접 접속" : "일반 사용자 권한";
                }

                // 3. Build host candidate directory list: custom + defaults + Apache/Nginx CustomLog directives
                var customDirs = ParseCustomDirectories(request.CustomPathsText);
                var candidates = new List<string>();
                var seenDirs = new HashSet<string>(StringComparer.Ordinal);

                void AddDir(string? d)
                {
                    if (string.IsNullOrWhiteSpace(d)) return;
                    var clean = d.Trim().TrimEnd('/');
                    if (clean.Length == 0) clean = "/";
                    if (clean.StartsWith('/') && seenDirs.Add(clean))
                        candidates.Add(clean);
                }

                foreach (var d in customDirs) AddDir(d);
                foreach (var d in DefaultCandidateDirectories) AddDir(d);

                progress?.Report(new AnalysisProgress("호스트 웹 서버 설정에서 추가 로그 경로 탐색 중...", 34));
                var configProbeCmd =
                    "grep -RhE '^\\s*(CustomLog|access_log)\\s+' /etc/apache2 /etc/httpd /etc/nginx /usr/local/apache2/conf 2>/dev/null " +
                    "| awk '{print $2}' | tr -d '\"' | grep '^/' | sed 's|/[^/]*$||' | sort -u";
                var configDirsRaw = RunMaybeSudo(client, configProbeCmd, request, sudoAvailable);
                foreach (var d in configDirsRaw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    AddDir(d);

                // 4. Inspect each host candidate directory for access logs
                progress?.Report(new AnalysisProgress("호스트 대표 로그 경로 스캔 중...", 50));
                var seenFiles = new HashSet<string>(StringComparer.Ordinal);

                foreach (var dir in candidates)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var escapedDir = ShellEscape(dir);

                    var existsCheck = RunMaybeSudo(client, $"test -d {escapedDir} && echo YES || echo NO", request, sudoAvailable).Trim();
                    bool exists = existsCheck.EndsWith("YES", StringComparison.Ordinal);

                    var status = new CandidateDirectoryStatus { Path = dir, Exists = exists };
                    if (!exists)
                    {
                        result.CheckedDirectories.Add(status);
                        continue;
                    }

                    var mtimeArg = request.ModifiedWithinDays is > 0
                        ? $" -mtime -{request.ModifiedWithinDays.Value}"
                        : string.Empty;

                    var findCmd =
                        $"find {escapedDir} -maxdepth 2 -type f{mtimeArg} -exec stat -c '%s|%Y|%n' {{}} + 2>/dev/null";
                    var output = RunMaybeSudo(client, findCmd, request, sudoAvailable);

                    if (string.IsNullOrWhiteSpace(output))
                    {
                        var fallbackCmd = $"find {escapedDir} -maxdepth 2 -type f{mtimeArg} -printf '%s|%T@|%p\\n' 2>/dev/null";
                        output = RunMaybeSudo(client, fallbackCmd, request, sudoAvailable);
                    }

                    foreach (var line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (!TryParseStatLine(line, out var size, out var unixTs, out var remotePath))
                            continue;

                        var fileName = Path.GetFileName(remotePath);
                        if (size <= 0) continue;
                        if (!request.IncludeErrorLogs && ErrorLogNameRegex.IsMatch(fileName)) continue;
                        if (!IsCandidateWebLogName(fileName)) continue;
                        if (!seenFiles.Add($"HOST:{remotePath}")) continue;

                        DateTimeOffset? modified = unixTs > 0
                            ? DateTimeOffset.FromUnixTimeSeconds((long)unixTs).ToLocalTime()
                            : null;

                        result.DiscoveredFiles.Add(new RemoteLogFileInfo
                        {
                            SourceType = RemoteLogSourceType.HostFile,
                            RemotePath = remotePath,
                            FileName = fileName,
                            DirectoryPath = dir,
                            SizeBytes = size,
                            LastModified = modified,
                            LastModifiedText = modified?.ToString("yyyy-MM-dd HH:mm:ss") ?? "-",
                            RequiresSudo = sudoAvailable,
                            IsSelected = !ErrorLogNameRegex.IsMatch(fileName)
                        });
                        status.AccessLogCount++;
                    }

                    result.CheckedDirectories.Add(status);
                }

                // 5. Discover Docker Containers & their Web Logs (internal files + docker logs stdout)
                if (request.IncludeDockerContainers)
                {
                    progress?.Report(new AnalysisProgress("Docker 컨테이너 및 내부 웹 로그 탐색 중...", 72));
                    DiscoverDockerContainerLogs(client, request, sudoAvailable, customDirs, result, seenFiles, cancellationToken);
                }
                else
                {
                    result.DockerStatus = "탐색 비활성";
                }

                result.DiscoveredFiles = result.DiscoveredFiles
                    .OrderByDescending(f => f.IsSelected)
                    .ThenByDescending(f => f.LastModified ?? DateTimeOffset.MinValue)
                    .ThenBy(f => f.SourceBadgeText, StringComparer.Ordinal)
                    .ThenBy(f => f.RemotePath, StringComparer.Ordinal)
                    .ToList();

                result.Success = true;
                progress?.Report(new AnalysisProgress(
                    $"탐색 완료: 웹 로그 {result.DiscoveredFiles.Count}개 발견 (Docker 컨테이너 {result.DiscoveredContainers.Count}개)",
                    100));
            }
            catch (OperationCanceledException)
            {
                result.ErrorMessage = "SSH 탐색이 취소되었습니다.";
            }
            catch (SshAuthenticationException ex)
            {
                result.ErrorMessage = $"SSH 인증 실패 (아이디/비밀번호를 확인하세요): {ex.Message}";
            }
            catch (Exception ex)
            {
                result.ErrorMessage = $"SSH 연결/탐색 오류: {ex.Message}";
            }

            return result;
        }, cancellationToken);
    }

    private void DiscoverDockerContainerLogs(
        SshClient client,
        SshConnectionRequest request,
        bool sudoAvailable,
        List<string> customDirs,
        SshDiscoveryResult result,
        HashSet<string> seenFiles,
        CancellationToken cancellationToken)
    {
        // Determine whether docker runs directly or via sudo
        bool useSudoForDocker = false;
        var directCheck = RunCommand(client, "docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null").Trim();
        string containersRaw = directCheck;

        if (string.IsNullOrWhiteSpace(containersRaw))
        {
            var hasDockerBin = RunCommand(client, "command -v docker 2>/dev/null").Trim();
            if (string.IsNullOrEmpty(hasDockerBin))
            {
                result.DockerAvailable = false;
                result.DockerStatus = "Docker 미설치";
                return;
            }

            if (sudoAvailable)
            {
                var sudoCheck = RunMaybeSudo(
                    client,
                    "docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'",
                    request,
                    useSudo: true).Trim();
                containersRaw = sudoCheck;
                useSudoForDocker = true;
            }
        }

        result.DockerAvailable = true;

        var lines = containersRaw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0)
        {
            result.DockerStatus = "Docker 활성 (컨테이너 0개)";
            return;
        }

        var containerCandidateDirs = customDirs
            .Concat(DefaultCandidateDirectories)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var mtimeArg = request.ModifiedWithinDays is > 0
            ? $" -mtime -{request.ModifiedWithinDays.Value}"
            : string.Empty;

        foreach (var line in lines)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var parts = line.Split('|', 5);
            if (parts.Length < 4) continue;

            var cId = parts[0].Trim();
            var cName = parts[1].Trim();
            var cImage = parts[2].Trim();
            var cStatus = parts[3].Trim();
            var cPorts = parts.Length >= 5 ? parts[4].Trim() : string.Empty;
            bool isRunning = cStatus.StartsWith("Up", StringComparison.OrdinalIgnoreCase);

            var containerInfo = new DockerContainerInfo
            {
                ContainerId = cId,
                Name = cName,
                Image = cImage,
                Status = cStatus,
                Ports = cPorts,
                IsRunning = isRunning
            };

            int foundForContainer = 0;

            // A. Probe regular web log files inside running container filesystem
            if (isRunning)
            {
                // Single fast docker exec shell probe checking candidate dirs + container Apache/Nginx CustomLog paths
                var dirListLiteral = string.Join(" ", containerCandidateDirs.Select(ShellEscape));
                var innerScript =
                    $"DIRS={ShellEscape(string.Join(" ", containerCandidateDirs))}; " +
                    "EXTRA=$(grep -RhE '^\\s*(CustomLog|access_log)\\s+' /etc/apache2 /etc/httpd /etc/nginx /usr/local/apache2/conf 2>/dev/null " +
                    "| awk '{print $2}' | tr -d '\"' | grep '^/' | sed 's|/[^/]*$||' | sort -u); " +
                    "for d in $DIRS $EXTRA; do " +
                    "  [ -d \"$d\" ] || continue; " +
                    $"  find \"$d\" -maxdepth 2 -type f{mtimeArg} -exec stat -c '%s|%Y|%n' {{}} + 2>/dev/null; " +
                    "done | sort -u";

                var execCmd = $"docker exec {ShellEscape(cId)} sh -c {ShellEscape(innerScript)}";
                var execOut = RunMaybeSudo(client, execCmd, request, useSudoForDocker);

                foreach (var fline in execOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!TryParseStatLine(fline, out var size, out var unixTs, out var remotePath))
                        continue;

                    var fileName = Path.GetFileName(remotePath);
                    if (size <= 0) continue;
                    if (!request.IncludeErrorLogs && ErrorLogNameRegex.IsMatch(fileName)) continue;
                    if (!IsCandidateWebLogName(fileName)) continue;
                    if (!seenFiles.Add($"DOCKER:{cId}:{remotePath}")) continue;

                    DateTimeOffset? modified = unixTs > 0
                        ? DateTimeOffset.FromUnixTimeSeconds((long)unixTs).ToLocalTime()
                        : null;

                    result.DiscoveredFiles.Add(new RemoteLogFileInfo
                    {
                        SourceType = RemoteLogSourceType.DockerContainerFile,
                        ContainerId = cId,
                        ContainerName = cName,
                        ContainerImage = cImage,
                        RemotePath = remotePath,
                        FileName = fileName,
                        DirectoryPath = Path.GetDirectoryName(remotePath)?.Replace('\\', '/') ?? "/",
                        SizeBytes = size,
                        LastModified = modified,
                        LastModifiedText = modified?.ToString("yyyy-MM-dd HH:mm:ss") ?? "-",
                        RequiresSudo = useSudoForDocker,
                        IsSelected = !ErrorLogNameRegex.IsMatch(fileName)
                    });
                    foundForContainer++;
                }
            }

            // B. Check `docker logs` stdout/stderr (works for BOTH running and stopped containers!)
            var tailCmd = $"docker logs --tail 40 {ShellEscape(cId)} 2>&1";
            var tailSample = RunMaybeSudo(client, tailCmd, request, useSudoForDocker);
            if (!string.IsNullOrWhiteSpace(tailSample))
            {
                bool hasHttpLines = HttpAccessLineProbeRegex.IsMatch(tailSample);

                // Estimate stdout log size if available
                var sizeCmd = $"docker logs {ShellEscape(cId)} 2>&1 | wc -c";
                long.TryParse(RunMaybeSudo(client, sizeCmd, request, useSudoForDocker).Trim(), out var stdoutBytes);

                if (stdoutBytes > 0 && (hasHttpLines || foundForContainer == 0))
                {
                    result.DiscoveredFiles.Add(new RemoteLogFileInfo
                    {
                        SourceType = RemoteLogSourceType.DockerStdout,
                        ContainerId = cId,
                        ContainerName = cName,
                        ContainerImage = cImage,
                        RemotePath = $"docker://logs/{cName}",
                        FileName = $"docker_{SanitizeName(cName)}_stdout.log",
                        DirectoryPath = $"docker:{cName}",
                        SizeBytes = stdoutBytes,
                        LastModified = DateTimeOffset.Now,
                        LastModifiedText = hasHttpLines ? "HTTP 로그 감지됨 (stdout)" : "컨테이너 출력 (stdout)",
                        RequiresSudo = useSudoForDocker,
                        // Auto-select stdout only when HTTP access lines are actually detected!
                        IsSelected = hasHttpLines
                    });
                    if (hasHttpLines)
                        foundForContainer++;
                }
            }

            containerInfo.DiscoveredLogCount = foundForContainer;
            result.DiscoveredContainers.Add(containerInfo);

            // Surface discovered Docker containers right at the top of the left status panel
            result.CheckedDirectories.Insert(0, new CandidateDirectoryStatus
            {
                Path = $"[Docker] {cName} ({cImage})",
                Exists = true,
                AccessLogCount = foundForContainer,
                CustomStatusText = foundForContainer > 0
                    ? $"탐지됨 ({foundForContainer}개 웹 로그 · {(isRunning ? "실행중" : "중지됨")})"
                    : (isRunning ? "실행중 (웹 로그 미감지)" : "중지됨")
            });
        }

        result.DockerStatus = $"Docker 활성 (컨테이너 {result.DiscoveredContainers.Count}개)";
    }

    public async Task<SshCollectResult> CollectFilesAsync(
        SshConnectionRequest request,
        IReadOnlyList<RemoteLogFileInfo> filesToDownload,
        IProgress<AnalysisProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return await Task.Run(() =>
        {
            var result = new SshCollectResult();
            if (filesToDownload.Count == 0)
            {
                result.ErrorMessage = "수집할 로그 파일을 하나 이상 선택하십시오.";
                return result;
            }

            try
            {
                var safeHost = SanitizeName(request.Host.Trim());
                var downloadRoot = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "ApacheLogAnalyzer",
                    "SshDownloads",
                    $"{safeHost}_{DateTime.Now:yyyyMMdd_HHmmss}");
                Directory.CreateDirectory(downloadRoot);
                result.LocalDirectory = downloadRoot;

                progress?.Report(new AnalysisProgress($"SSH 서버({request.Host})에 연결 중...", 10));

                using var sshClient = CreateAndConnectSshClient(request);
                SftpClient? sftpClient = null;

                bool needsHostSftp = filesToDownload.Any(f => f.SourceType == RemoteLogSourceType.HostFile);
                if (needsHostSftp)
                {
                    try { sftpClient = CreateAndConnectSftpClient(request); }
                    catch { sftpClient = null; }
                }

                try
                {
                    bool sudoAvailable = request.UseSudo &&
                        RunMaybeSudo(sshClient, "id -u", request, useSudo: true).Trim() == "0";

                    var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    for (int i = 0; i < filesToDownload.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var file = filesToDownload[i];
                        var pct = 15.0 + (double)i / filesToDownload.Count * 80.0;
                        progress?.Report(new AnalysisProgress($"로그 수집 중 ({i + 1}/{filesToDownload.Count}): {file.SourceBadgeText} {file.DisplayPath}", pct));

                        string localName = BuildUniqueLocalFileName(file, usedNames);
                        string localPath = Path.Combine(downloadRoot, localName);
                        bool downloaded = false;

                        if (file.SourceType == RemoteLogSourceType.HostFile)
                        {
                            // Attempt 1: SFTP direct read
                            if (sftpClient is { IsConnected: true })
                            {
                                try
                                {
                                    using var fs = File.Create(localPath);
                                    sftpClient.DownloadFile(file.RemotePath, fs);
                                    downloaded = new FileInfo(localPath).Length > 0;
                                }
                                catch
                                {
                                    downloaded = false;
                                }
                            }

                            // Attempt 2: SSH stream (sudo -S cat)
                            if (!downloaded)
                            {
                                try
                                {
                                    var cmd = $"cat {ShellEscape(file.RemotePath)} 2>/dev/null";
                                    DownloadCommandOutput(sshClient, cmd, localPath, request, sudoAvailable);
                                    downloaded = File.Exists(localPath) && new FileInfo(localPath).Length > 0;
                                }
                                catch (Exception ex)
                                {
                                    result.Warnings.Add($"{file.RemotePath} 수집 실패: {ex.Message}");
                                }
                            }
                        }
                        else if (file.SourceType == RemoteLogSourceType.DockerContainerFile)
                        {
                            try
                            {
                                var cmd = $"docker exec {ShellEscape(file.ContainerId)} cat {ShellEscape(file.RemotePath)} 2>/dev/null";
                                DownloadCommandOutput(sshClient, cmd, localPath, request, file.RequiresSudo && sudoAvailable);
                                downloaded = File.Exists(localPath) && new FileInfo(localPath).Length > 0;
                            }
                            catch (Exception ex)
                            {
                                result.Warnings.Add($"[Docker:{file.ContainerName}] {file.RemotePath} 수집 실패: {ex.Message}");
                            }
                        }
                        else if (file.SourceType == RemoteLogSourceType.DockerStdout)
                        {
                            try
                            {
                                var sinceArg = request.ModifiedWithinDays is > 0
                                    ? $" --since {request.ModifiedWithinDays.Value * 24}h"
                                    : string.Empty;
                                var cmd = $"docker logs{sinceArg} {ShellEscape(file.ContainerId)} 2>&1";
                                DownloadCommandOutput(sshClient, cmd, localPath, request, file.RequiresSudo && sudoAvailable);
                                downloaded = File.Exists(localPath) && new FileInfo(localPath).Length > 0;
                            }
                            catch (Exception ex)
                            {
                                result.Warnings.Add($"[Docker:{file.ContainerName}] stdout 수집 실패: {ex.Message}");
                            }
                        }

                        if (downloaded)
                        {
                            result.DownloadedFiles.Add(localPath);
                        }
                        else
                        {
                            if (File.Exists(localPath))
                                File.Delete(localPath);
                            result.Warnings.Add($"{file.SourceBadgeText} {file.DisplayPath} 수집 실패 또는 빈 파일");
                        }
                    }
                }
                finally
                {
                    sftpClient?.Dispose();
                }

                if (result.DownloadedFiles.Count == 0)
                {
                    result.ErrorMessage = "선택한 로그 파일을 수집하지 못했습니다. 권한(sudo/docker) 또는 파일 경로를 확인하십시오.";
                    return result;
                }

                result.Success = true;
                progress?.Report(new AnalysisProgress($"수집 완료: {result.DownloadedFiles.Count}개 파일 다운로드됨", 100));
            }
            catch (OperationCanceledException)
            {
                result.ErrorMessage = "SSH 로그 수집이 취소되었습니다.";
            }
            catch (Exception ex)
            {
                result.ErrorMessage = $"SSH 로그 수집 오류: {ex.Message}";
            }

            return result;
        }, cancellationToken);
    }

    private static string BuildUniqueLocalFileName(RemoteLogFileInfo file, HashSet<string> usedNames)
    {
        string preferred = file.SourceType switch
        {
            RemoteLogSourceType.DockerContainerFile => $"docker_{SanitizeName(file.ContainerName)}_{file.FileName}",
            RemoteLogSourceType.DockerStdout => $"docker_{SanitizeName(file.ContainerName)}_stdout.log",
            _ => file.FileName
        };

        if (usedNames.Add(preferred))
            return preferred;

        var dirTag = SanitizeName(file.DirectoryPath.Trim('/'));
        var fallback = $"{dirTag}_{preferred}";
        int suffix = 2;
        while (!usedNames.Add(fallback))
            fallback = $"{dirTag}_{suffix++}_{preferred}";
        return fallback;
    }

    private static List<string> ParseCustomDirectories(string customPathsText)
    {
        var dirs = new List<string>();
        if (string.IsNullOrWhiteSpace(customPathsText))
            return dirs;

        foreach (var raw in customPathsText.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var clean = raw.Trim().TrimEnd('/');
            if (clean.StartsWith('/'))
                dirs.Add(clean);
        }
        return dirs;
    }

    private static bool TryParseStatLine(string line, out long size, out double unixTs, out string remotePath)
    {
        size = 0;
        unixTs = 0;
        remotePath = string.Empty;

        var parts = line.Split('|', 3);
        if (parts.Length < 3) return false;

        long.TryParse(parts[0].Trim(), out size);
        double.TryParse(parts[1].Trim(), NumberStyles.Any, CultureInfo.InvariantCulture, out unixTs);
        remotePath = parts[2].Trim();
        return !string.IsNullOrEmpty(remotePath);
    }

    private static bool IsCandidateWebLogName(string fileName)
    {
        return AccessLogNameRegex.IsMatch(fileName) ||
               fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
    }

    private static ConnectionInfo CreateConnectionInfo(SshConnectionRequest req)
    {
        var authMethods = new List<AuthenticationMethod>
        {
            new PasswordAuthenticationMethod(req.Username, req.Password)
        };

        var kbd = new KeyboardInteractiveAuthenticationMethod(req.Username);
        kbd.AuthenticationPrompt += (_, e) =>
        {
            foreach (var prompt in e.Prompts)
                prompt.Response = req.Password;
        };
        authMethods.Add(kbd);

        return new ConnectionInfo(req.Host.Trim(), req.Port, req.Username, authMethods.ToArray())
        {
            Timeout = TimeSpan.FromSeconds(15),
            Encoding = Encoding.UTF8
        };
    }

    private static SshClient CreateAndConnectSshClient(SshConnectionRequest req)
    {
        var conn = CreateConnectionInfo(req);
        var client = new SshClient(conn);
        client.HostKeyReceived += (_, e) => e.CanTrust = true;
        client.Connect();
        return client;
    }

    private static SftpClient CreateAndConnectSftpClient(SshConnectionRequest req)
    {
        var conn = CreateConnectionInfo(req);
        var client = new SftpClient(conn);
        client.HostKeyReceived += (_, e) => e.CanTrust = true;
        client.Connect();
        return client;
    }

    private static string RunCommand(SshClient client, string command)
    {
        using var cmd = client.CreateCommand(command);
        cmd.CommandTimeout = TimeSpan.FromSeconds(25);
        return cmd.Execute();
    }

    private static string RunMaybeSudo(SshClient client, string innerCommand, SshConnectionRequest req, bool useSudo)
    {
        if (!useSudo)
            return RunCommand(client, innerCommand);

        var escapedPass = ShellEscape(req.Password);
        var escapedInner = ShellEscape(innerCommand);
        var fullCmd = $"printf '%s\\n' {escapedPass} | sudo -S -p '' sh -c {escapedInner} 2>/dev/null";
        return RunCommand(client, fullCmd);
    }

    private static void DownloadCommandOutput(
        SshClient client,
        string innerCommand,
        string localPath,
        SshConnectionRequest req,
        bool useSudo)
    {
        string fullCmd = useSudo
            ? $"printf '%s\\n' {ShellEscape(req.Password)} | sudo -S -p '' sh -c {ShellEscape(innerCommand)} 2>/dev/null"
            : innerCommand;

        using var cmd = client.CreateCommand(fullCmd);
        cmd.CommandTimeout = TimeSpan.FromSeconds(120);
        var asyncResult = cmd.BeginExecute();

        using (var fs = File.Create(localPath))
        {
            cmd.OutputStream.CopyTo(fs);
        }

        cmd.EndExecute(asyncResult);
    }

    private static string ShellEscape(string value)
        => "'" + value.Replace("'", "'\\''") + "'";

    private static string SanitizeName(string value)
        => Regex.Replace(value, @"[^a-zA-Z0-9.\-_]", "_");
}
