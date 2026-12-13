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
                progress?.Report(new AnalysisProgress($"SSH 연결 중: {request.Username}@{request.Host}:{request.Port}...", 15));

                using var client = CreateAndConnectSshClient(request);
                cancellationToken.ThrowIfCancellationRequested();

                // 1. Gather basic system info
                result.ServerHostname = RunCommand(client, "hostname 2>/dev/null || uname -n").Trim();
                result.ServerOsInfo = RunCommand(client, "uname -sr 2>/dev/null").Trim();

                // 2. Verify sudo privilege if enabled
                bool sudoAvailable = false;
                if (request.UseSudo)
                {
                    progress?.Report(new AnalysisProgress("관리자(sudo) 권한 확인 중...", 30));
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

                // 3. Build candidate directory list: defaults + user custom paths + Apache CustomLog directives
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

                if (!string.IsNullOrWhiteSpace(request.CustomPathsText))
                {
                    foreach (var line in request.CustomPathsText.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
                        AddDir(line);
                }

                foreach (var d in DefaultCandidateDirectories)
                    AddDir(d);

                // Probe Apache/Nginx config files for non-standard CustomLog / access_log directories
                progress?.Report(new AnalysisProgress("웹 서버 설정에서 추가 로그 경로 탐색 중...", 45));
                var configProbeCmd =
                    "grep -RhE '^\\s*(CustomLog|access_log)\\s+' /etc/apache2 /etc/httpd /etc/nginx /usr/local/apache2/conf 2>/dev/null " +
                    "| awk '{print $2}' | tr -d '\"' | grep '^/' | sed 's|/[^/]*$||' | sort -u";
                var configDirsRaw = RunMaybeSudo(client, configProbeCmd, request, sudoAvailable);
                foreach (var d in configDirsRaw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    AddDir(d);

                // 4. Inspect each candidate directory for access logs
                progress?.Report(new AnalysisProgress("대표 로그 후보 경로 스캔 중...", 65));
                var seenFiles = new HashSet<string>(StringComparer.Ordinal);

                foreach (var dir in candidates)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var escapedDir = ShellEscape(dir);

                    // Check existence first
                    var existsCheck = RunMaybeSudo(client, $"test -d {escapedDir} && echo YES || echo NO", request, sudoAvailable).Trim();
                    bool exists = existsCheck.EndsWith("YES", StringComparison.Ordinal);

                    var status = new CandidateDirectoryStatus { Path = dir, Exists = exists };
                    if (!exists)
                    {
                        result.CheckedDirectories.Add(status);
                        continue;
                    }

                    // List regular files with size and unix mtime using portable stat/find
                    var mtimeArg = request.ModifiedWithinDays is > 0
                        ? $" -mtime -{request.ModifiedWithinDays.Value}"
                        : string.Empty;

                    // Portable across old Debian/Ubuntu (Metasploitable2) & modern Linux
                    var findCmd =
                        $"find {escapedDir} -maxdepth 2 -type f{mtimeArg} -exec stat -c '%s|%Y|%n' {{}} + 2>/dev/null";
                    var output = RunMaybeSudo(client, findCmd, request, sudoAvailable);

                    // Fallback if stat -c fails (e.g. BusyBox/Alpine)
                    if (string.IsNullOrWhiteSpace(output))
                    {
                        var fallbackCmd = $"find {escapedDir} -maxdepth 2 -type f{mtimeArg} -printf '%s|%T@|%p\\n' 2>/dev/null";
                        output = RunMaybeSudo(client, fallbackCmd, request, sudoAvailable);
                    }

                    foreach (var line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    {
                        var parts = line.Split('|', 3);
                        if (parts.Length < 3) continue;

                        long.TryParse(parts[0].Trim(), out var size);
                        double.TryParse(parts[1].Trim(), NumberStyles.Any, CultureInfo.InvariantCulture, out var unixTs);
                        var remotePath = parts[2].Trim();
                        var fileName = Path.GetFileName(remotePath);

                        if (size <= 0) continue;
                        if (!request.IncludeErrorLogs && ErrorLogNameRegex.IsMatch(fileName)) continue;

                        bool isAccess = AccessLogNameRegex.IsMatch(fileName) ||
                                        fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase) ||
                                        fileName.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);

                        if (!isAccess) continue;
                        if (!seenFiles.Add(remotePath)) continue;

                        DateTimeOffset? modified = unixTs > 0
                            ? DateTimeOffset.FromUnixTimeSeconds((long)unixTs).ToLocalTime()
                            : null;

                        result.DiscoveredFiles.Add(new RemoteLogFileInfo
                        {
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

                result.DiscoveredFiles = result.DiscoveredFiles
                    .OrderByDescending(f => f.LastModified ?? DateTimeOffset.MinValue)
                    .ThenBy(f => f.RemotePath, StringComparer.Ordinal)
                    .ToList();

                result.Success = true;
                progress?.Report(new AnalysisProgress($"탐색 완료: 웹 로그 파일 {result.DiscoveredFiles.Count}개 발견", 100));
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
                var safeHost = Regex.Replace(request.Host.Trim(), @"[^a-zA-Z0-9.\-_]", "_");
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
                try
                {
                    sftpClient = CreateAndConnectSftpClient(request);
                }
                catch
                {
                    // Some hardened servers disable SFTP subsystem; sudo cat over SSH still works!
                    sftpClient = null;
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
                        progress?.Report(new AnalysisProgress($"로그 수집 중 ({i + 1}/{filesToDownload.Count}): {file.RemotePath}", pct));

                        // Preserve unique local filename even if two directories both contain access.log
                        var dirTag = file.DirectoryPath.Trim('/').Replace('/', '_');
                        var baseName = file.FileName;
                        var localName = usedNames.Add(baseName)
                            ? baseName
                            : $"{dirTag}_{baseName}";
                        var localPath = Path.Combine(downloadRoot, localName);

                        bool downloaded = false;

                        // Attempt 1: SFTP direct read (fast & binary-clean)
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

                        // Attempt 2: SSH stream (sudo -S cat) for root-only /var/log/apache2 files
                        if (!downloaded)
                        {
                            try
                            {
                                DownloadViaSshStream(sshClient, file.RemotePath, localPath, request, sudoAvailable);
                                downloaded = File.Exists(localPath) && new FileInfo(localPath).Length > 0;
                            }
                            catch (Exception ex)
                            {
                                result.Warnings.Add($"{file.RemotePath} 수집 실패: {ex.Message}");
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
                            result.Warnings.Add($"{file.RemotePath} 수집 실패 또는 빈 파일");
                        }
                    }
                }
                finally
                {
                    sftpClient?.Dispose();
                }

                if (result.DownloadedFiles.Count == 0)
                {
                    result.ErrorMessage = "선택한 로그 파일을 수집하지 못했습니다. 권한(sudo) 또는 파일 경로를 확인하십시오.";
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

    private static ConnectionInfo CreateConnectionInfo(SshConnectionRequest req)
    {
        var authMethods = new List<AuthenticationMethod>
        {
            new PasswordAuthenticationMethod(req.Username, req.Password)
        };

        // Also support keyboard-interactive (common on Debian/Ubuntu/RHEL PAM)
        var kbd = new KeyboardInteractiveAuthenticationMethod(req.Username);
        kbd.AuthenticationPrompt += (_, e) =>
        {
            foreach (var prompt in e.Prompts)
            {
                prompt.Response = req.Password;
            }
        };
        authMethods.Add(kbd);

        var conn = new ConnectionInfo(req.Host.Trim(), req.Port, req.Username, authMethods.ToArray())
        {
            Timeout = TimeSpan.FromSeconds(15),
            Encoding = Encoding.UTF8
        };

        return conn;
    }

    private static SshClient CreateAndConnectSshClient(SshConnectionRequest req)
    {
        var conn = CreateConnectionInfo(req);
        var client = new SshClient(conn);
        // Accept host keys cleanly for ad-hoc incident response connections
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
        cmd.CommandTimeout = TimeSpan.FromSeconds(20);
        return cmd.Execute();
    }

    private static string RunMaybeSudo(SshClient client, string innerCommand, SshConnectionRequest req, bool useSudo)
    {
        if (!useSudo)
            return RunCommand(client, innerCommand);

        var escapedPass = ShellEscape(req.Password);
        var escapedInner = ShellEscape(innerCommand);
        // Pass password over stdin without echoing prompt to stdout
        var fullCmd = $"printf '%s\\n' {escapedPass} | sudo -S -p '' sh -c {escapedInner} 2>/dev/null";
        return RunCommand(client, fullCmd);
    }

    private static void DownloadViaSshStream(
        SshClient client,
        string remotePath,
        string localPath,
        SshConnectionRequest req,
        bool useSudo)
    {
        var escapedPath = ShellEscape(remotePath);
        string fullCmd = useSudo
            ? $"printf '%s\\n' {ShellEscape(req.Password)} | sudo -S -p '' cat {escapedPath} 2>/dev/null"
            : $"cat {escapedPath} 2>/dev/null";

        using var cmd = client.CreateCommand(fullCmd);
        cmd.CommandTimeout = TimeSpan.FromSeconds(90);
        var asyncResult = cmd.BeginExecute();

        using (var fs = File.Create(localPath))
        {
            cmd.OutputStream.CopyTo(fs);
        }

        cmd.EndExecute(asyncResult);
    }

    private static string ShellEscape(string value)
    {
        // POSIX single-quote escaping: ' -> '\''
        return "'" + value.Replace("'", "'\\''") + "'";
    }
}
