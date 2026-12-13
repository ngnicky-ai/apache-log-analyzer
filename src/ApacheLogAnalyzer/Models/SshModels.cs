using System.ComponentModel;

namespace ApacheLogAnalyzer.Models;

public enum RemoteLogSourceType
{
    HostFile,
    DockerContainerFile,
    DockerStdout
}

public sealed class SshConnectionRequest
{
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public bool UseSudo { get; set; } = true;
    public string CustomPathsText { get; set; } = string.Empty;
    public int? ModifiedWithinDays { get; set; }
    public bool IncludeErrorLogs { get; set; } = false;
    public bool IncludeDockerContainers { get; set; } = true;
}

public sealed class RemoteLogFileInfo : INotifyPropertyChanged
{
    private bool _isSelected = true;

    public RemoteLogSourceType SourceType { get; set; } = RemoteLogSourceType.HostFile;
    public string ContainerId { get; set; } = string.Empty;
    public string ContainerName { get; set; } = string.Empty;
    public string ContainerImage { get; set; } = string.Empty;

    public string RemotePath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string DirectoryPath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTimeOffset? LastModified { get; set; }
    public string LastModifiedText { get; set; } = "-";
    public bool RequiresSudo { get; set; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (_isSelected == value) return;
            _isSelected = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
        }
    }

    public string SizeText => SizeBytes > 0 ? ApacheLogEntry.FormatBytes(SizeBytes) : "스트림";

    public string SourceBadgeText => SourceType switch
    {
        RemoteLogSourceType.DockerContainerFile => $"Docker ({ContainerName})",
        RemoteLogSourceType.DockerStdout => $"Docker stdout ({ContainerName})",
        _ => "호스트"
    };

    public string DisplayPath => SourceType switch
    {
        RemoteLogSourceType.DockerContainerFile => $"{RemotePath}",
        RemoteLogSourceType.DockerStdout => "docker logs (stdout / stderr)",
        _ => RemotePath
    };

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class DockerContainerInfo
{
    public string ContainerId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Image { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string Ports { get; set; } = string.Empty;
    public bool IsRunning { get; set; }
    public int DiscoveredLogCount { get; set; }
}

public sealed class CandidateDirectoryStatus
{
    public string Path { get; set; } = string.Empty;
    public bool Exists { get; set; }
    public int AccessLogCount { get; set; }
    public string? CustomStatusText { get; set; }

    public string StatusText => !string.IsNullOrEmpty(CustomStatusText)
        ? CustomStatusText
        : Exists
            ? (AccessLogCount > 0 ? $"탐지됨 ({AccessLogCount}개 로그)" : "존재함 (액세스 로그 없음)")
            : "경로 없음";
}

public sealed class SshDiscoveryResult
{
    public bool Success { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
    public string ServerHostname { get; set; } = "-";
    public string ServerOsInfo { get; set; } = "-";
    public string SudoStatus { get; set; } = "-";
    public bool DockerAvailable { get; set; }
    public string DockerStatus { get; set; } = "-";
    public List<DockerContainerInfo> DiscoveredContainers { get; set; } = [];
    public List<CandidateDirectoryStatus> CheckedDirectories { get; set; } = [];
    public List<RemoteLogFileInfo> DiscoveredFiles { get; set; } = [];
}

public sealed class SshCollectResult
{
    public bool Success { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
    public string LocalDirectory { get; set; } = string.Empty;
    public List<string> DownloadedFiles { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}
