using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace ApacheLogAnalyzer.Models;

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
}

public sealed class RemoteLogFileInfo : INotifyPropertyChanged
{
    private bool _isSelected = true;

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

    public string SizeText => ApacheLogEntry.FormatBytes(SizeBytes);

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class CandidateDirectoryStatus
{
    public string Path { get; set; } = string.Empty;
    public bool Exists { get; set; }
    public int AccessLogCount { get; set; }
    public string StatusText => Exists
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
