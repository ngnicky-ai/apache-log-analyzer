using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using ApacheLogAnalyzer.Models;
using ApacheLogAnalyzer.Services;
using Microsoft.Win32;

namespace ApacheLogAnalyzer.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly AnalyticsService _analyticsService = new();
    private readonly ReportExportService _reportExportService = new();
    private CancellationTokenSource? _cts;

    public ShodanService ShodanService { get; } = new();
    public event Action<string?>? ShodanLookupRequested;

    private AnalysisResult? _result;
    private bool _isBusy;
    private double _progressValue;
    private string _statusMessage = "Apache 로그 파일 또는 로그 디렉터리를 열거나 창에 드래그하여 분석을 시작하세요.";
    private int _selectedTabIndex;

    // Dashboard & Detections selection
    private ThreatDetection? _selectedDashboardThreat;
    private ThreatDetection? _selectedDetection;

    // Detections filters
    private string _detectionSearchText = string.Empty;
    private string _selectedSeverityFilter = "전체";

    // IP filters
    private string _ipSearchText = string.Empty;
    private bool _onlyThreatIps;
    private IpStatItem? _selectedIpStat;

    // URL filters
    private string _urlSearchText = string.Empty;
    private bool _onlyThreatOrErrorUrls;
    private UrlStatItem? _selectedUrlStat;

    // Status code selection
    private StatusCodeStatItem? _selectedStatusStat;

    // Raw logs filters
    private string _logSearchText = string.Empty;
    private string _selectedLogStatusCategory = "전체";
    private bool _onlyThreatLogs;
    private HashSet<long>? _pinnedLogIndices;
    private string _activeLogFilterBanner = string.Empty;
    private ApacheLogEntry? _selectedLogEntry;

    public MainViewModel()
    {
        OpenFilesCommand = new RelayCommand(async () => await OpenFilesAsync(), () => !IsBusy);
        OpenFolderCommand = new RelayCommand(async () => await OpenFolderAsync(), () => !IsBusy);
        LoadSamplesCommand = new RelayCommand(async () => await LoadSamplesAsync(), () => !IsBusy && HasSamplesDirectory);
        ReapplyRulesCommand = new RelayCommand(async () => await ReapplyRulesAsync(), () => !IsBusy && HasResult);
        OpenRulesFolderCommand = new RelayCommand(OpenRulesFolder);
        ExportHtmlReportCommand = new RelayCommand(async () => await ExportHtmlReportAsync(), () => !IsBusy && HasResult);
        ExportDetectionsCsvCommand = new RelayCommand(async () => await ExportDetectionsCsvAsync(), () => !IsBusy && HasResult);
        ExportFilteredLogsCsvCommand = new RelayCommand(async () => await ExportFilteredLogsCsvAsync(), () => !IsBusy && HasResult);

        ViewRelatedLogsCommand = new RelayCommand(p => ViewRelatedLogs(p as ThreatDetection));
        FilterByDetectionIpCommand = new RelayCommand(p =>
        {
            if (p is ThreatDetection d)
                JumpToLogsForIp(d.SourceIp);
        });
        FilterLogsByIpCommand = new RelayCommand(p =>
        {
            var ip = p is IpStatItem item ? item.IpAddress : SelectedIpStat?.IpAddress;
            if (!string.IsNullOrWhiteSpace(ip)) JumpToLogsForIp(ip);
        });
        FilterLogsByUrlCommand = new RelayCommand(p =>
        {
            var path = p is UrlStatItem item ? item.Path : SelectedUrlStat?.Path;
            if (!string.IsNullOrWhiteSpace(path)) JumpToLogsForUrl(path);
        });
        FilterLogsByStatusCommand = new RelayCommand(p =>
        {
            int? code = p is StatusCodeStatItem item ? item.StatusCode : SelectedStatusStat?.StatusCode;
            if (code.HasValue) JumpToLogsForStatus(code.Value);
        });
        ClearLogFilterCommand = new RelayCommand(ClearLogFilters);
        GoToDetectionsTabCommand = new RelayCommand(() => SelectedTabIndex = 1);
        SetSeverityFilterCommand = new RelayCommand(p =>
        {
            if (p is string sev) SelectedSeverityFilter = sev;
        });
        LookupShodanCommand = new RelayCommand(ExecuteLookupShodan);

        SampleDirectoryPath = FindSamplesDirectory();
    }

    // Collections for UI binding
    public ObservableCollection<ThreatDetection> DashboardTopThreats { get; } = [];
    public ObservableCollection<ThreatDetection> FilteredDetections { get; } = [];
    public ObservableCollection<IpStatItem> TopDashboardIps { get; } = [];
    public ObservableCollection<UrlStatItem> TopDashboardUrls { get; } = [];
    public ObservableCollection<StatusGroupSummary> StatusGroups { get; } = [];
    public ObservableCollection<StatusCodeStatItem> StatusStats { get; } = [];
    public ObservableCollection<TimelineBucket> TimelineBuckets { get; } = [];
    public ObservableCollection<IpStatItem> FilteredIpStats { get; } = [];
    public ObservableCollection<UrlStatItem> FilteredUrlStats { get; } = [];
    public ObservableCollection<ApacheLogEntry> FilteredLogs { get; } = [];

    public string[] StatusCategoryOptions { get; } = ["전체", "2xx", "3xx", "4xx", "5xx"];

    // Commands
    public ICommand OpenFilesCommand { get; }
    public ICommand OpenFolderCommand { get; }
    public ICommand LoadSamplesCommand { get; }
    public ICommand ReapplyRulesCommand { get; }
    public ICommand OpenRulesFolderCommand { get; }
    public ICommand ExportHtmlReportCommand { get; }
    public ICommand ExportDetectionsCsvCommand { get; }
    public ICommand ExportFilteredLogsCsvCommand { get; }
    public ICommand ViewRelatedLogsCommand { get; }
    public ICommand FilterByDetectionIpCommand { get; }
    public ICommand FilterLogsByIpCommand { get; }
    public ICommand FilterLogsByUrlCommand { get; }
    public ICommand FilterLogsByStatusCommand { get; }
    public ICommand ClearLogFilterCommand { get; }
    public ICommand GoToDetectionsTabCommand { get; }
    public ICommand SetSeverityFilterCommand { get; }
    public ICommand LookupShodanCommand { get; }

    public string? SampleDirectoryPath { get; }
    public bool HasSamplesDirectory => !string.IsNullOrEmpty(SampleDirectoryPath);

    public AnalysisResult? Result
    {
        get => _result;
        private set
        {
            if (SetProperty(ref _result, value))
            {
                OnPropertyChanged(nameof(HasResult));
                OnPropertyChanged(nameof(HeaderSourceSummary));
                OnPropertyChanged(nameof(HeaderRulesSummary));
                OnPropertyChanged(nameof(DetectionsTabHeader));
                OnPropertyChanged(nameof(IpsTabHeader));
                OnPropertyChanged(nameof(UrlsTabHeader));
                OnPropertyChanged(nameof(StatusTabHeader));
                OnPropertyChanged(nameof(LogsTabHeader));
                OnPropertyChanged(nameof(TotalTrafficText));
                OnPropertyChanged(nameof(ErrorRateText));
                OnPropertyChanged(nameof(ThreatSeverityBreakdownText));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool HasResult => Result is not null;

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
                RelayCommand.RaiseCanExecuteChanged();
        }
    }

    public double ProgressValue
    {
        get => _progressValue;
        private set => SetProperty(ref _progressValue, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => SetProperty(ref _selectedTabIndex, value);
    }

    public ThreatDetection? SelectedDashboardThreat
    {
        get => _selectedDashboardThreat;
        set => SetProperty(ref _selectedDashboardThreat, value);
    }

    public ThreatDetection? SelectedDetection
    {
        get => _selectedDetection;
        set => SetProperty(ref _selectedDetection, value);
    }

    public string DetectionSearchText
    {
        get => _detectionSearchText;
        set
        {
            if (SetProperty(ref _detectionSearchText, value))
                ApplyDetectionFilter();
        }
    }

    public string SelectedSeverityFilter
    {
        get => _selectedSeverityFilter;
        set
        {
            if (SetProperty(ref _selectedSeverityFilter, value))
                ApplyDetectionFilter();
        }
    }

    public string IpSearchText
    {
        get => _ipSearchText;
        set
        {
            if (SetProperty(ref _ipSearchText, value))
                ApplyIpFilter();
        }
    }

    public bool OnlyThreatIps
    {
        get => _onlyThreatIps;
        set
        {
            if (SetProperty(ref _onlyThreatIps, value))
                ApplyIpFilter();
        }
    }

    public IpStatItem? SelectedIpStat
    {
        get => _selectedIpStat;
        set => SetProperty(ref _selectedIpStat, value);
    }

    public string UrlSearchText
    {
        get => _urlSearchText;
        set
        {
            if (SetProperty(ref _urlSearchText, value))
                ApplyUrlFilter();
        }
    }

    public bool OnlyThreatOrErrorUrls
    {
        get => _onlyThreatOrErrorUrls;
        set
        {
            if (SetProperty(ref _onlyThreatOrErrorUrls, value))
                ApplyUrlFilter();
        }
    }

    public UrlStatItem? SelectedUrlStat
    {
        get => _selectedUrlStat;
        set => SetProperty(ref _selectedUrlStat, value);
    }

    public StatusCodeStatItem? SelectedStatusStat
    {
        get => _selectedStatusStat;
        set => SetProperty(ref _selectedStatusStat, value);
    }

    public string LogSearchText
    {
        get => _logSearchText;
        set
        {
            if (SetProperty(ref _logSearchText, value))
                ApplyLogFilter();
        }
    }

    public string SelectedLogStatusCategory
    {
        get => _selectedLogStatusCategory;
        set
        {
            if (SetProperty(ref _selectedLogStatusCategory, value))
                ApplyLogFilter();
        }
    }

    public bool OnlyThreatLogs
    {
        get => _onlyThreatLogs;
        set
        {
            if (SetProperty(ref _onlyThreatLogs, value))
                ApplyLogFilter();
        }
    }

    public string ActiveLogFilterBanner
    {
        get => _activeLogFilterBanner;
        private set
        {
            if (SetProperty(ref _activeLogFilterBanner, value))
                OnPropertyChanged(nameof(HasActiveLogFilterBanner));
        }
    }

    public bool HasActiveLogFilterBanner => !string.IsNullOrEmpty(ActiveLogFilterBanner);

    public ApacheLogEntry? SelectedLogEntry
    {
        get => _selectedLogEntry;
        set => SetProperty(ref _selectedLogEntry, value);
    }

    // Formatted summary properties
    public string HeaderSourceSummary => Result is null
        ? "분석 대상 미선택"
        : $"{Result.SourceDisplayName}  ·  {ApacheLogEntry.FormatBytes(Result.TotalFileBytes)}";

    public string HeaderRulesSummary => Result is null
        ? "기본 시그니처 + 행위 분석 엔진 대기"
        : $"사용자 규칙 {Result.CustomRulesLoadedCount}개 적용 · 로그 {Result.TotalRequests:N0}건";

    public string DetectionsTabHeader => Result is null ? "탐지 결과" : $"탐지 결과 ({Result.ThreatGroupCount:N0})";
    public string IpsTabHeader => Result is null ? "IP별 분석" : $"IP별 분석 ({Result.UniqueIpCount:N0})";
    public string UrlsTabHeader => Result is null ? "URL 분석" : $"URL 분석 ({Result.UniqueUrlCount:N0})";
    public string StatusTabHeader => Result is null ? "상태 코드" : $"상태 코드 ({Result.StatusStats.Count})";
    public string LogsTabHeader => Result is null ? "전체 로그" : $"전체 로그 ({Result.TotalRequests:N0})";

    public string TotalTrafficText => Result is null ? "0 B" : ApacheLogEntry.FormatBytes(Result.TotalTrafficBytes);
    public string ErrorRateText => Result is null ? "0.0%" : $"{Result.ErrorRate:F1}%";
    public string ThreatSeverityBreakdownText => Result is null
        ? "-"
        : $"심각 {Result.CriticalCount} · 높음 {Result.HighCount} · 보통 {Result.MediumCount} · 낮음 {Result.LowCount}";

    public string FilteredDetectionCountText => $"{FilteredDetections.Count:N0}건";
    public string FilteredLogCountText => $"{FilteredLogs.Count:N0}건";

    public async Task OpenFilesAsync()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Apache 로그 파일 선택 (복수 선택 가능)",
            Filter = "Apache 로그 파일 (*.log;*.txt;*.gz)|*.log;*.txt;*.gz|모든 파일 (*.*)|*.*",
            Multiselect = true
        };

        if (HasSamplesDirectory)
            dialog.InitialDirectory = SampleDirectoryPath;

        if (dialog.ShowDialog() == true && dialog.FileNames.Length > 0)
        {
            await AnalyzePathsAsync(dialog.FileNames);
        }
    }

    public async Task OpenFolderAsync()
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Apache 로그 디렉터리 선택 (하위 폴더 포함 자동 탐색)"
        };

        if (HasSamplesDirectory)
            dialog.InitialDirectory = SampleDirectoryPath;

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            await AnalyzePathsAsync([dialog.FolderName]);
        }
    }

    public async Task LoadSamplesAsync()
    {
        if (!string.IsNullOrEmpty(SampleDirectoryPath) && Directory.Exists(SampleDirectoryPath))
        {
            await AnalyzePathsAsync([SampleDirectoryPath]);
        }
    }

    public async Task AnalyzeDroppedPathsAsync(string[] paths)
    {
        if (paths.Length == 0 || IsBusy) return;
        await AnalyzePathsAsync(paths);
    }

    public async Task AnalyzePathsAsync(IEnumerable<string> paths)
    {
        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        IsBusy = true;
        ProgressValue = 5;

        var progress = new Progress<AnalysisProgress>(p =>
        {
            StatusMessage = p.Message;
            ProgressValue = p.Percentage;
        });

        try
        {
            var analysis = await _analyticsService.AnalyzePathsAsync(paths, includeSubdirectories: true, progress, _cts.Token);
            ApplyResult(analysis);
            StatusMessage =
                $"분석 완료: 파일 {analysis.LoadedFiles.Count}개, 로그 {analysis.TotalRequests:N0}건" +
                (analysis.TotalSkippedLines > 0 ? $" (파싱 제외 {analysis.TotalSkippedLines:N0}줄)" : string.Empty) +
                $", 보안 위협 그룹 {analysis.ThreatGroupCount:N0}건 탐지 ({analysis.ElapsedMilliseconds / 1000.0:F2}초)";
            ProgressValue = 100;
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "분석이 취소되었습니다.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"분석 오류: {ex.Message}";
            MessageBox.Show(ex.Message, "Apache 로그 분석 오류", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task ReapplyRulesAsync()
    {
        if (Result is null || IsBusy) return;

        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        IsBusy = true;
        ProgressValue = 20;

        var progress = new Progress<AnalysisProgress>(p =>
        {
            StatusMessage = p.Message;
            ProgressValue = p.Percentage;
        });

        try
        {
            var updated = await _analyticsService.ReapplyRulesAsync(Result, progress, _cts.Token);
            ApplyResult(updated);
            StatusMessage =
                $"규칙 다시 적용 완료: 사용자 정의 규칙 {updated.CustomRulesLoadedCount}개 로드, 보안 위협 그룹 {updated.ThreatGroupCount:N0}건 탐지 ({updated.ElapsedMilliseconds / 1000.0:F2}초)";
            ProgressValue = 100;
        }
        catch (Exception ex)
        {
            StatusMessage = $"규칙 재적용 오류: {ex.Message}";
            MessageBox.Show(ex.Message, "규칙 재적용 오류", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyResult(AnalysisResult analysis)
    {
        Result = analysis;

        // Reset pinned filters
        _pinnedLogIndices = null;
        ActiveLogFilterBanner = string.Empty;
        _logSearchText = string.Empty;
        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        OnPropertyChanged(nameof(LogSearchText));
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));

        // Populate dashboard slices
        ReplaceCollection(DashboardTopThreats, analysis.Detections.Take(20));
        ReplaceCollection(TopDashboardIps, analysis.IpStats.Take(10));
        ReplaceCollection(TopDashboardUrls, analysis.UrlStats.Take(10));
        ReplaceCollection(StatusGroups, analysis.StatusGroups);
        ReplaceCollection(StatusStats, analysis.StatusStats);
        ReplaceCollection(TimelineBuckets, analysis.Timeline);

        SelectedDashboardThreat = DashboardTopThreats.FirstOrDefault();

        ApplyDetectionFilter();
        ApplyIpFilter();
        ApplyUrlFilter();
        ApplyLogFilter();
    }

    private void ApplyDetectionFilter()
    {
        if (Result is null)
        {
            FilteredDetections.Clear();
            OnPropertyChanged(nameof(FilteredDetectionCountText));
            return;
        }

        IEnumerable<ThreatDetection> query = Result.Detections;

        if (!string.IsNullOrEmpty(SelectedSeverityFilter) && SelectedSeverityFilter != "전체")
        {
            query = query.Where(d => d.SeverityLabel == SelectedSeverityFilter);
        }

        if (!string.IsNullOrWhiteSpace(DetectionSearchText))
        {
            var q = DetectionSearchText.Trim();
            query = query.Where(d =>
                d.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                d.Category.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                d.SourceIp.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                d.TargetSummary.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                d.MitreAttack.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                d.Description.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        var list = query.ToList();
        ReplaceCollection(FilteredDetections, list);
        OnPropertyChanged(nameof(FilteredDetectionCountText));

        if (SelectedDetection is null || !list.Contains(SelectedDetection))
            SelectedDetection = list.FirstOrDefault();
    }

    private void ApplyIpFilter()
    {
        if (Result is null)
        {
            FilteredIpStats.Clear();
            return;
        }

        IEnumerable<IpStatItem> query = Result.IpStats;
        if (OnlyThreatIps)
            query = query.Where(i => i.ThreatCount > 0);

        if (!string.IsNullOrWhiteSpace(IpSearchText))
        {
            var q = IpSearchText.Trim();
            query = query.Where(i =>
                i.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                i.TopUserAgent.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        ReplaceCollection(FilteredIpStats, query.Take(1000));
    }

    private void ApplyUrlFilter()
    {
        if (Result is null)
        {
            FilteredUrlStats.Clear();
            return;
        }

        IEnumerable<UrlStatItem> query = Result.UrlStats;
        if (OnlyThreatOrErrorUrls)
            query = query.Where(u => u.ThreatCount > 0 || u.Count4xx > 0 || u.Count5xx > 0);

        if (!string.IsNullOrWhiteSpace(UrlSearchText))
        {
            var q = UrlSearchText.Trim();
            query = query.Where(u =>
                u.Path.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                u.PrimaryMethod.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        ReplaceCollection(FilteredUrlStats, query.Take(1500));
    }

    private void ApplyLogFilter()
    {
        if (Result is null)
        {
            FilteredLogs.Clear();
            OnPropertyChanged(nameof(FilteredLogCountText));
            return;
        }

        IEnumerable<ApacheLogEntry> query = Result.Entries;

        if (_pinnedLogIndices is not null)
        {
            var pinned = _pinnedLogIndices;
            query = query.Where(e => pinned.Contains(e.GlobalIndex));
        }

        if (OnlyThreatLogs)
            query = query.Where(e => e.IsThreat);

        if (!string.IsNullOrEmpty(SelectedLogStatusCategory) && SelectedLogStatusCategory != "전체")
            query = query.Where(e => e.StatusCategory == SelectedLogStatusCategory);

        if (!string.IsNullOrWhiteSpace(LogSearchText))
        {
            var q = LogSearchText.Trim();
            query = query.Where(e =>
                e.ClientIp.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.RawUrl.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.DecodedUrl.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.UserAgent.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.ThreatTagSummary.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.StatusCode.ToString().Contains(q, StringComparison.Ordinal) ||
                e.SourceFile.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        var list = query.ToList();
        ReplaceCollection(FilteredLogs, list);
        OnPropertyChanged(nameof(FilteredLogCountText));
        SelectedLogEntry = list.FirstOrDefault();
    }

    private void ViewRelatedLogs(ThreatDetection? detection)
    {
        if (detection is null || Result is null) return;

        _pinnedLogIndices = detection.RelatedLogIndices.ToHashSet();
        _logSearchText = string.Empty;
        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        OnPropertyChanged(nameof(LogSearchText));
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));

        ActiveLogFilterBanner = $"탐지 항목 필터 적용 중: [{detection.SeverityLabel}] {detection.Title} ({detection.RelatedLogIndices.Count:N0}건)";
        ApplyLogFilter();
        SelectedTabIndex = 5; // 전체 로그 탭으로 이동
    }

    public void JumpToLogsForIp(string ip)
    {
        if (Result is null || string.IsNullOrWhiteSpace(ip)) return;

        _pinnedLogIndices = null;
        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        _logSearchText = ip;
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));
        OnPropertyChanged(nameof(LogSearchText));

        ActiveLogFilterBanner = $"IP 필터 적용 중: {ip}";
        ApplyLogFilter();
        SelectedTabIndex = 5;
    }

    public void JumpToLogsForUrl(string path)
    {
        if (Result is null || string.IsNullOrWhiteSpace(path)) return;

        _pinnedLogIndices = null;
        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        _logSearchText = path;
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));
        OnPropertyChanged(nameof(LogSearchText));

        ActiveLogFilterBanner = $"URL 경로 필터 적용 중: {path}";
        ApplyLogFilter();
        SelectedTabIndex = 5;
    }

    public void JumpToLogsForStatus(int statusCode)
    {
        if (Result is null) return;

        _pinnedLogIndices = Result.Entries
            .Where(e => e.StatusCode == statusCode)
            .Select(e => e.GlobalIndex)
            .ToHashSet();

        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        _logSearchText = string.Empty;
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));
        OnPropertyChanged(nameof(LogSearchText));

        ActiveLogFilterBanner = $"HTTP 상태 코드 필터 적용 중: HTTP {statusCode} ({_pinnedLogIndices.Count:N0}건)";
        ApplyLogFilter();
        SelectedTabIndex = 5;
    }

    private void ExecuteLookupShodan(object? parameter)
    {
        string? ip = parameter switch
        {
            ThreatDetection d => d.SourceIp,
            IpStatItem ipStat => ipStat.IpAddress,
            ApacheLogEntry log => log.ClientIp,
            string s => s,
            _ => SelectedTabIndex switch
            {
                0 => SelectedDashboardThreat?.SourceIp,
                1 => SelectedDetection?.SourceIp,
                2 => SelectedIpStat?.IpAddress,
                5 => SelectedLogEntry?.ClientIp,
                _ => null
            }
        };

        ShodanLookupRequested?.Invoke(ip);
    }

    private void ClearLogFilters()
    {
        _pinnedLogIndices = null;
        ActiveLogFilterBanner = string.Empty;
        _logSearchText = string.Empty;
        _selectedLogStatusCategory = "전체";
        _onlyThreatLogs = false;
        OnPropertyChanged(nameof(LogSearchText));
        OnPropertyChanged(nameof(SelectedLogStatusCategory));
        OnPropertyChanged(nameof(OnlyThreatLogs));
        ApplyLogFilter();
    }

    private void OpenRulesFolder()
    {
        try
        {
            var dir = CustomRuleLoader.GetRulesDirectory();
            Process.Start(new ProcessStartInfo
            {
                FileName = dir,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"규칙 폴더를 열 수 없습니다: {ex.Message}", "알림", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async Task ExportHtmlReportAsync()
    {
        if (Result is null) return;

        var dialog = new SaveFileDialog
        {
            Title = "HTML 보안 분석 보고서 저장",
            Filter = "HTML 보고서 (*.html)|*.html",
            FileName = $"Apache_보안분석보고서_{DateTime.Now:yyyyMMdd_HHmmss}.html"
        };

        if (dialog.ShowDialog() != true) return;

        try
        {
            await _reportExportService.ExportHtmlReportAsync(Result, dialog.FileName);
            StatusMessage = $"HTML 보고서 저장 완료: {dialog.FileName}";
            var open = MessageBox.Show(
                "HTML 보안 분석 보고서를 저장했습니다. 지금 브라우저에서 열어보시겠습니까?",
                "보고서 저장 완료",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information);
            if (open == MessageBoxResult.Yes)
            {
                Process.Start(new ProcessStartInfo { FileName = dialog.FileName, UseShellExecute = true });
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"HTML 보고서 저장 실패: {ex.Message}", "오류", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task ExportDetectionsCsvAsync()
    {
        if (Result is null) return;

        var dialog = new SaveFileDialog
        {
            Title = "탐지 결과 CSV 저장",
            Filter = "CSV 파일 (*.csv)|*.csv",
            FileName = $"Apache_위협탐지결과_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dialog.ShowDialog() != true) return;

        try
        {
            await _reportExportService.ExportDetectionsCsvAsync(Result.Detections, dialog.FileName);
            StatusMessage = $"탐지 결과 CSV 저장 완료: {dialog.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"CSV 저장 실패: {ex.Message}", "오류", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task ExportFilteredLogsCsvAsync()
    {
        if (Result is null) return;

        var dialog = new SaveFileDialog
        {
            Title = "필터링된 로그 CSV 저장",
            Filter = "CSV 파일 (*.csv)|*.csv",
            FileName = $"Apache_필터로그_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dialog.ShowDialog() != true) return;

        try
        {
            await _reportExportService.ExportLogsCsvAsync(FilteredLogs, dialog.FileName);
            StatusMessage = $"로그 CSV 저장 완료 ({FilteredLogs.Count:N0}건): {dialog.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"CSV 저장 실패: {ex.Message}", "오류", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void ReplaceCollection<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var item in items)
            target.Add(item);
    }

    private static string? FindSamplesDirectory()
    {
        var current = AppContext.BaseDirectory;
        for (int i = 0; i < 6 && !string.IsNullOrEmpty(current); i++)
        {
            var candidate = Path.Combine(current, "samples");
            if (Directory.Exists(candidate) && Directory.EnumerateFiles(candidate).Any())
                return candidate;
            current = Directory.GetParent(current)?.FullName;
        }
        return null;
    }
}
