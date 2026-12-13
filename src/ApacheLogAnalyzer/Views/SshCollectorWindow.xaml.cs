using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using ApacheLogAnalyzer.Models;
using ApacheLogAnalyzer.Services;

namespace ApacheLogAnalyzer.Views;

public partial class SshCollectorWindow : Window
{
    private readonly SshLogCollectorService _sshService = new();
    private readonly ObservableCollection<CandidateDirectoryStatus> _checkedDirs = [];
    private readonly ObservableCollection<RemoteLogFileInfo> _discoveredFiles = [];
    private CancellationTokenSource? _cts;
    private double _zoom = 1.0;

    public List<string> CollectedLocalFiles { get; private set; } = [];
    public string CollectedSourceDisplayName { get; private set; } = string.Empty;

    public SshCollectorWindow()
    {
        InitializeComponent();
        DirsGrid.ItemsSource = _checkedDirs;
        FilesGrid.ItemsSource = _discoveredFiles;
    }

    private SshConnectionRequest BuildRequest()
    {
        int port = int.TryParse(TxtPort.Text.Trim(), out var p) && p is > 0 and <= 65535 ? p : 22;
        int? modifiedDays = null;
        if (CmbServerDays.SelectedItem is ComboBoxItem item &&
            int.TryParse(item.Tag?.ToString(), out var d) && d > 0)
        {
            modifiedDays = d;
        }

        return new SshConnectionRequest
        {
            Host = TxtHost.Text.Trim(),
            Port = port,
            Username = TxtUser.Text.Trim(),
            Password = PwdBox.Password,
            UseSudo = ChkUseSudo.IsChecked == true,
            IncludeDockerContainers = ChkIncludeDocker.IsChecked == true,
            IncludeErrorLogs = ChkIncludeErrorLogs.IsChecked == true,
            CustomPathsText = TxtCustomPaths.Text,
            ModifiedWithinDays = modifiedDays
        };
    }

    private async void Discover_Click(object sender, RoutedEventArgs e)
        => await DiscoverAsync();

    private async void PwdBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            await DiscoverAsync();
    }

    private async Task DiscoverAsync()
    {
        var req = BuildRequest();
        if (string.IsNullOrWhiteSpace(req.Host) || string.IsNullOrWhiteSpace(req.Username))
        {
            ShowBanner("호스트(IP)와 사용자명을 입력하십시오.", isError: true);
            return;
        }

        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        SetBusy(true, "SSH 서버에 연결 중...");
        BannerBox.Visibility = Visibility.Collapsed;
        _checkedDirs.Clear();
        _discoveredFiles.Clear();
        BtnCollect.IsEnabled = false;

        var progress = new Progress<AnalysisProgress>(p =>
        {
            TxtStatus.Text = p.Message;
            ProgressBar.Value = p.Percentage;
        });

        try
        {
            var result = await _sshService.DiscoverWebLogsAsync(req, progress, _cts.Token);
            if (!result.Success)
            {
                ShowBanner(result.ErrorMessage, isError: true);
                TxtServerMeta.Text = "연결 실패";
                return;
            }

            TxtServerMeta.Text = $"{result.ServerHostname} ({result.ServerOsInfo}) · {result.SudoStatus} · {result.DockerStatus}";

            foreach (var d in result.CheckedDirectories)
                _checkedDirs.Add(d);

            foreach (var f in result.DiscoveredFiles)
                _discoveredFiles.Add(f);

            int dockerLogsCount = _discoveredFiles.Count(f => f.SourceType != RemoteLogSourceType.HostFile);
            TxtFilesHeader.Text = dockerLogsCount > 0
                ? $"발견된 웹 로그 파일 ({_discoveredFiles.Count}개 · Docker {dockerLogsCount}개)"
                : $"발견된 웹 로그 파일 ({_discoveredFiles.Count}개)";
            BtnCollect.IsEnabled = _discoveredFiles.Count > 0;

            if (_discoveredFiles.Count == 0)
            {
                ShowBanner("후보 경로 및 Docker 컨테이너에서 웹 액세스 로그를 찾지 못했습니다. 추가 경로를 입력하거나 기간 필터를 '전체 파일'로 변경해 보세요.", isError: false);
            }
            else
            {
                ShowBanner($"탐색 완료: {result.ServerHostname}에서 {_discoveredFiles.Count}개 로그(Docker 컨테이너 {result.DiscoveredContainers.Count}개 확인)를 발견했습니다. 수집할 항목을 선택한 뒤 '선택 로그 수집 및 분석 시작'을 누르세요.", isError: false);
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void Collect_Click(object sender, RoutedEventArgs e)
    {
        var selected = _discoveredFiles.Where(f => f.IsSelected).ToList();
        if (selected.Count == 0)
        {
            ShowBanner("수집할 로그 파일을 하나 이상 체크하십시오.", isError: true);
            return;
        }

        var req = BuildRequest();
        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        SetBusy(true, $"선택한 로그 {selected.Count}개 수집 시작...");
        BannerBox.Visibility = Visibility.Collapsed;

        var progress = new Progress<AnalysisProgress>(p =>
        {
            TxtStatus.Text = p.Message;
            ProgressBar.Value = p.Percentage;
        });

        try
        {
            var res = await _sshService.CollectFilesAsync(req, selected, progress, _cts.Token);
            if (!res.Success)
            {
                ShowBanner(res.ErrorMessage, isError: true);
                return;
            }

            var hasDocker = selected.Any(f => f.SourceType != RemoteLogSourceType.HostFile);
            CollectedLocalFiles = res.DownloadedFiles;
            CollectedSourceDisplayName = hasDocker
                ? $"SSH/Docker: {req.Host} ({res.DownloadedFiles.Count}개 파일)"
                : $"SSH: {req.Host} ({res.DownloadedFiles.Count}개 파일)";
            DialogResult = true;
            Close();
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SelectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (var f in _discoveredFiles) f.IsSelected = true;
    }

    private void UnselectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (var f in _discoveredFiles) f.IsSelected = false;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        DialogResult = false;
        Close();
    }

    private void SetBusy(bool busy, string? message = null)
    {
        BtnDiscover.IsEnabled = !busy;
        BtnCollect.IsEnabled = !busy && _discoveredFiles.Count > 0;
        ProgressBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (!string.IsNullOrEmpty(message))
            TxtStatus.Text = message;
    }

    private void ShowBanner(string message, bool isError)
    {
        BannerBox.Visibility = Visibility.Visible;
        TxtBanner.Text = message;
        if (isError)
        {
            BannerBox.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FEF2F2"));
            BannerBox.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FECACA"));
            TxtBanner.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#991B1B"));
        }
        else
        {
            BannerBox.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#ECFDF5"));
            BannerBox.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#A7F3D0"));
            TxtBanner.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#065F46"));
        }
    }

    private void Window_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control)
            return;

        _zoom = Math.Round(Math.Clamp(_zoom + (e.Delta > 0 ? 0.10 : -0.10), 0.70, 2.00), 2);
        UiScaleTransform.ScaleX = _zoom;
        UiScaleTransform.ScaleY = _zoom;
        e.Handled = true;
    }

    private void Window_PreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control &&
            e.ChangedButton == MouseButton.Middle)
        {
            _zoom = 1.0;
            UiScaleTransform.ScaleX = 1.0;
            UiScaleTransform.ScaleY = 1.0;
            e.Handled = true;
        }
    }
}
