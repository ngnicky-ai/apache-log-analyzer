using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using ApacheLogAnalyzer.Models;
using ApacheLogAnalyzer.Services;

namespace ApacheLogAnalyzer.Views;

public partial class ShodanLookupWindow : Window
{
    private readonly ShodanService _shodanService;
    private ShodanHostResult? _currentResult;
    private CancellationTokenSource? _cts;
    private double _zoom = 1.0;

    public ShodanLookupWindow(ShodanService shodanService, string? initialIp = null)
    {
        InitializeComponent();
        _shodanService = shodanService;

        var key = ShodanService.LoadApiKey(out var keySource);
        TxtKeySource.Text = string.IsNullOrWhiteSpace(key)
            ? "Shodan API 키: 미설정 (InternetDB 폴백)"
            : $"Shodan API 키 로드됨 ({System.IO.Path.GetFileName(keySource.TrimEnd(')'))})";

        if (!string.IsNullOrWhiteSpace(initialIp))
        {
            IpInputBox.Text = initialIp.Trim();
            Loaded += async (_, _) => await LookupAsync(initialIp.Trim(), forceRefresh: false);
        }
    }

    private async Task LookupAsync(string ip, bool forceRefresh)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            ShowBanner("조회할 IP 주소를 입력하십시오.", isError: true);
            return;
        }

        _cts?.Cancel();
        _cts = new CancellationTokenSource();

        QueryButton.IsEnabled = false;
        LoadingPanel.Visibility = Visibility.Visible;
        LoadingText.Text = $"Shodan에서 {ip} 정보를 조회하는 중...";
        MessageBanner.Visibility = Visibility.Collapsed;

        try
        {
            var result = await _shodanService.LookupHostAsync(ip, forceRefresh, _cts.Token);
            _currentResult = result;
            RenderResult(result);
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer lookup
        }
        catch (Exception ex)
        {
            ShowBanner($"조회 중 오류가 발생했습니다: {ex.Message}", isError: true);
        }
        finally
        {
            LoadingPanel.Visibility = Visibility.Collapsed;
            QueryButton.IsEnabled = true;
        }
    }

    private void RenderResult(ShodanHostResult r)
    {
        SourceBadge.Visibility = Visibility.Visible;
        SourceBadgeText.Text = r.StatusBadgeText;

        if (!r.Success)
        {
            SummaryCard.Visibility = Visibility.Collapsed;
            ServicesArea.Visibility = Visibility.Collapsed;
            ShowBanner(r.ErrorMessage, isError: true);
            return;
        }

        if (!string.IsNullOrWhiteSpace(r.ErrorMessage))
        {
            ShowBanner($"참고: {r.ErrorMessage} — Shodan InternetDB 공개 데이터로 대체 조회했습니다.", isError: false);
        }
        else
        {
            MessageBanner.Visibility = Visibility.Collapsed;
        }

        SummaryCard.Visibility = Visibility.Visible;
        ServicesArea.Visibility = Visibility.Visible;

        TxtIp.Text = r.IpAddress;
        TxtOrgIsp.Text = $"{r.Organization}  /  ISP: {r.Isp}";
        TxtAsnLoc.Text = $"{r.Asn}  ·  {r.LocationText}";
        TxtOs.Text = r.OperatingSystem;
        TxtHostnames.Text = r.HostnamesText;
        TxtLastUpdate.Text = r.LastUpdate;

        OpenPortsList.ItemsSource = r.Ports.OrderBy(p => p).ToList();
        TxtTags.Text = r.TagsText;
        TxtVulns.Text = r.VulnsText;

        if (r.Vulns.Count == 0)
        {
            VulnsBox.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#F0FDF4"));
            VulnsBox.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#BBF7D0"));
            TxtVulns.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#166534"));
        }
        else
        {
            VulnsBox.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FFF7ED"));
            VulnsBox.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FDBA74"));
            TxtVulns.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#9A3412"));
        }

        ServicesGrid.ItemsSource = r.Services;
        if (r.Services.Count > 0)
        {
            ServicesGrid.SelectedIndex = 0;
        }
        else
        {
            TxtSelectedPortMeta.Text = string.Empty;
            TxtSelectedServiceSubtitle.Text = string.Empty;
            TxtBannerHeaders.Text = "탐지된 서비스 배너/헤더가 없습니다.";
        }
    }

    private void ShowBanner(string message, bool isError)
    {
        MessageBanner.Visibility = Visibility.Visible;
        MessageBannerText.Text = message;
        if (isError)
        {
            MessageBanner.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FEF2F2"));
            MessageBanner.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FECACA"));
            MessageBannerText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#991B1B"));
        }
        else
        {
            MessageBanner.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FFFBEB"));
            MessageBanner.BorderBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#FDE68A"));
            MessageBannerText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#92400E"));
        }
    }

    private void ServicesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ServicesGrid.SelectedItem is not ShodanServiceInfo svc)
            return;

        TxtSelectedPortMeta.Text = $"{svc.PortLabel}  ·  {svc.ServiceSummary}";
        TxtSelectedServiceSubtitle.Text =
            $"모듈: {svc.Module}  |  Server: {svc.ServerHeader}" +
            (svc.HttpStatus.HasValue ? $"  |  HTTP {svc.HttpStatus.Value}" : string.Empty) +
            (!string.IsNullOrWhiteSpace(svc.Timestamp) ? $"  |  수집 시각: {svc.Timestamp}" : string.Empty);
        TxtBannerHeaders.Text = svc.HeaderDisplayText;
    }

    private async void Query_Click(object sender, RoutedEventArgs e)
        => await LookupAsync(IpInputBox.Text.Trim(), forceRefresh: false);

    private async void ForceRefresh_Click(object sender, RoutedEventArgs e)
        => await LookupAsync(IpInputBox.Text.Trim(), forceRefresh: true);

    private async void IpInputBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            await LookupAsync(IpInputBox.Text.Trim(), forceRefresh: false);
    }

    private void CopySummary_Click(object sender, RoutedEventArgs e)
    {
        if (_currentResult is null || !_currentResult.Success)
            return;

        var r = _currentResult;
        var sb = new StringBuilder();
        sb.AppendLine($"[Shodan IP 조회 결과] {r.IpAddress} ({r.DataSource})");
        sb.AppendLine($"조직/ISP: {r.Organization} / {r.Isp} ({r.Asn})");
        sb.AppendLine($"위치: {r.LocationText} | OS: {r.OperatingSystem}");
        sb.AppendLine($"열린 포트: {r.PortsSummaryText}");
        sb.AppendLine($"호스트명: {r.HostnamesText}");
        sb.AppendLine($"CVE: {r.VulnsText}");
        sb.AppendLine();
        foreach (var s in r.Services)
        {
            sb.AppendLine($"--- {s.PortLabel} | {s.ServiceSummary} (Server: {s.ServerHeader}) ---");
            sb.AppendLine(s.HeaderDisplayText);
            sb.AppendLine();
        }

        Clipboard.SetText(sb.ToString());
        ShowBanner("Shodan 조회 요약을 클립보드에 복사했습니다.", isError: false);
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
