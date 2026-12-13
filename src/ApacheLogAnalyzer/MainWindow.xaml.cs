using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ApacheLogAnalyzer.Models;
using ApacheLogAnalyzer.ViewModels;
using ApacheLogAnalyzer.Views;

namespace ApacheLogAnalyzer;

public partial class MainWindow : Window
{
    private const double MinZoom = 0.70;
    private const double MaxZoom = 2.00;
    private const double ZoomStep = 0.10;

    private readonly MainViewModel _viewModel;
    private double _currentZoom = 1.0;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        _viewModel.ShodanLookupRequested += OpenShodanLookupWindow;
        _viewModel.SshCollectorRequested += OpenSshCollectorWindow;
        DataContext = _viewModel;
    }

    private void OpenShodanLookupWindow(string? ip)
    {
        var window = new ShodanLookupWindow(_viewModel.ShodanService, ip)
        {
            Owner = this
        };
        window.Show();
    }

    private async void OpenSshCollectorWindow()
    {
        var window = new SshCollectorWindow
        {
            Owner = this
        };
        if (window.ShowDialog() == true && window.CollectedLocalFiles.Count > 0)
        {
            await _viewModel.AnalyzeSshCollectedFilesAsync(
                window.CollectedLocalFiles,
                window.CollectedSourceDisplayName);
        }
    }

    private void SetZoom(double newZoom)
    {
        var clamped = Math.Round(Math.Clamp(newZoom, MinZoom, MaxZoom), 2);
        if (Math.Abs(clamped - _currentZoom) < 0.001)
            return;

        _currentZoom = clamped;
        UiScaleTransform.ScaleX = _currentZoom;
        UiScaleTransform.ScaleY = _currentZoom;
        ZoomPercentButton.Content = $"{Math.Round(_currentZoom * 100):0}%";
    }

    private void Window_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control)
            return;

        SetZoom(_currentZoom + (e.Delta > 0 ? ZoomStep : -ZoomStep));
        e.Handled = true;
    }

    private void Window_PreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control &&
            e.ChangedButton == MouseButton.Middle)
        {
            SetZoom(1.0);
            e.Handled = true;
        }
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control)
            return;

        switch (e.Key)
        {
            case Key.OemPlus:
            case Key.Add:
                SetZoom(_currentZoom + ZoomStep);
                e.Handled = true;
                break;
            case Key.OemMinus:
            case Key.Subtract:
                SetZoom(_currentZoom - ZoomStep);
                e.Handled = true;
                break;
            case Key.D0:
            case Key.NumPad0:
                SetZoom(1.0);
                e.Handled = true;
                break;
        }
    }

    private void ZoomIn_Click(object sender, RoutedEventArgs e) => SetZoom(_currentZoom + ZoomStep);
    private void ZoomOut_Click(object sender, RoutedEventArgs e) => SetZoom(_currentZoom - ZoomStep);
    private void ZoomReset_Click(object sender, RoutedEventArgs e) => SetZoom(1.0);

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            DropOverlay.Visibility = Visibility.Visible;
        }
        else
        {
            e.Effects = DragDropEffects.None;
        }
        e.Handled = true;
    }

    private void Window_DragLeave(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
            return;

        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
        {
            await _viewModel.AnalyzeDroppedPathsAsync(paths);
        }
    }

    private void DashboardIpGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: IpStatItem item })
            _viewModel.JumpToLogsForIp(item.IpAddress);
    }

    private void DashboardUrlGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: UrlStatItem item })
            _viewModel.JumpToLogsForUrl(item.Path);
    }

    private void IpStatsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: IpStatItem item })
            _viewModel.JumpToLogsForIp(item.IpAddress);
    }

    private void UrlStatsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: UrlStatItem item })
            _viewModel.JumpToLogsForUrl(item.Path);
    }

    private void StatusStatsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is DataGrid { SelectedItem: StatusCodeStatItem item })
            _viewModel.JumpToLogsForStatus(item.StatusCode);
    }
}
