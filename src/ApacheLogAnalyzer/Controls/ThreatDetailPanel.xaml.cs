using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ApacheLogAnalyzer.Models;

namespace ApacheLogAnalyzer.Controls;

public partial class ThreatDetailPanel : UserControl
{
    public static readonly DependencyProperty DetectionProperty = DependencyProperty.Register(
        nameof(Detection),
        typeof(ThreatDetection),
        typeof(ThreatDetailPanel),
        new PropertyMetadata(null));

    public static readonly DependencyProperty ViewRelatedLogsCommandProperty = DependencyProperty.Register(
        nameof(ViewRelatedLogsCommand),
        typeof(ICommand),
        typeof(ThreatDetailPanel),
        new PropertyMetadata(null));

    public static readonly DependencyProperty FilterByIpCommandProperty = DependencyProperty.Register(
        nameof(FilterByIpCommand),
        typeof(ICommand),
        typeof(ThreatDetailPanel),
        new PropertyMetadata(null));

    public static readonly DependencyProperty LookupShodanCommandProperty = DependencyProperty.Register(
        nameof(LookupShodanCommand),
        typeof(ICommand),
        typeof(ThreatDetailPanel),
        new PropertyMetadata(null));

    public ThreatDetailPanel()
    {
        InitializeComponent();
    }

    public ThreatDetection? Detection
    {
        get => (ThreatDetection?)GetValue(DetectionProperty);
        set => SetValue(DetectionProperty, value);
    }

    public ICommand? ViewRelatedLogsCommand
    {
        get => (ICommand?)GetValue(ViewRelatedLogsCommandProperty);
        set => SetValue(ViewRelatedLogsCommandProperty, value);
    }

    public ICommand? FilterByIpCommand
    {
        get => (ICommand?)GetValue(FilterByIpCommandProperty);
        set => SetValue(FilterByIpCommandProperty, value);
    }

    public ICommand? LookupShodanCommand
    {
        get => (ICommand?)GetValue(LookupShodanCommandProperty);
        set => SetValue(LookupShodanCommandProperty, value);
    }
}
