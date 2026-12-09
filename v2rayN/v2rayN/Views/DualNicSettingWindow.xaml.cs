using Microsoft.Win32;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace v2rayN.Views
{
    public class VisualAppRowItem : INotifyPropertyChanged
    {
        private string _mode = DualNicAppRule.ModeSmart;
        private ImageSource? _iconImage;

        public string Id { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string PrimaryExe { get; set; } = string.Empty;
        public string ExePath { get; set; } = string.Empty;
        public List<string> ProcessNames { get; set; } = [];
        public List<string> ProcessPaths { get; set; } = [];
        public bool IsRunning { get; set; }
        public string Subtitle { get; set; } = string.Empty;
        public string RadioGroup => $"app_mode_{Id}";

        public string Mode
        {
            get => _mode;
            set
            {
                if (_mode == value) return;
                _mode = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsSmart));
                OnPropertyChanged(nameof(IsProxy));
                OnPropertyChanged(nameof(IsDirect));
            }
        }

        public bool IsSmart
        {
            get => Mode == DualNicAppRule.ModeSmart;
            set { if (value) Mode = DualNicAppRule.ModeSmart; }
        }

        public bool IsProxy
        {
            get => Mode == DualNicAppRule.ModeProxy;
            set { if (value) Mode = DualNicAppRule.ModeProxy; }
        }

        public bool IsDirect
        {
            get => Mode == DualNicAppRule.ModeDirect;
            set { if (value) Mode = DualNicAppRule.ModeDirect; }
        }

        public ImageSource? IconImage
        {
            get => _iconImage;
            set { _iconImage = value; OnPropertyChanged(); }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnPropertyChanged([CallerMemberName] string? name = null) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public partial class DualNicSettingWindow : Window
    {
        private static readonly ConcurrentDictionary<string, ImageSource?> IconCache = new(StringComparer.OrdinalIgnoreCase);

        private readonly Config _config;
        private List<DualNicAdapterInfo> _eligibleAdapters = [];
        private List<VisualAppRowItem> _allApps = [];
        private string _detectedPortalUrl = string.Empty;
        private string _pendingAllowedSsid = string.Empty;
        private bool _isBindingNics;

        public DualNicSettingWindow()
        {
            InitializeComponent();
            Owner = Application.Current.MainWindow;
            _config = LazyConfig.Instance.Config;
            _config.dualNicItem ??= DualNicItem.CreateDefault();
            _config.dualNicItem.Normalize();

            _pendingAllowedSsid = _config.dualNicItem.proxyAllowedSsid ?? string.Empty;
            LoadAdvancedFields();
            RefreshLiveStatus();
            LoadAppsAsync();
        }

        private void LoadAdvancedFields()
        {
            var cfg = _config.dualNicItem;
            togEnableDualNic.IsChecked = cfg.enableDualNic;
            chkStrictZeroLeak.IsChecked = cfg.strictCampusZeroLeak;
            chkMetricGuard.IsChecked = cfg.enableMetricGuard;
            chkUseCampusDnsForCn.IsChecked = cfg.useCampusDnsForCn;
            chkBlockQuic.IsChecked = cfg.blockQuic;
            chkNotify.IsChecked = cfg.enableNotifications;

            txtCampusSsids.Text = string.Join(Environment.NewLine, cfg.campusBlockedSsids);
            txtCampusDomains.Text = string.Join(Environment.NewLine, cfg.campusDomains);
            txtCampusCidrs.Text = string.Join(Environment.NewLine, cfg.campusCidrs);
        }

        private void RefreshLiveStatus()
        {
            _isBindingNics = true;
            try
            {
                var cfg = _config.dualNicItem;
                var snap = DualNicHandler.Instance.ResolveSnapshot(cfg);
                var last = DualNicHandler.Instance.LastResult;

                _eligibleAdapters =
                [
                    new DualNicAdapterInfo { Guid = string.Empty, Alias = "自动识别出口网卡", Description = "按在线硬件/USB共享自动选择", Eligible = true },
                    .. snap.Adapters.Where(a => a.Eligible)
                ];

                cmbDirectNic.ItemsSource = _eligibleAdapters;
                cmbProxyNic.ItemsSource = _eligibleAdapters;

                cmbDirectNic.SelectedItem = _eligibleAdapters.FirstOrDefault(a =>
                    string.Equals(a.Guid, cfg.directNicGuid, StringComparison.OrdinalIgnoreCase)) ?? _eligibleAdapters[0];
                cmbProxyNic.SelectedItem = _eligibleAdapters.FirstOrDefault(a =>
                    string.Equals(a.Guid, cfg.proxyNicGuid, StringComparison.OrdinalIgnoreCase)) ?? _eligibleAdapters[0];

                txtLiveMode.Text = last.ModeLabel;
                txtLiveMode.Foreground = last.Mode switch
                {
                    DualNicApplyResult.ModeDualActive => new SolidColorBrush(Color.FromRgb(22, 163, 74)),
                    DualNicApplyResult.ModeDirectOnlyPaused or DualNicApplyResult.ModeProxySsidBlocked => new SolidColorBrush(Color.FromRgb(220, 38, 38)),
                    _ => new SolidColorBrush(Color.FromRgb(217, 119, 6))
                };

                UpdateNicCardSummaries(snap.DirectNic, snap.ProxyNic);
                UpdatePortalBanner(last.CaptivePortalUrl);
            }
            finally
            {
                _isBindingNics = false;
            }
        }

        private void UpdateNicCardSummaries(DualNicAdapterInfo? resolvedDirect, DualNicAdapterInfo? resolvedProxy)
        {
            var direct = GetEffectiveAdapter(cmbDirectNic.SelectedItem as DualNicAdapterInfo, resolvedDirect);
            var proxy = GetEffectiveAdapter(cmbProxyNic.SelectedItem as DualNicAdapterInfo, resolvedProxy);

            dotDirectStatus.Fill = direct?.ReadyForInternet == true
                ? new SolidColorBrush(Color.FromRgb(34, 197, 94))
                : new SolidColorBrush(Color.FromRgb(148, 163, 184));
            txtDirectSummary.Text = direct != null
                ? $"当前解析: {direct.TransportBadge} {direct.Alias}\n状态: {(direct.Up ? "已连接" : "未连接")} | IPv4: {(string.IsNullOrEmpty(direct.IPv4) ? "-" : direct.IPv4)}\n网关: {(string.IsNullOrEmpty(direct.PrimaryGateway) ? "-" : direct.PrimaryGateway)} | DNS: {(string.IsNullOrEmpty(direct.PrimaryDns) ? "-" : direct.PrimaryDns)}"
                : "未检测到可用的国内/校园出口网卡";

            dotProxyStatus.Fill = proxy?.ReadyForInternet == true
                ? new SolidColorBrush(Color.FromRgb(34, 197, 94))
                : new SolidColorBrush(Color.FromRgb(239, 68, 68));
            txtProxySummary.Text = proxy != null
                ? $"当前解析: {proxy.TransportBadge} {proxy.Alias}\n状态: {(proxy.Up ? "已连接" : "未连接")} | IPv4: {(string.IsNullOrEmpty(proxy.IPv4) ? "-" : proxy.IPv4)}\n网关: {(string.IsNullOrEmpty(proxy.PrimaryGateway) ? "-" : proxy.PrimaryGateway)}"
                : "未检测到可用的海外代理出口（如手机热点或手机 USB 共享）";

            var showSsidLock = (proxy != null && proxy.TransportType == "wifi") || !string.IsNullOrEmpty(_pendingAllowedSsid);
            pnlSsidLock.Visibility = showSsidLock ? Visibility.Visible : Visibility.Collapsed;
            if (showSsidLock)
            {
                txtSsidLockInfo.Text = string.IsNullOrEmpty(_pendingAllowedSsid)
                    ? $"Wi-Fi 热点防漏锁：未锁定（当前连接: {(string.IsNullOrEmpty(proxy?.Ssid) ? "未读取到" : proxy!.Ssid)}）"
                    : $"已锁定仅允许热点「{_pendingAllowedSsid}」走代理（切到其他 Wi-Fi 自动暂停）";
                btnLockCurrentSsid.IsEnabled = !string.IsNullOrEmpty(proxy?.Ssid);
                btnClearSsidLock.Visibility = string.IsNullOrEmpty(_pendingAllowedSsid) ? Visibility.Collapsed : Visibility.Visible;
            }
        }

        private static DualNicAdapterInfo? GetEffectiveAdapter(DualNicAdapterInfo? selected, DualNicAdapterInfo? fallback)
        {
            if (selected != null && !string.IsNullOrEmpty(selected.Guid))
            {
                return selected;
            }
            return fallback;
        }

        private void cmbNic_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isBindingNics) return;
            var snap = DualNicHandler.Instance.ResolveSnapshot(_config.dualNicItem);
            UpdateNicCardSummaries(snap.DirectNic, snap.ProxyNic);
        }

        private void btnSwapRoles_Click(object sender, RoutedEventArgs e)
        {
            var d = cmbDirectNic.SelectedItem;
            var p = cmbProxyNic.SelectedItem;
            _isBindingNics = true;
            try
            {
                cmbDirectNic.SelectedItem = p;
                cmbProxyNic.SelectedItem = d;
            }
            finally
            {
                _isBindingNics = false;
            }
            var snap = DualNicHandler.Instance.ResolveSnapshot(_config.dualNicItem);
            UpdateNicCardSummaries(snap.DirectNic, snap.ProxyNic);
        }

        private void btnLockCurrentSsid_Click(object sender, RoutedEventArgs e)
        {
            var snap = DualNicHandler.Instance.ResolveSnapshot(_config.dualNicItem);
            var proxy = GetEffectiveAdapter(cmbProxyNic.SelectedItem as DualNicAdapterInfo, snap.ProxyNic);
            if (proxy == null || string.IsNullOrWhiteSpace(proxy.Ssid))
            {
                MessageBox.Show("当前代理网卡未连接到 Wi-Fi 或无法读取热点名称。", "热点锁定", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            _pendingAllowedSsid = proxy.Ssid;
            UpdateNicCardSummaries(snap.DirectNic, snap.ProxyNic);
        }

        private void btnClearSsidLock_Click(object sender, RoutedEventArgs e)
        {
            _pendingAllowedSsid = string.Empty;
            var snap = DualNicHandler.Instance.ResolveSnapshot(_config.dualNicItem);
            UpdateNicCardSummaries(snap.DirectNic, snap.ProxyNic);
        }

        #region Visual App List & Async Win32 Icon Extraction

        private async void LoadAppsAsync()
        {
            var cfg = _config.dualNicItem;
            var discovered = await Task.Run(() => DualNicAppDiscovery.DiscoverMergedApps(cfg));

            _allApps = discovered.Select(a => new VisualAppRowItem
            {
                Id = a.Id,
                DisplayName = a.DisplayName,
                PrimaryExe = a.PrimaryExe,
                ExePath = a.ExePath,
                ProcessNames = a.ProcessNames,
                ProcessPaths = a.ProcessPaths,
                IsRunning = a.IsRunning,
                Subtitle = a.Subtitle,
                Mode = a.Mode
            }).ToList();

            ApplyAppFilter();
            _ = LoadIconsInBackgroundAsync(_allApps);
        }

        private async Task LoadIconsInBackgroundAsync(List<VisualAppRowItem> rows)
        {
            foreach (var row in rows)
            {
                if (string.IsNullOrWhiteSpace(row.ExePath)) continue;
                var icon = await Task.Run(() => ExtractCachedIcon(row.ExePath));
                if (icon != null)
                {
                    await Dispatcher.InvokeAsync(() => row.IconImage = icon);
                }
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ShFileInfo
        {
            public IntPtr hIcon;
            public int iIcon;
            public uint dwAttributes;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szDisplayName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
            public string szTypeName;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SHGetFileInfo(string pszPath, uint dwFileAttributes, ref ShFileInfo psfi, uint cbFileInfo, uint uFlags);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private const uint ShgfiIcon = 0x000000100;
        private const uint ShgfiSmallIcon = 0x000000001;

        private static ImageSource? ExtractCachedIcon(string exePath)
        {
            return IconCache.GetOrAdd(exePath, path =>
            {
                try
                {
                    if (!File.Exists(path)) return null;
                    var shfi = new ShFileInfo();
                    var res = SHGetFileInfo(path, 0, ref shfi, (uint)Marshal.SizeOf<ShFileInfo>(), ShgfiIcon | ShgfiSmallIcon);
                    if (res == IntPtr.Zero || shfi.hIcon == IntPtr.Zero) return null;
                    try
                    {
                        var bmp = Imaging.CreateBitmapSourceFromHIcon(shfi.hIcon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                        bmp.Freeze();
                        return bmp;
                    }
                    finally
                    {
                        DestroyIcon(shfi.hIcon);
                    }
                }
                catch
                {
                    return null;
                }
            });
        }

        private void ApplyAppFilter()
        {
            var q = (txtAppSearch.Text ?? string.Empty).Trim();
            var filterIdx = cmbAppFilter.SelectedIndex;

            IEnumerable<VisualAppRowItem> view = _allApps;
            if (filterIdx == 1)
            {
                view = view.Where(a => a.Mode != DualNicAppRule.ModeSmart);
            }
            else if (filterIdx == 2)
            {
                view = view.Where(a => a.IsRunning);
            }

            if (!string.IsNullOrEmpty(q))
            {
                view = view.Where(a =>
                    a.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    a.PrimaryExe.Contains(q, StringComparison.OrdinalIgnoreCase));
            }

            lbApps.ItemsSource = view.ToList();
        }

        private void txtAppSearch_TextChanged(object sender, TextChangedEventArgs e) => ApplyAppFilter();
        private void cmbAppFilter_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (IsLoaded) ApplyAppFilter();
        }

        private void btnRefreshApps_Click(object sender, RoutedEventArgs e)
        {
            // Keep unsaved mode selections while refreshing running app list
            var currentModes = _allApps.ToDictionary(a => a.Id, a => a.Mode, StringComparer.OrdinalIgnoreCase);
            var cfgCopy = _config.dualNicItem;
            foreach (var r in cfgCopy.appRules)
            {
                if (currentModes.TryGetValue(r.id, out var m)) r.mode = m;
            }
            LoadAppsAsync();
        }

        private void btnAddExeFile_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "选择要配置分流的应用程序 (.exe)",
                Filter = "应用程序 (*.exe)|*.exe|所有文件 (*.*)|*.*",
                CheckFileExists = true
            };
            if (dlg.ShowDialog(this) != true) return;

            var info = DualNicAppDiscovery.CreateFromExeFile(dlg.FileName, DualNicAppRule.ModeProxy);
            var existing = _allApps.FirstOrDefault(a => string.Equals(a.Id, info.Id, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                existing.ExePath = info.ExePath;
                existing.ProcessPaths = info.ProcessPaths;
                existing.Mode = DualNicAppRule.ModeProxy;
            }
            else
            {
                var row = new VisualAppRowItem
                {
                    Id = info.Id,
                    DisplayName = info.DisplayName,
                    PrimaryExe = info.PrimaryExe,
                    ExePath = info.ExePath,
                    ProcessNames = info.ProcessNames,
                    ProcessPaths = info.ProcessPaths,
                    IsRunning = false,
                    Subtitle = info.Subtitle,
                    Mode = DualNicAppRule.ModeProxy
                };
                _allApps.Insert(0, row);
                _ = LoadIconsInBackgroundAsync([row]);
            }
            ApplyAppFilter();
        }

        #endregion Visual App List & Async Win32 Icon Extraction

        #region Captive Portal & Health Check

        private void UpdatePortalBanner(string url)
        {
            _detectedPortalUrl = url ?? string.Empty;
            if (!string.IsNullOrEmpty(_detectedPortalUrl))
            {
                txtPortalHint.Text = $"检测到校园网尚未登录认证：{_detectedPortalUrl}";
                pnlPortalBanner.Visibility = Visibility.Visible;
            }
            else
            {
                pnlPortalBanner.Visibility = Visibility.Collapsed;
            }
        }

        private void btnRefreshNics_Click(object sender, RoutedEventArgs e) => RefreshLiveStatus();

        private async void btnCheckPortal_Click(object sender, RoutedEventArgs e)
        {
            btnCheckPortal.IsEnabled = false;
            txtTestHint.Text = "正在用明文 HTTP 绕过 HSTS 检测校园网认证页...";
            try
            {
                var url = await DualNicHandler.Instance.DetectCaptivePortalAsync();
                UpdatePortalBanner(url);
                if (!string.IsNullOrEmpty(url))
                {
                    txtTestHint.Text = $"已发现认证页：{url}（正在打开浏览器）";
                    OpenUrlInBrowser(url);
                }
                else
                {
                    txtTestHint.Text = "校园网已认证（未检测到登录跳转）。";
                }
            }
            finally
            {
                btnCheckPortal.IsEnabled = true;
            }
        }

        private void btnOpenPortal_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(_detectedPortalUrl)) OpenUrlInBrowser(_detectedPortalUrl);
        }

        private static void OpenUrlInBrowser(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"打开浏览器失败: {ex.Message}\n请手动复制地址: {url}", "校园网认证", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private async void btnSelfTest_Click(object sender, RoutedEventArgs e)
        {
            btnSelfTest.IsEnabled = false;
            txtTestHint.Text = "正在体检国内外网出口、校园网认证与防泄漏状态（约 3~6 秒）...";
            try
            {
                var report = await DualNicHandler.Instance.RunSelfTestAsync(_config);
                dgSelfTest.ItemsSource = report.Items;
                dgSelfTest.Visibility = Visibility.Visible;
                UpdatePortalBanner(report.CaptivePortalUrl);
                txtTestHint.Text = report.DirectNicProxyLeaks == 0
                    ? $"体检完成（{report.CheckedAt:HH:mm:ss}）：国内/校园出口活跃 TCP 快照未发现代理节点泄漏。"
                    : report.DirectNicProxyLeaks < 0
                        ? $"体检完成（{report.CheckedAt:HH:mm:ss}）：活跃 TCP 快照核查失败（状态未知）。"
                        : $"警告：检测到 {report.DirectNicProxyLeaks} 条代理连接经过国内/校园出口，请立即检查出口选择！";
            }
            finally
            {
                btnSelfTest.IsEnabled = true;
            }
        }

        #endregion Captive Portal & Health Check

        private void btnSave_Click(object sender, RoutedEventArgs e)
        {
            var directSel = cmbDirectNic.SelectedItem as DualNicAdapterInfo;
            var proxySel = cmbProxyNic.SelectedItem as DualNicAdapterInfo;

            if (directSel != null && proxySel != null &&
                !string.IsNullOrEmpty(directSel.Guid) &&
                string.Equals(directSel.Guid, proxySel.Guid, StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("「国内 / 校园网出口」和「海外 / 代理出口」不能选择同一张网卡！", "防泄漏安全拦截", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            var cfg = _config.dualNicItem;
            cfg.enableDualNic = togEnableDualNic.IsChecked == true;
            cfg.strictCampusZeroLeak = chkStrictZeroLeak.IsChecked == true;
            cfg.enableMetricGuard = chkMetricGuard.IsChecked == true;
            cfg.useCampusDnsForCn = chkUseCampusDnsForCn.IsChecked == true;
            cfg.blockQuic = chkBlockQuic.IsChecked == true;
            cfg.enableNotifications = chkNotify.IsChecked == true;

            cfg.directNicGuid = directSel?.Guid ?? string.Empty;
            cfg.directNicAlias = string.IsNullOrEmpty(cfg.directNicGuid) ? string.Empty : (directSel?.Alias ?? string.Empty);
            cfg.proxyNicGuid = proxySel?.Guid ?? string.Empty;
            cfg.proxyNicAlias = string.IsNullOrEmpty(cfg.proxyNicGuid) ? string.Empty : (proxySel?.Alias ?? string.Empty);

            cfg.proxyAllowedSsid = _pendingAllowedSsid;
            cfg.campusBlockedSsids = ParseLines(txtCampusSsids.Text);
            cfg.campusDomains = ParseLines(txtCampusDomains.Text);
            cfg.campusCidrs = ParseLines(txtCampusCidrs.Text);

            // Persist all apps explicitly set to Proxy or Direct (keep Smart apps clean)
            cfg.appRules = _allApps
                .Where(a => a.Mode == DualNicAppRule.ModeProxy || a.Mode == DualNicAppRule.ModeDirect)
                .Select(a => new DualNicAppRule
                {
                    id = a.Id,
                    displayName = a.DisplayName,
                    primaryExe = a.PrimaryExe,
                    exePath = a.ExePath,
                    processNames = [.. a.ProcessNames],
                    processPaths = [.. a.ProcessPaths],
                    mode = a.Mode
                })
                .ToList();

            cfg.Normalize();

            if (cfg.enableDualNic)
            {
                _config.tunModeItem.enableIPv6Address = true;
                _config.tunModeItem.strictRoute = true;
            }

            ConfigHandler.SaveConfig(_config, false);
            DialogResult = true;
        }

        private void btnCancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;

        private static List<string> ParseLines(string text) =>
            (text ?? string.Empty)
                .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToList();
    }
}
