using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace ServiceLib.Handler
{
    public sealed class DualNicHandler
    {
        private static readonly Lazy<DualNicHandler> _instance = new(() => new DualNicHandler());
        public static DualNicHandler Instance => _instance.Value;

        private const uint IfTypeEthernetCsmacd = 6;
        private const uint IfTypeIeee80211 = 71;
        private const uint NdisPhysicalMediumWirelessLan = 1;
        private const uint NdisPhysicalMediumNative80211 = 9;
        private const uint NdisPhysicalMedium8023 = 14;
        private const byte FlagHardwareInterface = 0x01;
        private const byte FlagConnectorPresent = 0x04;
        private const int WlanIntfOpcodeCurrentConnection = 7;

        private static readonly string[] VirtualKeywords =
        [
            "sangfor", "atrust", "vmware", "vmnet", "hyper-v", "vethernet",
            "sing-tun", "singbox", "wintun", "tap-windows", "openvpn",
            "tailscale", "wireguard", "zerotier", "bluetooth", "loopback",
            "virtual", "vpn", "mihomo", "clash", "radmin", "npcap", "wi-fi direct",
            "wsl", "docker", "vbox", "virtualbox", "hamachi"
        ];

        private static readonly string[] UsbTetherKeywords =
        [
            "remote ndis", "rndis", "usb ncm", "ncm host",
            "apple mobile device ethernet", "android", "tether", "usb ethernet/rndis"
        ];

        private readonly object _stateLock = new();
        private readonly object _watchLock = new();
        private DualNicApplyResult _lastResult = new();
        private string _lastFingerprint = string.Empty;
        private string _lastMode = string.Empty;
        private bool _metricGuardApplied;
        private uint _guardedDirectIndex;
        private uint _guardedProxyIndex;

        private Timer? _debounceTimer;
        private Timer? _pollTimer;
        private bool _watching;
        private Func<Config>? _configProvider;
        private Action<string, bool>? _onNetworkChanged;

        public event Action<DualNicApplyResult>? StatusChanged;

        private DualNicHandler() { }

        public DualNicApplyResult LastResult
        {
            get
            {
                lock (_stateLock)
                {
                    return _lastResult;
                }
            }
        }

        public static bool IsStrictZeroLeak(Config? config) =>
            config?.dualNicItem?.enableDualNic == true && config.dualNicItem.strictCampusZeroLeak;

        public bool IsProxyTrafficSafe(Config? config)
        {
            if (config?.dualNicItem?.enableDualNic != true) return true;
            var cfg = config.dualNicItem;
            cfg.Normalize();
            var snap = ResolveSnapshot(cfg);
            if (snap.ProxyNic == null || !snap.ProxyNic.ReadyForInternet) return false;
            if (IsSameAdapter(snap.DirectNic, snap.ProxyNic)) return false;
            if (!string.IsNullOrEmpty(CheckProxySsidPolicy(cfg, snap.ProxyNic))) return false;

            var last = LastResult;
            return !last.ProxyPaused && !string.IsNullOrEmpty(last.ProxyInterface);
        }

        #region Win32 Physical NIC, USB Tethering & WLAN SSID Detection

        [StructLayout(LayoutKind.Explicit, Size = 1352)]
        private struct MibIfRow2
        {
            [FieldOffset(0)] public ulong InterfaceLuid;
            [FieldOffset(8)] public uint InterfaceIndex;
            [FieldOffset(1140)] public uint PhysicalMediumType;
            [FieldOffset(1152)] public byte InterfaceAndOperStatusFlags;
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIfEntry2(ref MibIfRow2 row);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanQueryInterface(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            int opCode,
            IntPtr pReserved,
            out uint pdwDataSize,
            out IntPtr ppData,
            out int pWlanOpcodeValueType);

        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr pMemory);

        private static (bool hw, bool conn, uint physMed, ulong luid) QueryIfEntry2(uint ifIndex)
        {
            try
            {
                var row = new MibIfRow2 { InterfaceIndex = ifIndex };
                var err = GetIfEntry2(ref row);
                if (err != 0) return (false, false, 0, 0);
                var flags = row.InterfaceAndOperStatusFlags;
                return ((flags & FlagHardwareInterface) != 0,
                    (flags & FlagConnectorPresent) != 0,
                    row.PhysicalMediumType,
                    row.InterfaceLuid);
            }
            catch
            {
                return (false, false, 0, 0);
            }
        }

        /// <summary>
        /// Reads live Wi-Fi SSID for a WLAN interface via wlanapi.dll without shelling out.
        /// WLAN_CONNECTION_ATTRIBUTES layout:
        ///   0: isState (4)
        ///   4: wlanConnectionMode (4)
        ///   8: strProfileName (256 WCHAR = 512 bytes)
        ///   520: wlanAssociationAttributes.dot11Ssid.uSSIDLength (4 bytes)
        ///   524: wlanAssociationAttributes.dot11Ssid.ucSSID (32 bytes)
        /// </summary>
        private static (string ssid, bool failed) QueryWifiSsid(string guidStr)
        {
            if (!Guid.TryParse(guidStr, out var ifaceGuid))
            {
                return (string.Empty, true);
            }

            IntPtr clientHandle = IntPtr.Zero;
            IntPtr pData = IntPtr.Zero;
            try
            {
                if (WlanOpenHandle(2, IntPtr.Zero, out _, out clientHandle) != 0 || clientHandle == IntPtr.Zero)
                {
                    return (string.Empty, true);
                }

                var rc = WlanQueryInterface(clientHandle, ref ifaceGuid, WlanIntfOpcodeCurrentConnection,
                    IntPtr.Zero, out var dataSize, out pData, out _);
                if (rc != 0 || pData == IntPtr.Zero || dataSize < 556)
                {
                    return (string.Empty, true);
                }

                var ssidLen = Marshal.ReadInt32(pData, 520);
                if (ssidLen <= 0 || ssidLen > 32)
                {
                    return (string.Empty, true);
                }

                var bytes = new byte[ssidLen];
                Marshal.Copy(IntPtr.Add(pData, 524), bytes, 0, ssidLen);
                return (Encoding.UTF8.GetString(bytes).Trim(), false);
            }
            catch
            {
                return (string.Empty, true);
            }
            finally
            {
                if (pData != IntPtr.Zero) WlanFreeMemory(pData);
                if (clientHandle != IntPtr.Zero) WlanCloseHandle(clientHandle, IntPtr.Zero);
            }
        }

        public List<DualNicAdapterInfo> ListAdapters()
        {
            var result = new List<DualNicAdapterInfo>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    var ipProps = ni.GetIPProperties();
                    uint ifIndex = 0;
                    try
                    {
                        var v4Props = ipProps.GetIPv4Properties();
                        if (v4Props != null) ifIndex = (uint)v4Props.Index;
                    }
                    catch { }
                    if (ifIndex == 0) continue;

                    var (hw, conn, physMed, luid) = QueryIfEntry2(ifIndex);
                    var alias = ni.Name?.Trim() ?? string.Empty;
                    var desc = ni.Description?.Trim() ?? string.Empty;
                    var guid = (ni.Id ?? string.Empty).Trim().ToUpperInvariant();
                    var isVirt = MatchesKeyword(alias, VirtualKeywords) || MatchesKeyword(desc, VirtualKeywords);
                    var isUsbTether = !isVirt && (MatchesKeyword(desc, UsbTetherKeywords) || MatchesKeyword(alias, UsbTetherKeywords));
                    var physical = hw && conn && !isVirt;
                    var eligible = !isVirt && (physical || (isUsbTether && (hw || conn)));

                    var ifType = ni.NetworkInterfaceType switch
                    {
                        NetworkInterfaceType.Wireless80211 => IfTypeIeee80211,
                        NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT => IfTypeEthernetCsmacd,
                        _ => (uint)ni.NetworkInterfaceType
                    };

                    var transport = ClassifyTransport(ifType, physMed, alias, desc, isUsbTether);
                    var up = ni.OperationalStatus == OperationalStatus.Up;

                    string ssid = string.Empty;
                    bool ssidFailed = false;
                    if (transport == "wifi" && up)
                    {
                        (ssid, ssidFailed) = QueryWifiSsid(guid);
                    }

                    var ipv4List = new List<string>();
                    foreach (var ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            ipv4List.Add(ua.Address.ToString());
                        }
                    }
                    var primaryIp = ipv4List.FirstOrDefault(ip => !ip.StartsWith("169.254.") && !ip.StartsWith("127."))
                                    ?? ipv4List.FirstOrDefault()
                                    ?? string.Empty;

                    var gateways = new List<string>();
                    foreach (var gw in ipProps.GatewayAddresses)
                    {
                        if (gw.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            var s = gw.Address.ToString();
                            if (s != "0.0.0.0" && !gateways.Contains(s)) gateways.Add(s);
                        }
                    }

                    var dnsList = new List<string>();
                    foreach (var d in ipProps.DnsAddresses)
                    {
                        if (d.AddressFamily == AddressFamily.InterNetwork)
                        {
                            var s = d.ToString();
                            if (!dnsList.Contains(s)) dnsList.Add(s);
                        }
                    }

                    result.Add(new DualNicAdapterInfo
                    {
                        Index = ifIndex,
                        Luid = luid,
                        Guid = guid,
                        Alias = alias,
                        Description = desc,
                        IfType = ifType,
                        Kind = transport,
                        TransportType = transport,
                        Ssid = ssid,
                        SsidQueryFailed = ssidFailed,
                        Up = up,
                        Physical = physical,
                        Eligible = eligible,
                        HardwareInterface = hw,
                        ConnectorPresent = conn,
                        IPv4 = primaryIp,
                        Gateways = gateways,
                        DnsServers = dnsList
                    });
                }
            }
            catch (Exception ex)
            {
                Logging.SaveLog("DualNicHandler.ListAdapters", ex);
            }

            return result
                .OrderByDescending(a => a.Eligible)
                .ThenByDescending(a => a.ReadyForInternet)
                .ThenByDescending(a => a.Up)
                .ThenBy(a => a.Index)
                .ToList();
        }

        public DualNicSnapshot ResolveSnapshot(DualNicItem cfg)
        {
            var adapters = ListAdapters();
            var eligible = adapters.Where(a => a.Eligible).ToList();

            DualNicAdapterInfo? directNic = ResolveExplicitRole(eligible, cfg.directNicGuid, cfg.directNicAlias);
            DualNicAdapterInfo? proxyNic = ResolveExplicitRole(eligible, cfg.proxyNicGuid, cfg.proxyNicAlias);

            // Auto-detect ONLY for unconfigured roles (NEVER substitute a missing explicitly-locked role!)
            if (directNic == null && string.IsNullOrWhiteSpace(cfg.directNicGuid) && string.IsNullOrWhiteSpace(cfg.directNicAlias))
            {
                directNic = eligible
                    .Where(a => !IsSameAdapter(a, proxyNic))
                    .OrderByDescending(a => a.TransportType == "ethernet")
                    .ThenByDescending(a => a.ReadyForInternet)
                    .ThenByDescending(a => a.Up)
                    .FirstOrDefault();
            }

            if (proxyNic == null && string.IsNullOrWhiteSpace(cfg.proxyNicGuid) && string.IsNullOrWhiteSpace(cfg.proxyNicAlias))
            {
                proxyNic = eligible
                    .Where(a => !IsSameAdapter(a, directNic))
                    .OrderByDescending(a => a.TransportType == "usb_tether")
                    .ThenByDescending(a => a.TransportType == "wifi")
                    .ThenByDescending(a => a.ReadyForInternet)
                    .ThenByDescending(a => a.Up)
                    .FirstOrDefault();
            }

            // Hard safety invariant: Direct and Proxy MUST NEVER resolve to the same interface!
            if (IsSameAdapter(directNic, proxyNic))
            {
                Logging.SaveLog($"DualNic safety rejection: Direct and Proxy matched same adapter {directNic?.Alias}");
                proxyNic = null;
            }

            return new DualNicSnapshot
            {
                Timestamp = DateTime.Now,
                Adapters = adapters,
                DirectNic = directNic,
                ProxyNic = proxyNic
            };
        }

        private static DualNicAdapterInfo? ResolveExplicitRole(List<DualNicAdapterInfo> eligible, string? prefGuid, string? prefAlias)
        {
            var g = (prefGuid ?? string.Empty).Trim().ToUpperInvariant();
            var al = (prefAlias ?? string.Empty).Trim();

            if (!string.IsNullOrEmpty(g))
            {
                return eligible.FirstOrDefault(a => string.Equals(a.Guid, g, StringComparison.OrdinalIgnoreCase));
            }
            if (!string.IsNullOrEmpty(al))
            {
                return eligible.FirstOrDefault(a => string.Equals(a.Alias, al, StringComparison.OrdinalIgnoreCase));
            }
            return null;
        }

        private static bool IsSameAdapter(DualNicAdapterInfo? a, DualNicAdapterInfo? b)
        {
            if (a == null || b == null) return false;
            return a.Index == b.Index ||
                   (a.Luid != 0 && a.Luid == b.Luid) ||
                   (!string.IsNullOrEmpty(a.Guid) && string.Equals(a.Guid, b.Guid, StringComparison.OrdinalIgnoreCase));
        }

        private static string CheckProxySsidPolicy(DualNicItem cfg, DualNicAdapterInfo? proxyNic)
        {
            if (proxyNic == null || proxyNic.TransportType != "wifi" || !proxyNic.Up)
            {
                return string.Empty;
            }

            // 1. Explicit campus Wi-Fi blocklist
            if (cfg.campusBlockedSsids.Count > 0)
            {
                if (string.IsNullOrWhiteSpace(proxyNic.Ssid))
                {
                    if (cfg.strictCampusZeroLeak)
                    {
                        return "无法读取代理 Wi-Fi 的 SSID（可能缺少系统定位权限），严格防泄漏已暂停代理";
                    }
                }
                else if (cfg.campusBlockedSsids.Any(s => string.Equals(s, proxyNic.Ssid, StringComparison.OrdinalIgnoreCase)))
                {
                    return $"代理网卡连入了校园网禁止列表中的 Wi-Fi ({proxyNic.Ssid})，已立即暂停代理";
                }
            }

            // 2. Allowed hotspot SSID lock
            if (!string.IsNullOrWhiteSpace(cfg.proxyAllowedSsid))
            {
                if (string.IsNullOrWhiteSpace(proxyNic.Ssid))
                {
                    return $"已锁定代理热点为「{cfg.proxyAllowedSsid}」，但当前无法读取 Wi-Fi 名称，已暂停代理";
                }
                if (!string.Equals(proxyNic.Ssid, cfg.proxyAllowedSsid, StringComparison.OrdinalIgnoreCase))
                {
                    return $"代理网卡当前连的是「{proxyNic.Ssid}」（非锁定热点「{cfg.proxyAllowedSsid}」），已暂停代理防漏校园网";
                }
            }

            return string.Empty;
        }

        private static string ClassifyTransport(uint ifType, uint physMed, string alias, string desc, bool isUsbTether)
        {
            if (isUsbTether) return "usb_tether";
            var lower = (alias + " " + desc).ToLowerInvariant();
            if (ifType == IfTypeIeee80211 ||
                physMed == NdisPhysicalMediumNative80211 ||
                physMed == NdisPhysicalMediumWirelessLan ||
                lower.Contains("wi-fi") || lower.Contains("wifi") ||
                lower.Contains("wlan") || lower.Contains("wireless"))
            {
                return "wifi";
            }
            if (ifType == IfTypeEthernetCsmacd ||
                physMed == NdisPhysicalMedium8023 ||
                lower.Contains("ethernet") || lower.Contains("以太网") || lower.Contains("gbe"))
            {
                return "ethernet";
            }
            return "other";
        }

        private static bool MatchesKeyword(string s, string[] keywords)
        {
            var lower = (s ?? string.Empty).ToLowerInvariant();
            return keywords.Any(kw => lower.Contains(kw, StringComparison.Ordinal));
        }

        #endregion Win32 Physical NIC, USB Tethering & WLAN SSID Detection

        #region Campus Zero-Leak Metric Guard

        public bool ApplyMetricGuard(DualNicItem cfg, DualNicSnapshot snap)
        {
            if (!cfg.enableDualNic || !cfg.enableMetricGuard)
            {
                RestoreMetricGuard();
                return false;
            }

            if (snap.DirectNic == null || snap.ProxyNic == null ||
                !snap.DirectNic.ReadyForInternet || !snap.ProxyNic.ReadyForInternet ||
                !string.IsNullOrEmpty(CheckProxySsidPolicy(cfg, snap.ProxyNic)))
            {
                return false;
            }

            try
            {
                var okProxy = RunNetsh($"interface ipv4 set interface {snap.ProxyNic.Index} metric=15 store=active");
                if (!okProxy) return false;

                var okDirect = RunNetsh($"interface ipv4 set interface {snap.DirectNic.Index} metric=50 store=active");
                if (!okDirect)
                {
                    RunNetsh($"interface ipv4 set interface {snap.ProxyNic.Index} metric=auto store=active");
                    return false;
                }

                lock (_stateLock)
                {
                    _metricGuardApplied = true;
                    _guardedProxyIndex = snap.ProxyNic.Index;
                    _guardedDirectIndex = snap.DirectNic.Index;
                }
                return true;
            }
            catch (Exception ex)
            {
                Logging.SaveLog("DualNicHandler.ApplyMetricGuard", ex);
            }
            return false;
        }

        public void RestoreMetricGuard()
        {
            uint directIdx, proxyIdx;
            lock (_stateLock)
            {
                if (!_metricGuardApplied) return;
                directIdx = _guardedDirectIndex;
                proxyIdx = _guardedProxyIndex;
                _metricGuardApplied = false;
                _guardedDirectIndex = 0;
                _guardedProxyIndex = 0;
            }
            try
            {
                if (directIdx > 0) RunNetsh($"interface ipv4 set interface {directIdx} metric=auto store=active");
                if (proxyIdx > 0) RunNetsh($"interface ipv4 set interface {proxyIdx} metric=auto store=active");
            }
            catch (Exception ex)
            {
                Logging.SaveLog("DualNicHandler.RestoreMetricGuard", ex);
            }
        }

        private static bool RunNetsh(string arguments)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p == null) return false;
            if (!p.WaitForExit(3000))
            {
                try { p.Kill(); } catch { }
                return false;
            }
            return p.ExitCode == 0;
        }

        #endregion Campus Zero-Leak Metric Guard

        #region Sing-box Config Transformation (Role-Based + Visual Per-App Logical Rules)

        public bool ApplyToSingboxConfig(Config appConfig, SingboxConfig sb, out DualNicApplyResult result, out string error)
        {
            error = string.Empty;
            var cfg = appConfig.dualNicItem ?? DualNicItem.CreateDefault();
            cfg.Normalize();

            var snap = ResolveSnapshot(cfg);
            result = new DualNicApplyResult { Snapshot = snap };

            if (!cfg.enableDualNic)
            {
                RestoreMetricGuard();
                result.Mode = DualNicApplyResult.ModeDisabled;
                result.ModeLabel = "双网卡分流已关闭";
                result.ShortStatus = "双网卡: 已关闭";
                CommitResult(result, snap);
                return true;
            }

            var directReady = snap.DirectNic?.ReadyForInternet == true;
            var proxySsidBlockReason = CheckProxySsidPolicy(cfg, snap.ProxyNic);
            var proxyReady = snap.ProxyNic?.ReadyForInternet == true && string.IsNullOrEmpty(proxySsidBlockReason);

            DualNicAdapterInfo? directOutNic;
            DualNicAdapterInfo? proxyOutNic;
            DualNicAdapterInfo? proxyBootNic;

            if (directReady && proxyReady)
            {
                result.Mode = DualNicApplyResult.ModeDualActive;
                result.ModeLabel = $"双出口分流中：国内/校园走 {snap.DirectNic!.TransportBadge} {snap.DirectNic.Alias} + 海外代理走 {snap.ProxyNic!.TransportBadge} {snap.ProxyNic.Alias}";
                result.ShortStatus = $"双出口分流: {snap.DirectNic.Alias}(国内) + {snap.ProxyNic.Alias}(代理)";
                directOutNic = snap.DirectNic;
                proxyOutNic = snap.ProxyNic;
                proxyBootNic = snap.ProxyNic;
            }
            else if (!directReady && proxyReady)
            {
                result.Mode = DualNicApplyResult.ModeProxyOnlyFallback;
                result.ModeLabel = $"单出口运行：国内/校园出口未连接，所有流量暂走代理出口 {snap.ProxyNic!.TransportBadge} {snap.ProxyNic.Alias}";
                result.ShortStatus = $"仅代理出口在线: {snap.ProxyNic.Alias}";
                directOutNic = snap.ProxyNic;
                proxyOutNic = snap.ProxyNic;
                proxyBootNic = snap.ProxyNic;
            }
            else if (directReady && !proxyReady)
            {
                directOutNic = snap.DirectNic;
                if (!string.IsNullOrEmpty(proxySsidBlockReason))
                {
                    result.Mode = DualNicApplyResult.ModeProxySsidBlocked;
                    result.ModeLabel = proxySsidBlockReason;
                    result.ShortStatus = "代理Wi-Fi不符·海外已暂停";
                    result.ProxyPaused = true;
                    result.ProxyPauseReason = proxySsidBlockReason;
                    proxyOutNic = null;
                    proxyBootNic = null;
                }
                else if (cfg.strictCampusZeroLeak)
                {
                    result.Mode = DualNicApplyResult.ModeDirectOnlyPaused;
                    result.ModeLabel = $"代理出口已断开：海外流量已强阻断防漏校园网（国内/校园出口 {snap.DirectNic!.Alias} 正常）";
                    result.ShortStatus = $"代理出口断开·海外已阻断({snap.DirectNic.Alias}正常)";
                    result.ProxyPaused = true;
                    result.ProxyPauseReason = "海外代理出口未连接";
                    proxyOutNic = null;
                    proxyBootNic = null;
                }
                else
                {
                    result.Mode = DualNicApplyResult.ModeDirectOnlyFallback;
                    result.ModeLabel = $"单出口回退：代理出口未连接，全部回退国内出口({snap.DirectNic!.Alias})";
                    result.ShortStatus = $"回退直连口: {snap.DirectNic.Alias}";
                    proxyOutNic = snap.DirectNic;
                    proxyBootNic = snap.DirectNic;
                }
            }
            else
            {
                result.Mode = DualNicApplyResult.ModeNoNetwork;
                result.ModeLabel = !string.IsNullOrEmpty(proxySsidBlockReason)
                    ? proxySsidBlockReason
                    : "未检测到可用出口网卡（已暂停代理防泄漏）";
                result.ShortStatus = "双网卡: 无可用出口";
                result.ProxyPaused = true;
                result.ProxyPauseReason = result.ModeLabel;
                directOutNic = null;
                proxyOutNic = null;
                proxyBootNic = null;
            }

            result.MetricGuardActive = ApplyMetricGuard(cfg, snap);

            if (directOutNic != null)
            {
                result.DirectInterface = directOutNic.Alias;
                result.DirectIPv4 = directOutNic.IPv4;
            }
            if (proxyOutNic != null)
            {
                result.ProxyInterface = proxyOutNic.Alias;
                result.ProxyIPv4 = proxyOutNic.IPv4;
            }

            // 1. Inbounds: enforce IPv6 TUN capture + aTrust exclusion
            if (sb.inbounds != null)
            {
                foreach (var ib in sb.inbounds)
                {
                    if (string.Equals(ib.type, "tun", StringComparison.OrdinalIgnoreCase))
                    {
                        result.TunPresent = true;
                        if (string.IsNullOrWhiteSpace(ib.inet6_address))
                        {
                            ib.inet6_address = "fdfe:dcba:9876::1/126";
                        }
                        if (cfg.excludeTunCidrs.Count > 0)
                        {
                            ib.inet4_route_exclude_address ??= [];
                            foreach (var cidr in cfg.excludeTunCidrs)
                            {
                                if (!ib.inet4_route_exclude_address.Contains(cidr))
                                {
                                    ib.inet4_route_exclude_address.Add(cidr);
                                }
                            }
                        }
                    }
                }
            }

            // 2. Outbounds: bind leaf proxy -> ProxyNic (or block if paused), direct -> DirectNic
            sb.outbounds ??= [];
            var proxyDomains = new List<string>();
            var newOutbounds = new List<Outbound4Sbox>();
            var hasDirect = false;
            var hasBlock = false;
            var hasDnsOut = false;

            foreach (var ob in sb.outbounds)
            {
                var tag = ob.tag ?? string.Empty;
                var typ = (ob.type ?? string.Empty).ToLowerInvariant();

                if (tag == "direct_wifi") continue;

                if (tag == Global.DirectTag)
                {
                    hasDirect = true;
                    BindOutbound(ob, directOutNic);
                    newOutbounds.Add(ob);
                    continue;
                }
                if (tag == Global.BlockTag)
                {
                    hasBlock = true;
                    newOutbounds.Add(ob);
                    continue;
                }
                if (tag == "dns_out")
                {
                    hasDnsOut = true;
                    newOutbounds.Add(ob);
                    continue;
                }
                if (typ == "direct")
                {
                    BindOutbound(ob, directOutNic);
                    newOutbounds.Add(ob);
                    continue;
                }
                if (typ is "block" or "dns")
                {
                    newOutbounds.Add(ob);
                    continue;
                }
                if (typ is "selector" or "urltest")
                {
                    if (result.ProxyPaused && (tag == Global.ProxyTag || typ == "urltest"))
                    {
                        newOutbounds.Add(new Outbound4Sbox { type = "block", tag = tag });
                    }
                    else
                    {
                        newOutbounds.Add(ob);
                    }
                    continue;
                }
                if (IsDialingProxyProtocol(typ))
                {
                    if (!string.IsNullOrWhiteSpace(ob.server) && !IsIpOrLocalhost(ob.server))
                    {
                        if (!proxyDomains.Contains(ob.server, StringComparer.OrdinalIgnoreCase))
                        {
                            proxyDomains.Add(ob.server.Trim());
                        }
                    }
                    if (IsLoopbackOutbound(ob))
                    {
                        newOutbounds.Add(result.ProxyPaused
                            ? new Outbound4Sbox { type = "block", tag = tag }
                            : ob);
                        continue;
                    }
                    if (result.ProxyPaused)
                    {
                        newOutbounds.Add(new Outbound4Sbox { type = "block", tag = tag });
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(ob.detour))
                    {
                        BindOutbound(ob, proxyOutNic);
                    }
                    newOutbounds.Add(ob);
                    continue;
                }
                newOutbounds.Add(ob);
            }

            if (!hasDirect)
            {
                var d = new Outbound4Sbox { type = "direct", tag = Global.DirectTag };
                BindOutbound(d, directOutNic);
                newOutbounds.Add(d);
            }
            if (!hasBlock) newOutbounds.Add(new Outbound4Sbox { type = "block", tag = Global.BlockTag });
            if (!hasDnsOut) newOutbounds.Add(new Outbound4Sbox { type = "dns", tag = "dns_out" });

            if (proxyBootNic != null)
            {
                var dw = new Outbound4Sbox { type = "direct", tag = "direct_wifi" };
                BindOutbound(dw, proxyBootNic);
                newOutbounds.Add(dw);
            }
            else
            {
                newOutbounds.Add(new Outbound4Sbox { type = "block", tag = "direct_wifi" });
            }
            sb.outbounds = newOutbounds;

            // 3. Local SRS rule-sets
            var srssDir = Utils.GetBinPath("srss");
            var (ruleSets, availTags) = BuildLocalRuleSets(srssDir);

            // 4. Collect visual per-app rules (separated into proxy apps and direct apps)
            var (proxyProcNames, proxyProcPaths) = CollectAppMatchers(cfg.appRules, DualNicAppRule.ModeProxy);
            var (directProcNames, directProcPaths) = CollectAppMatchers(cfg.appRules, DualNicAppRule.ModeDirect);

            // 5. Split DNS (zero overseas DNS queries on Campus Network)
            var campusDns = !string.IsNullOrWhiteSpace(directOutNic?.PrimaryDns) ? directOutNic!.PrimaryDns : cfg.cnDnsFallback;
            var cnDns = cfg.useCampusDnsForCn && !string.IsNullOrWhiteSpace(campusDns) ? campusDns : cfg.cnDnsFallback;
            var proxyBootDns = !string.IsNullOrWhiteSpace(proxyBootNic?.PrimaryDns) ? proxyBootNic!.PrimaryDns : cfg.wifiBootstrapDns;

            result.CampusDns = campusDns;
            result.CnDns = cnDns;
            result.RemoteDns = result.ProxyPaused ? "rcode://refused" : cfg.remoteDns;
            result.ProxyBootstrapDns = proxyBootNic != null ? proxyBootDns : "rcode://refused";

            var dnsServers = new List<Server4Sbox>
            {
                result.ProxyPaused
                    ? new Server4Sbox { tag = "dns_remote", address = "rcode://refused" }
                    : new Server4Sbox { tag = "dns_remote", address = cfg.remoteDns, detour = Global.ProxyTag },
                new Server4Sbox { tag = "dns_campus", address = campusDns, detour = Global.DirectTag },
                new Server4Sbox { tag = "dns_cn", address = cnDns, detour = Global.DirectTag },
                proxyBootNic != null
                    ? new Server4Sbox { tag = "dns_wifi_bootstrap", address = proxyBootDns, detour = "direct_wifi" }
                    : new Server4Sbox { tag = "dns_wifi_bootstrap", address = "rcode://refused" }
            };

            var dnsRules = new List<Rule4Sbox>();
            if (proxyDomains.Count > 0)
            {
                dnsRules.Add(new Rule4Sbox { domain = proxyDomains, server = "dns_wifi_bootstrap" });
            }
            dnsRules.Add(new Rule4Sbox { outbound = "any", server = "dns_wifi_bootstrap" });
            dnsRules.Add(new Rule4Sbox { clash_mode = "Global", server = "dns_remote" });
            if (!cfg.strictCampusZeroLeak)
            {
                dnsRules.Add(new Rule4Sbox { clash_mode = "Direct", server = "dns_cn" });
            }

            if (cfg.campusDomains.Count > 0)
            {
                dnsRules.Add(new Rule4Sbox { domain_suffix = [.. cfg.campusDomains], server = "dns_campus" });
            }
            if (availTags.Contains("geosite-education-cn"))
            {
                dnsRules.Add(new Rule4Sbox { rule_set = ["geosite-education-cn"], server = "dns_campus" });
            }

            // Force Proxy apps DNS -> dns_remote (or refused when paused)
            var proxyAppDnsRule = BuildAppMatchRule(proxyProcNames, proxyProcPaths, server: "dns_remote");
            if (proxyAppDnsRule != null) dnsRules.Add(proxyAppDnsRule);

            // Force Direct apps DNS: under strict zero-leak, ONLY approved CN/campus domains go to dns_cn
            var cnSiteTags = FilterAvail(availTags, "geosite-cn", "geosite-geolocation-cn");
            if (directProcNames.Count > 0 || directProcPaths.Count > 0)
            {
                if (!cfg.strictCampusZeroLeak)
                {
                    var directAppDns = BuildAppMatchRule(directProcNames, directProcPaths, server: "dns_cn");
                    if (directAppDns != null) dnsRules.Add(directAppDns);
                }
                else if (cnSiteTags.Count > 0)
                {
                    var appCond = BuildAppMatchRule(directProcNames, directProcPaths);
                    if (appCond != null)
                    {
                        dnsRules.Add(new Rule4Sbox
                        {
                            type = "logical",
                            mode = "and",
                            rules = [appCond, new Rule4Sbox { rule_set = cnSiteTags }],
                            server = "dns_cn"
                        });
                    }
                }
            }

            if (cnSiteTags.Count > 0)
            {
                dnsRules.Add(new Rule4Sbox { rule_set = cnSiteTags, server = "dns_cn" });
            }

            sb.dns = new Dns4Sbox
            {
                servers = dnsServers,
                rules = dnsRules,
                final = "dns_remote",
                strategy = "ipv4_only",
                reverse_mapping = true
            };

            // 6. Split Route Rules with Safe Visual Per-App Logical Rules
            var routeRules = new List<Rule4Sbox>
            {
                new() { protocol = ["dns"], outbound = "dns_out" },
                new() { clash_mode = "Global", outbound = Global.ProxyTag }
            };
            if (!cfg.strictCampusZeroLeak)
            {
                routeRules.Add(new Rule4Sbox { clash_mode = "Direct", outbound = Global.DirectTag });
            }

            // Layer 1A: User-selected "Force Overseas Proxy" apps -> proxy (auto-blocks when proxy paused!)
            var proxyAppRoute = BuildAppMatchRule(proxyProcNames, proxyProcPaths, outbound: Global.ProxyTag);
            if (proxyAppRoute != null) routeRules.Add(proxyAppRoute);

            // Layer 1B: User-selected "Force Domestic/Campus" apps
            var directTags = FilterAvail(availTags, "geosite-education-cn", "geosite-cn", "geosite-geolocation-cn", "geoip-cn", "geoip-private");
            if (directProcNames.Count > 0 || directProcPaths.Count > 0)
            {
                if (cfg.strictCampusZeroLeak)
                {
                    // Safe strict mode: (App matches) AND (Destination is approved campus/private/CN) -> direct;
                    // any foreign telemetry/link from that app -> block (ZERO leak to Campus, never sneaks onto Proxy!)
                    var appCond = BuildAppMatchRule(directProcNames, directProcPaths);
                    var approvedDestCond = BuildApprovedCampusDestinationCondition(cfg, directTags);
                    if (appCond != null && approvedDestCond != null)
                    {
                        routeRules.Add(new Rule4Sbox
                        {
                            type = "logical",
                            mode = "and",
                            rules = [appCond, approvedDestCond],
                            outbound = Global.DirectTag
                        });
                        var appBlock = BuildAppMatchRule(directProcNames, directProcPaths, outbound: Global.BlockTag);
                        if (appBlock != null) routeRules.Add(appBlock);
                    }
                }
                else
                {
                    var directAppRoute = BuildAppMatchRule(directProcNames, directProcPaths, outbound: Global.DirectTag);
                    if (directAppRoute != null) routeRules.Add(directAppRoute);
                }
            }

            // Layer 2: Approved Campus intranet, private LAN, and domestic sites/IPs -> direct
            routeRules.Add(new Rule4Sbox { ip_is_private = true, outbound = Global.DirectTag });
            if (cfg.campusCidrs.Count > 0)
            {
                routeRules.Add(new Rule4Sbox { ip_cidr = [.. cfg.campusCidrs], outbound = Global.DirectTag });
            }
            if (cfg.campusDomains.Count > 0)
            {
                routeRules.Add(new Rule4Sbox { domain_suffix = [.. cfg.campusDomains], outbound = Global.DirectTag });
            }
            if (directTags.Count > 0)
            {
                routeRules.Add(new Rule4Sbox { rule_set = directTags, outbound = Global.DirectTag });
            }
            if (cfg.blockQuic)
            {
                routeRules.Add(new Rule4Sbox { network = ["udp"], port = [443], outbound = Global.BlockTag });
            }

            sb.route = new Route4Sbox
            {
                auto_detect_interface = false,
                default_interface = proxyOutNic?.Alias ?? (result.ProxyPaused ? null : directOutNic?.Alias),
                rules = routeRules,
                rule_set = ruleSets,
                final = Global.ProxyTag
            };

            CommitResult(result, snap);
            return true;
        }

        public bool ApplyToSpeedtestConfig(Config appConfig, SingboxConfig sb, out string error)
        {
            error = string.Empty;
            var cfg = appConfig.dualNicItem;
            if (cfg == null || !cfg.enableDualNic) return true;

            cfg.Normalize();
            var snap = ResolveSnapshot(cfg);
            var ssidReason = CheckProxySsidPolicy(cfg, snap.ProxyNic);
            var proxyReady = snap.ProxyNic?.ReadyForInternet == true && string.IsNullOrEmpty(ssidReason);
            if (!proxyReady)
            {
                if (cfg.strictCampusZeroLeak)
                {
                    error = string.IsNullOrEmpty(ssidReason)
                        ? "海外代理出口未连接：为防止节点测速流量走校园网，已阻止本次测速。"
                        : $"已阻止测速：{ssidReason}";
                    return false;
                }
                return true;
            }

            var proxyNic = snap.ProxyNic!;
            var proxyDomains = new List<string>();
            if (sb.outbounds != null)
            {
                foreach (var ob in sb.outbounds)
                {
                    var typ = (ob.type ?? string.Empty).ToLowerInvariant();
                    if (typ is "block" or "dns" or "selector" or "urltest") continue;
                    if (!string.IsNullOrWhiteSpace(ob.server) && !IsIpOrLocalhost(ob.server))
                    {
                        if (!proxyDomains.Contains(ob.server, StringComparer.OrdinalIgnoreCase))
                        {
                            proxyDomains.Add(ob.server.Trim());
                        }
                    }
                    if (string.IsNullOrWhiteSpace(ob.detour))
                    {
                        BindOutbound(ob, proxyNic);
                    }
                }
            }

            if (sb.outbounds != null && !sb.outbounds.Any(o => o.tag == "direct_wifi"))
            {
                var dw = new Outbound4Sbox { type = "direct", tag = "direct_wifi" };
                BindOutbound(dw, proxyNic);
                sb.outbounds.Add(dw);
            }

            var bootDns = !string.IsNullOrWhiteSpace(proxyNic.PrimaryDns) ? proxyNic.PrimaryDns : cfg.wifiBootstrapDns;
            sb.dns = new Dns4Sbox
            {
                servers = [new Server4Sbox { tag = "dns_wifi_bootstrap", address = bootDns, detour = "direct_wifi" }],
                rules = proxyDomains.Count > 0
                    ? [new Rule4Sbox { domain = proxyDomains, server = "dns_wifi_bootstrap" }]
                    : [],
                final = "dns_wifi_bootstrap",
                strategy = "ipv4_only"
            };

            sb.route ??= new Route4Sbox { rules = [] };
            sb.route.auto_detect_interface = false;
            sb.route.default_interface = proxyNic.Alias;
            return true;
        }

        private static (List<string> names, List<string> paths) CollectAppMatchers(List<DualNicAppRule> rules, string targetMode)
        {
            var names = new List<string>();
            var paths = new List<string>();
            foreach (var r in rules)
            {
                if (!string.Equals(r.mode, targetMode, StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var n in r.processNames)
                {
                    if (!string.IsNullOrWhiteSpace(n) && !names.Contains(n, StringComparer.OrdinalIgnoreCase))
                    {
                        names.Add(n.Trim());
                    }
                }
                foreach (var p in r.processPaths)
                {
                    if (!string.IsNullOrWhiteSpace(p) && !paths.Contains(p, StringComparer.OrdinalIgnoreCase))
                    {
                        paths.Add(p.Trim());
                    }
                }
            }
            return (BuildProcessNameVariants(names), paths);
        }

        private static Rule4Sbox? BuildAppMatchRule(List<string> procNames, List<string> procPaths, string? outbound = null, string? server = null)
        {
            var subRules = new List<Rule4Sbox>();
            if (procPaths.Count > 0)
            {
                subRules.Add(new Rule4Sbox { process_path = [.. procPaths] });
            }
            if (procNames.Count > 0)
            {
                subRules.Add(new Rule4Sbox { process_name = [.. procNames] });
            }
            if (subRules.Count == 0) return null;

            if (subRules.Count == 1)
            {
                subRules[0].outbound = outbound;
                subRules[0].server = server;
                return subRules[0];
            }

            return new Rule4Sbox
            {
                type = "logical",
                mode = "or",
                rules = subRules,
                outbound = outbound,
                server = server
            };
        }

        private static Rule4Sbox? BuildApprovedCampusDestinationCondition(DualNicItem cfg, List<string> directRuleSetTags)
        {
            var conds = new List<Rule4Sbox>
            {
                new() { ip_is_private = true }
            };
            if (cfg.campusCidrs.Count > 0)
            {
                conds.Add(new Rule4Sbox { ip_cidr = [.. cfg.campusCidrs] });
            }
            if (cfg.campusDomains.Count > 0)
            {
                conds.Add(new Rule4Sbox { domain_suffix = [.. cfg.campusDomains] });
            }
            if (directRuleSetTags.Count > 0)
            {
                conds.Add(new Rule4Sbox { rule_set = [.. directRuleSetTags] });
            }
            return new Rule4Sbox
            {
                type = "logical",
                mode = "or",
                rules = conds
            };
        }

        private void CommitResult(DualNicApplyResult res, DualNicSnapshot snap)
        {
            bool modeChanged;
            lock (_stateLock)
            {
                modeChanged = !string.IsNullOrEmpty(_lastMode) && _lastMode != res.Mode;
                _lastResult = res;
                _lastFingerprint = snap.Fingerprint();
                _lastMode = res.Mode;
            }
            StatusChanged?.Invoke(res);
            if (modeChanged)
            {
                Logging.SaveLog($"DualNic mode transitioned -> {res.Mode}: {res.ModeLabel}");
            }
        }

        private static void BindOutbound(Outbound4Sbox ob, DualNicAdapterInfo? target)
        {
            ob.bind_interface = null;
            ob.inet4_bind_address = null;
            if (target == null) return;
            if (!string.IsNullOrWhiteSpace(target.Alias)) ob.bind_interface = target.Alias;
            if (IPAddress.TryParse(target.IPv4, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                ob.inet4_bind_address = ip.ToString();
            }
        }

        private static (List<Ruleset4Sbox>, HashSet<string>) BuildLocalRuleSets(string srssDir)
        {
            var candidates = new (string tag, string file)[]
            {
                ("geosite-cn", "geosite-cn.srs"),
                ("geosite-geolocation-cn", "geosite-geolocation-cn.srs"),
                ("geosite-education-cn", "geosite-category-education-cn.srs"),
                ("geoip-cn", "geoip-cn.srs"),
                ("geoip-private", "geoip-private.srs")
            };
            var list = new List<Ruleset4Sbox>();
            var avail = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (tag, file) in candidates)
            {
                var full = Path.Combine(srssDir, file);
                if (File.Exists(full))
                {
                    avail.Add(tag);
                    list.Add(new Ruleset4Sbox
                    {
                        tag = tag,
                        type = "local",
                        format = "binary",
                        path = full.Replace('\\', '/')
                    });
                }
            }
            return (list, avail);
        }

        private static List<string> FilterAvail(HashSet<string> avail, params string[] tags) =>
            tags.Where(avail.Contains).ToList();

        private static bool IsDialingProxyProtocol(string typ) =>
            typ is "vmess" or "vless" or "trojan" or "shadowsocks" or "hysteria" or "hysteria2"
                or "tuic" or "wireguard" or "ssh" or "socks" or "http" or "shadowtls";

        private static bool IsLoopbackOutbound(Outbound4Sbox ob)
        {
            var s = (ob.server ?? string.Empty).Trim().ToLowerInvariant();
            return s is "127.0.0.1" or "::1" or "localhost";
        }

        private static bool IsIpOrLocalhost(string host)
        {
            var h = host.Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(h) || h == "localhost") return true;
            return IPAddress.TryParse(h, out _);
        }

        private static List<string> BuildProcessNameVariants(List<string> names)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var list = new List<string>();
            void Add(string s)
            {
                if (!string.IsNullOrEmpty(s) && seen.Add(s)) list.Add(s);
            }
            foreach (var raw in names)
            {
                var n = raw?.Trim() ?? string.Empty;
                if (n.Length == 0) continue;
                Add(n);
                var low = n.ToLowerInvariant();
                Add(low);
                Add(n.ToUpperInvariant());
                if (low.Length > 1) Add(char.ToUpperInvariant(low[0]) + low[1..]);
            }
            return list;
        }

        #endregion Sing-box Config Transformation

        #region Hot-Plug Network & SSID Watcher

        public void StartWatcher(Func<Config> configProvider, Action<string, bool> onNetworkChanged)
        {
            lock (_watchLock)
            {
                _configProvider = configProvider;
                _onNetworkChanged = onNetworkChanged;
                if (_watching) return;
                _watching = true;

                NetworkChange.NetworkAddressChanged += OnOsNetworkEvent;
                NetworkChange.NetworkAvailabilityChanged += OnOsNetworkEvent;
                // 3-second poll catches Wi-Fi SSID roaming and USB tethering changes promptly
                _pollTimer = new Timer(_ => EvaluateNetworkChange(), null, TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(3));
            }
        }

        public void StopWatcher()
        {
            lock (_watchLock)
            {
                if (!_watching) return;
                _watching = false;
                NetworkChange.NetworkAddressChanged -= OnOsNetworkEvent;
                NetworkChange.NetworkAvailabilityChanged -= OnOsNetworkEvent;
                _debounceTimer?.Dispose();
                _debounceTimer = null;
                _pollTimer?.Dispose();
                _pollTimer = null;
            }
        }

        private void OnOsNetworkEvent(object? sender, EventArgs e)
        {
            lock (_watchLock)
            {
                if (!_watching) return;
                if (_debounceTimer == null)
                {
                    _debounceTimer = new Timer(_ => EvaluateNetworkChange(), null, TimeSpan.FromMilliseconds(2000), Timeout.InfiniteTimeSpan);
                }
                else
                {
                    _debounceTimer.Change(TimeSpan.FromMilliseconds(2000), Timeout.InfiniteTimeSpan);
                }
            }
        }

        private void EvaluateNetworkChange()
        {
            try
            {
                var cfg = _configProvider?.Invoke();
                if (cfg?.dualNicItem == null || !cfg.dualNicItem.enableDualNic) return;

                var snap = ResolveSnapshot(cfg.dualNicItem);
                var fp = snap.Fingerprint();
                string prevFp;
                lock (_stateLock)
                {
                    prevFp = _lastFingerprint;
                }
                if (string.IsNullOrEmpty(prevFp) || fp == prevFp) return;

                _onNetworkChanged?.Invoke("检测到网卡或 Wi-Fi 热点变化，正在自动更新双出口分流...", true);
            }
            catch (Exception ex)
            {
                Logging.SaveLog("DualNicHandler.EvaluateNetworkChange", ex);
            }
        }

        #endregion Hot-Plug Network & SSID Watcher

        #region Captive Portal Detection & Plain-Chinese Self-Test

        public async Task<string> DetectCaptivePortalAsync()
        {
            string[] probeUrls = ["http://www.msftconnecttest.com/connecttest.txt", "http://www.baidu.com"];
            using var handler = new HttpClientHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };

            foreach (var url in probeUrls)
            {
                try
                {
                    using var resp = await client.GetAsync(url);
                    var code = (int)resp.StatusCode;
                    if (code is >= 300 and < 400 && resp.Headers.Location != null)
                    {
                        var loc = resp.Headers.Location.IsAbsoluteUri
                            ? resp.Headers.Location.ToString()
                            : new Uri(new Uri(url), resp.Headers.Location).ToString();
                        if (!loc.StartsWith("https://www.baidu.com", StringComparison.OrdinalIgnoreCase))
                        {
                            return loc;
                        }
                    }
                }
                catch { }
            }
            return string.Empty;
        }

        public async Task<DualNicSelfTestReport> RunSelfTestAsync(Config appConfig)
        {
            var report = new DualNicSelfTestReport { CheckedAt = DateTime.Now };
            var cfg = appConfig.dualNicItem ?? DualNicItem.CreateDefault();
            cfg.Normalize();
            var snap = ResolveSnapshot(cfg);
            var last = LastResult;
            var canProbeOverseas = IsProxyTrafficSafe(appConfig) && last.TunPresent;

            using var handler = new HttpClientHandler { UseProxy = false };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("v2rayN-DualNIC-Audit/2.0");

            // 1. Campus captive portal check
            var portalUrl = await DetectCaptivePortalAsync();
            report.CaptivePortalUrl = portalUrl;
            if (!string.IsNullOrEmpty(portalUrl))
            {
                report.Items.Add(new DualNicSelfTestItem
                {
                    Name = "校园网登录状态",
                    Ok = false,
                    DurationMs = 0,
                    Detail = $"尚未网页认证，请点击上方「打开认证页」登录：{portalUrl}"
                });
            }

            // 2. Domestic network check
            report.Items.Add(await ProbeHttpAsync(client, "国内网页访问 (百度)", "https://www.baidu.com", false));
            report.Items.Add(await ProbeHttpAsync(client, "国内出口 IP (应显示校园网/本地)", "https://myip.ipip.net", true));

            // 3. Overseas proxy check (ONLY when proxy is verified safe & TUN is active!)
            if (canProbeOverseas)
            {
                report.Items.Add(await ProbeHttpAsync(client, "海外代理访问 (Google)", "https://www.google.com/generate_204", false));
                report.Items.Add(await ProbeHttpAsync(client, "海外出口 IP (应显示代理节点)", "https://api.ipify.org", true));
            }
            else
            {
                var why = !string.IsNullOrEmpty(last.ProxyPauseReason)
                    ? last.ProxyPauseReason
                    : (!last.TunPresent ? "请先打开主界面底部的「启用 Tun」开关" : "海外代理出口未连接");
                report.Items.Add(new DualNicSelfTestItem
                {
                    Name = "海外代理检测",
                    Ok = false,
                    DurationMs = 0,
                    Detail = $"已自动跳过（防泄漏保护）：{why}"
                });
            }

            // 4. Direct/Campus NIC TCP snapshot leak check
            var (leaks, leakDetail) = AuditDirectNicProxyLeaks(snap);
            report.DirectNicProxyLeaks = leaks;
            report.Items.Add(new DualNicSelfTestItem
            {
                Name = "校园网防泄漏核查 (活跃 TCP 快照)",
                Ok = leaks == 0,
                DurationMs = 1,
                Detail = leakDetail
            });

            lock (_stateLock)
            {
                _lastResult.CaptivePortalUrl = portalUrl;
            }
            StatusChanged?.Invoke(LastResult);

            return report;
        }

        private static (int leaks, string detail) AuditDirectNicProxyLeaks(DualNicSnapshot snap)
        {
            var directIp = snap.DirectNic?.IPv4 ?? string.Empty;
            if (string.IsNullOrWhiteSpace(directIp) || snap.DirectNic?.Up != true)
            {
                return (0, "国内/校园出口当前未连接，无泄漏风险");
            }

            var proxyIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var item in LazyConfig.Instance.ProfileItems(string.Empty))
                {
                    if (IPAddress.TryParse(item.address, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        proxyIps.Add(ip.ToString());
                    }
                }
            }
            catch { }

            var leakedTargets = new List<string>();
            int directConnCount = 0;
            try
            {
                foreach (var conn in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
                {
                    if (conn.LocalEndPoint.Address.ToString() != directIp) continue;
                    directConnCount++;
                    var remoteIp = conn.RemoteEndPoint.Address.ToString();
                    if (proxyIps.Contains(remoteIp))
                    {
                        leakedTargets.Add($"{remoteIp}:{conn.RemoteEndPoint.Port}");
                    }
                }
            }
            catch (Exception ex)
            {
                return (-1, $"核查失败（状态未知）: {ex.Message}");
            }

            if (leakedTargets.Count > 0)
            {
                return (leakedTargets.Count, $"警告！发现 {leakedTargets.Count} 条代理节点连接经过国内/校园出口({directIp}): {string.Join(", ", leakedTargets.Take(3))}");
            }
            return (0, $"正常：国内/校园出口({directIp})当前 {directConnCount} 条活跃连接中，0 条连向代理节点字面 IP");
        }

        private static async Task<DualNicSelfTestItem> ProbeHttpAsync(HttpClient client, string name, string url, bool readBody)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var resp = await client.GetAsync(url);
                sw.Stop();
                var detail = $"HTTP {(int)resp.StatusCode}";
                if (readBody)
                {
                    var txt = (await resp.Content.ReadAsStringAsync()).Trim();
                    if (txt.Length > 100) txt = txt[..100];
                    if (!string.IsNullOrEmpty(txt)) detail = $"{detail} | {txt}";
                }
                return new DualNicSelfTestItem
                {
                    Name = name,
                    Ok = (int)resp.StatusCode is >= 200 and < 400,
                    DurationMs = sw.ElapsedMilliseconds,
                    Detail = detail
                };
            }
            catch (Exception ex)
            {
                sw.Stop();
                return new DualNicSelfTestItem
                {
                    Name = name,
                    Ok = false,
                    DurationMs = sw.ElapsedMilliseconds,
                    Detail = ex.InnerException?.Message ?? ex.Message
                };
            }
        }

        #endregion Captive Portal Detection & Plain-Chinese Self-Test
    }
}
