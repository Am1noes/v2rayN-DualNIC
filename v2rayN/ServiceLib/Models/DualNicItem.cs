namespace ServiceLib.Models
{
    [Serializable]
    public class DualNicAppRule
    {
        public const string ModeSmart = "smart";
        public const string ModeProxy = "proxy";
        public const string ModeDirect = "direct";

        public string id { get; set; } = string.Empty;
        public string displayName { get; set; } = string.Empty;
        public string primaryExe { get; set; } = string.Empty;
        public string exePath { get; set; } = string.Empty;
        public List<string> processNames { get; set; } = [];
        public List<string> processPaths { get; set; } = [];
        public string mode { get; set; } = ModeSmart; // smart | proxy | direct

        public void Normalize()
        {
            primaryExe = (primaryExe ?? string.Empty).Trim();
            exePath = (exePath ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(id))
            {
                id = primaryExe.ToLowerInvariant();
            }
            if (string.IsNullOrWhiteSpace(displayName))
            {
                displayName = Path.GetFileNameWithoutExtension(primaryExe);
            }
            if (mode != ModeProxy && mode != ModeDirect)
            {
                mode = ModeSmart;
            }
            processNames = CleanDistinct(processNames);
            if (!string.IsNullOrEmpty(primaryExe) && !processNames.Contains(primaryExe, StringComparer.OrdinalIgnoreCase))
            {
                processNames.Insert(0, primaryExe);
            }
            processPaths = CleanDistinct(processPaths);
            if (!string.IsNullOrEmpty(exePath) && !processPaths.Contains(exePath, StringComparer.OrdinalIgnoreCase))
            {
                processPaths.Insert(0, exePath);
            }
        }

        private static List<string> CleanDistinct(List<string>? src)
        {
            if (src == null) return [];
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<string>();
            foreach (var item in src)
            {
                var v = item?.Trim() ?? string.Empty;
                if (v.Length > 0 && seen.Add(v)) list.Add(v);
            }
            return list;
        }
    }

    [Serializable]
    public class DualNicItem
    {
        public bool enableDualNic { get; set; } = true;
        public bool strictCampusZeroLeak { get; set; } = true;
        public bool enableMetricGuard { get; set; } = true;

        // V2 Role-based NIC selection (supports Wired, Wi-Fi, Phone USB Tethering RNDIS/NCM/Apple)
        public string directNicGuid { get; set; } = string.Empty;
        public string directNicAlias { get; set; } = string.Empty;
        public string proxyNicGuid { get; set; } = string.Empty;
        public string proxyNicAlias { get; set; } = string.Empty;

        // Wi-Fi SSID Zero-Leak Guard (protects when Proxy NIC is Wi-Fi and could roam to Campus Wi-Fi)
        public string proxyAllowedSsid { get; set; } = string.Empty;
        public List<string> campusBlockedSsids { get; set; } = [];

        // Legacy V1 fields kept for seamless config migration
        public string ethernetGuid { get; set; } = string.Empty;
        public string ethernetAlias { get; set; } = string.Empty;
        public string wifiGuid { get; set; } = string.Empty;
        public string wifiAlias { get; set; } = string.Empty;

        // Visual per-app routing rules
        public List<DualNicAppRule> appRules { get; set; } = [];

        public List<string> campusDomains { get; set; } = ["edu.cn"];
        public List<string> campusCidrs { get; set; } =
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10"
        ];

        // Legacy flat process lists (auto-migrated into appRules)
        public List<string> proxyProcesses { get; set; } = [];
        public List<string> directProcesses { get; set; } = [];

        public List<string> excludeTunCidrs { get; set; } = ["2.0.0.0/24"];
        public bool blockQuic { get; set; } = false;
        public bool useCampusDnsForCn { get; set; } = false;
        public string cnDnsFallback { get; set; } = "223.5.5.5";
        public string remoteDns { get; set; } = "tcp://8.8.8.8";
        public string wifiBootstrapDns { get; set; } = "223.5.5.5";
        public bool enableNotifications { get; set; } = true;

        public static DualNicItem CreateDefault()
        {
            return new DualNicItem
            {
                appRules =
                [
                    new DualNicAppRule { id = "antigravity.exe", displayName = "Antigravity", primaryExe = "Antigravity.exe", processNames = ["Antigravity.exe"], mode = DualNicAppRule.ModeProxy },
                    new DualNicAppRule { id = "cursor.exe", displayName = "Cursor", primaryExe = "Cursor.exe", processNames = ["Cursor.exe"], mode = DualNicAppRule.ModeProxy },
                    new DualNicAppRule { id = "telegram.exe", displayName = "Telegram", primaryExe = "Telegram.exe", processNames = ["Telegram.exe"], mode = DualNicAppRule.ModeProxy },
                    new DualNicAppRule { id = "discord.exe", displayName = "Discord", primaryExe = "Discord.exe", processNames = ["Discord.exe"], mode = DualNicAppRule.ModeProxy },
                    new DualNicAppRule { id = "wechat.exe", displayName = "微信 (WeChat)", primaryExe = "WeChat.exe", processNames = ["WeChat.exe", "Weixin.exe", "WeChatAppEx.exe"], mode = DualNicAppRule.ModeDirect },
                    new DualNicAppRule { id = "qq.exe", displayName = "QQ", primaryExe = "QQ.exe", processNames = ["QQ.exe"], mode = DualNicAppRule.ModeDirect },
                    new DualNicAppRule { id = "cloudmusic.exe", displayName = "网易云音乐", primaryExe = "cloudmusic.exe", processNames = ["cloudmusic.exe"], mode = DualNicAppRule.ModeDirect },
                    new DualNicAppRule { id = "thunder.exe", displayName = "迅雷", primaryExe = "Thunder.exe", processNames = ["Thunder.exe"], mode = DualNicAppRule.ModeDirect }
                ]
            };
        }

        public void Normalize()
        {
            // Migrate legacy V1 NIC fields if V2 fields are blank
            if (string.IsNullOrWhiteSpace(directNicGuid) && !string.IsNullOrWhiteSpace(ethernetGuid))
            {
                directNicGuid = ethernetGuid;
                directNicAlias = ethernetAlias;
            }
            if (string.IsNullOrWhiteSpace(proxyNicGuid) && !string.IsNullOrWhiteSpace(wifiGuid))
            {
                proxyNicGuid = wifiGuid;
                proxyNicAlias = wifiAlias;
            }

            directNicGuid ??= string.Empty;
            directNicAlias ??= string.Empty;
            proxyNicGuid ??= string.Empty;
            proxyNicAlias ??= string.Empty;
            proxyAllowedSsid = (proxyAllowedSsid ?? string.Empty).Trim();
            campusBlockedSsids = CleanList(campusBlockedSsids);

            campusDomains = CleanList(campusDomains);
            campusCidrs = CleanList(campusCidrs);
            excludeTunCidrs = CleanList(excludeTunCidrs);

            appRules ??= [];
            foreach (var r in appRules)
            {
                r.Normalize();
            }

            // Migrate legacy flat proxyProcesses / directProcesses into appRules once
            if (proxyProcesses != null && proxyProcesses.Count > 0)
            {
                foreach (var proc in CleanList(proxyProcesses))
                {
                    UpsertMigratedApp(proc, DualNicAppRule.ModeProxy);
                }
                proxyProcesses.Clear();
            }
            if (directProcesses != null && directProcesses.Count > 0)
            {
                foreach (var proc in CleanList(directProcesses))
                {
                    UpsertMigratedApp(proc, DualNicAppRule.ModeDirect);
                }
                directProcesses.Clear();
            }

            // Deduplicate appRules by id
            var dedup = new Dictionary<string, DualNicAppRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in appRules)
            {
                if (string.IsNullOrWhiteSpace(r.primaryExe)) continue;
                r.Normalize();
                dedup[r.id] = r;
            }
            appRules = dedup.Values.ToList();

            if (string.IsNullOrWhiteSpace(cnDnsFallback)) cnDnsFallback = "223.5.5.5";
            if (string.IsNullOrWhiteSpace(remoteDns)) remoteDns = "tcp://8.8.8.8";
            if (string.IsNullOrWhiteSpace(wifiBootstrapDns)) wifiBootstrapDns = "223.5.5.5";
        }

        private void UpsertMigratedApp(string exeName, string targetMode)
        {
            var key = exeName.ToLowerInvariant();
            if (appRules.Any(r => string.Equals(r.id, key, StringComparison.OrdinalIgnoreCase) ||
                                  r.processNames.Contains(exeName, StringComparer.OrdinalIgnoreCase)))
            {
                return;
            }
            var rule = new DualNicAppRule
            {
                id = key,
                displayName = Path.GetFileNameWithoutExtension(exeName),
                primaryExe = exeName,
                processNames = [exeName],
                mode = targetMode
            };
            rule.Normalize();
            appRules.Add(rule);
        }

        private static List<string> CleanList(List<string>? items)
        {
            if (items == null) return [];
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result = new List<string>();
            foreach (var raw in items)
            {
                var s = raw?.Trim() ?? string.Empty;
                if (s.Length > 0 && seen.Add(s))
                {
                    result.Add(s);
                }
            }
            return result;
        }
    }

    public class DualNicAdapterInfo
    {
        public uint Index { get; set; }
        public ulong Luid { get; set; }
        public string Guid { get; set; } = string.Empty;
        public string Alias { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public uint IfType { get; set; }
        public string Kind { get; set; } = "other";          // ethernet / wifi / usb_tether / other
        public string TransportType { get; set; } = "other"; // ethernet / wifi / usb_tether / other
        public string Ssid { get; set; } = string.Empty;     // Live Wi-Fi SSID from wlanapi.dll
        public bool SsidQueryFailed { get; set; }
        public bool Up { get; set; }
        public bool Physical { get; set; }
        public bool Eligible { get; set; }                   // True for physical NICs + verified USB tethering
        public bool HardwareInterface { get; set; }
        public bool ConnectorPresent { get; set; }
        public uint Metric { get; set; }
        public string IPv4 { get; set; } = string.Empty;
        public List<string> Gateways { get; set; } = [];
        public List<string> DnsServers { get; set; } = [];

        public string PrimaryGateway => Gateways.Count > 0 ? Gateways[0] : string.Empty;
        public string PrimaryDns => DnsServers.FirstOrDefault(d => !string.IsNullOrWhiteSpace(d) && !d.StartsWith("127.")) ?? string.Empty;
        public bool ReadyForInternet => Up && !string.IsNullOrWhiteSpace(IPv4) && Gateways.Count > 0;

        public string TransportBadge => TransportType switch
        {
            "usb_tether" => "[手机 USB 共享]",
            "wifi" => string.IsNullOrEmpty(Ssid) ? "[无线 Wi-Fi]" : $"[Wi-Fi · {Ssid}]",
            "ethernet" => "[有线网口]",
            _ => "[物理网卡]"
        };

        public string DisplayLabel =>
            string.IsNullOrEmpty(Guid)
                ? $"{Alias} — {Description}"
                : $"{TransportBadge} {Alias} ({(Up ? "已连接" : "未连接")}{(string.IsNullOrEmpty(IPv4) ? "" : $", {IPv4}")})";
    }

    public class DualNicSnapshot
    {
        public DateTime Timestamp { get; set; } = DateTime.Now;
        public List<DualNicAdapterInfo> Adapters { get; set; } = [];
        public DualNicAdapterInfo? DirectNic { get; set; }
        public DualNicAdapterInfo? ProxyNic { get; set; }

        // Compatibility aliases
        public DualNicAdapterInfo? Ethernet => DirectNic;
        public DualNicAdapterInfo? Wifi => ProxyNic;

        public string Fingerprint()
        {
            static string FormatOne(string label, DualNicAdapterInfo? a) =>
                a == null
                    ? $"{label}=nil;"
                    : $"{label}={a.Guid}|{a.Alias}|type={a.TransportType}|up={a.Up}|ip={a.IPv4}|gw={a.PrimaryGateway}|ssid={a.Ssid}|dns={string.Join(",", a.DnsServers)};";

            return FormatOne("direct", DirectNic) + FormatOne("proxy", ProxyNic);
        }
    }

    public class DualNicApplyResult
    {
        public const string ModeDualActive = "dual_active";
        public const string ModeProxyOnlyFallback = "proxy_only_fallback";
        public const string ModeDirectOnlyPaused = "direct_only_proxy_paused";
        public const string ModeProxySsidBlocked = "proxy_ssid_blocked";
        public const string ModeDirectOnlyFallback = "direct_only_fallback";
        public const string ModeDisabled = "disabled";
        public const string ModeNoNetwork = "no_network";

        public string Mode { get; set; } = ModeDisabled;
        public string ModeLabel { get; set; } = "双网卡分流未启用";
        public string ShortStatus { get; set; } = "双网卡: 未启用";
        public bool ProxyPaused { get; set; }
        public string ProxyPauseReason { get; set; } = string.Empty;
        public bool TunPresent { get; set; }
        public bool MetricGuardActive { get; set; }
        public string DirectInterface { get; set; } = string.Empty;
        public string DirectIPv4 { get; set; } = string.Empty;
        public string ProxyInterface { get; set; } = string.Empty;
        public string ProxyIPv4 { get; set; } = string.Empty;
        public string CampusDns { get; set; } = string.Empty;
        public string CnDns { get; set; } = string.Empty;
        public string RemoteDns { get; set; } = string.Empty;
        public string ProxyBootstrapDns { get; set; } = string.Empty;
        public string CaptivePortalUrl { get; set; } = string.Empty;
        public List<string> Warnings { get; set; } = [];
        public DualNicSnapshot Snapshot { get; set; } = new();
    }

    public class DualNicSelfTestItem
    {
        public string Name { get; set; } = string.Empty;
        public bool Ok { get; set; }
        public string StatusText => Ok ? "正常" : "异常";
        public long DurationMs { get; set; }
        public string Detail { get; set; } = string.Empty;
    }

    public class DualNicSelfTestReport
    {
        public DateTime CheckedAt { get; set; } = DateTime.Now;
        public string CaptivePortalUrl { get; set; } = string.Empty;
        public int DirectNicProxyLeaks { get; set; }
        public List<DualNicSelfTestItem> Items { get; set; } = [];
    }
}
