using System.Diagnostics;

namespace ServiceLib.Handler
{
    public class DiscoveredAppInfo
    {
        public string Id { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string PrimaryExe { get; set; } = string.Empty;
        public string ExePath { get; set; } = string.Empty;
        public List<string> ProcessNames { get; set; } = [];
        public List<string> ProcessPaths { get; set; } = [];
        public bool IsRunning { get; set; }
        public string WindowTitle { get; set; } = string.Empty;
        public string Mode { get; set; } = DualNicAppRule.ModeSmart;

        public string Subtitle =>
            $"{PrimaryExe}" +
            (ProcessNames.Count > 1 ? $" (+{ProcessNames.Count - 1}个关联进程)" : "") +
            (IsRunning ? " · 运行中" : "");
    }

    /// <summary>
    /// Discovers running desktop applications, resolves friendly display names,
    /// and automatically bundles multi-process helper executables (e.g. WeChatAppEx, steamwebhelper, Cursor node.exe).
    /// </summary>
    public static class DualNicAppDiscovery
    {
        private static readonly HashSet<string> SystemNoiseExes = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "lsass.exe",
            "winlogon.exe", "dwm.exe", "fontdrvhost.exe", "conhost.exe", "sihost.exe", "ctfmon.exe",
            "taskhostw.exe", "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe",
            "shellexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe",
            "systemsettings.exe", "securityhealthsystray.exe", "securityhealthservice.exe",
            "msmpeng.exe", "nissrv.exe", "spoolsv.exe", "audiodg.exe", "wmiprvse.exe",
            "dllhost.exe", "backgroundtaskhost.exe", "smartscreen.exe", "widgets.exe",
            "widgetservice.exe", "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
            "v2rayn.exe", "sing-box.exe", "xray.exe", "explorer.exe", "idle.exe", "system.exe",
            "registry.exe", "memory compression.exe", "werfault.exe", "dashost.exe", "lsaiso.exe"
        };

        // Well-known friendly names & multi-process sibling helpers for student apps
        private static readonly Dictionary<string, (string FriendlyName, string[] SiblingExes)> KnownAppGroups =
            new(StringComparer.OrdinalIgnoreCase)
            {
                ["wechat.exe"] = ("微信 (WeChat)", ["WeChat.exe", "Weixin.exe", "WeChatAppEx.exe", "WeChatPlayer.exe"]),
                ["weixin.exe"] = ("微信 (Weixin)", ["Weixin.exe", "WeChat.exe", "WeChatAppEx.exe"]),
                ["qq.exe"] = ("QQ", ["QQ.exe", "QQScLauncher.exe"]),
                ["cloudmusic.exe"] = ("网易云音乐", ["cloudmusic.exe"]),
                ["qqmusic.exe"] = ("QQ音乐", ["QQMusic.exe"]),
                ["bilibili.exe"] = ("哔哩哔哩", ["bilibili.exe"]),
                ["thunder.exe"] = ("迅雷", ["Thunder.exe", "DownloadSDKServer.exe"]),
                ["baidunetdisk.exe"] = ("百度网盘", ["BaiduNetdisk.exe", "BaiduNetdiskHost.exe"]),
                ["steam.exe"] = ("Steam", ["steam.exe", "steamwebhelper.exe"]),
                ["telegram.exe"] = ("Telegram", ["Telegram.exe"]),
                ["discord.exe"] = ("Discord", ["Discord.exe"]),
                ["cursor.exe"] = ("Cursor", ["Cursor.exe"]),
                ["code.exe"] = ("VS Code", ["Code.exe"]),
                ["antigravity.exe"] = ("Antigravity", ["Antigravity.exe"]),
                ["chrome.exe"] = ("Google Chrome 浏览器", ["chrome.exe"]),
                ["msedge.exe"] = ("Microsoft Edge 浏览器", ["msedge.exe"]),
                ["firefox.exe"] = ("Firefox 火狐浏览器", ["firefox.exe"]),
                ["clash-verge.exe"] = ("Clash Verge", ["clash-verge.exe"]),
                ["spotify.exe"] = ("Spotify", ["Spotify.exe"]),
                ["obsidian.exe"] = ("Obsidian", ["Obsidian.exe"]),
                ["notion.exe"] = ("Notion", ["Notion.exe"]),
                ["feishu.exe"] = ("飞书", ["Feishu.exe"]),
                ["dingtalk.exe"] = ("钉钉", ["DingTalk.exe"]),
                ["wps.exe"] = ("WPS Office", ["wps.exe", "wpp.exe", "et.exe"])
            };

        public static List<DiscoveredAppInfo> DiscoverMergedApps(DualNicItem cfg)
        {
            var map = new Dictionary<string, DiscoveredAppInfo>(StringComparer.OrdinalIgnoreCase);

            // 1. Seed from existing saved appRules first so configured apps are always visible
            foreach (var r in cfg.appRules)
            {
                if (string.IsNullOrWhiteSpace(r.primaryExe)) continue;
                var id = r.id;
                map[id] = new DiscoveredAppInfo
                {
                    Id = id,
                    DisplayName = r.displayName,
                    PrimaryExe = r.primaryExe,
                    ExePath = r.exePath,
                    ProcessNames = [.. r.processNames],
                    ProcessPaths = [.. r.processPaths],
                    Mode = r.mode,
                    IsRunning = false
                };
            }

            // 2. Scan live running user applications
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        var pname = p.ProcessName;
                        if (string.IsNullOrWhiteSpace(pname)) continue;
                        var exeName = pname.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? pname : pname + ".exe";
                        if (SystemNoiseExes.Contains(exeName)) continue;

                        string exePath = string.Empty;
                        try { exePath = p.MainModule?.FileName ?? string.Empty; } catch { }

                        string title = string.Empty;
                        try { title = p.MainWindowTitle?.Trim() ?? string.Empty; } catch { }

                        // Skip background OS services with no window unless known or already configured
                        var id = exeName.ToLowerInvariant();
                        var isKnown = KnownAppGroups.ContainsKey(id);
                        var isConfigured = map.ContainsKey(id);
                        if (!isConfigured && !isKnown && string.IsNullOrEmpty(title))
                        {
                            continue;
                        }

                        if (!map.TryGetValue(id, out var info))
                        {
                            var friendly = ResolveFriendlyName(exeName, exePath, title);
                            info = new DiscoveredAppInfo
                            {
                                Id = id,
                                DisplayName = friendly,
                                PrimaryExe = exeName,
                                ExePath = exePath,
                                ProcessNames = [exeName],
                                ProcessPaths = string.IsNullOrEmpty(exePath) ? [] : [exePath],
                                Mode = DualNicAppRule.ModeSmart
                            };
                            EnrichSiblingHelpers(info);
                            map[id] = info;
                        }
                        else
                        {
                            if (string.IsNullOrEmpty(info.ExePath) && !string.IsNullOrEmpty(exePath))
                            {
                                info.ExePath = exePath;
                                EnrichSiblingHelpers(info);
                            }
                        }

                        info.IsRunning = true;
                        if (!string.IsNullOrEmpty(title) && string.IsNullOrEmpty(info.WindowTitle))
                        {
                            info.WindowTitle = title;
                        }
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch { }

            return map.Values
                .OrderByDescending(a => a.Mode != DualNicAppRule.ModeSmart)
                .ThenByDescending(a => a.IsRunning)
                .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        public static DiscoveredAppInfo CreateFromExeFile(string exePath, string mode = DualNicAppRule.ModeSmart)
        {
            var exeName = Path.GetFileName(exePath);
            var info = new DiscoveredAppInfo
            {
                Id = exeName.ToLowerInvariant(),
                DisplayName = ResolveFriendlyName(exeName, exePath, string.Empty),
                PrimaryExe = exeName,
                ExePath = exePath,
                ProcessNames = [exeName],
                ProcessPaths = [exePath],
                Mode = mode,
                IsRunning = false
            };
            EnrichSiblingHelpers(info);
            return info;
        }

        public static void EnrichSiblingHelpers(DiscoveredAppInfo info)
        {
            if (KnownAppGroups.TryGetValue(info.Id, out var grp))
            {
                if (string.IsNullOrWhiteSpace(info.DisplayName) ||
                    info.DisplayName.Equals(Path.GetFileNameWithoutExtension(info.PrimaryExe), StringComparison.OrdinalIgnoreCase))
                {
                    info.DisplayName = grp.FriendlyName;
                }
                foreach (var sib in grp.SiblingExes)
                {
                    if (!info.ProcessNames.Contains(sib, StringComparer.OrdinalIgnoreCase))
                    {
                        info.ProcessNames.Add(sib);
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(info.ExePath) || !File.Exists(info.ExePath))
            {
                return;
            }

            if (!info.ProcessPaths.Contains(info.ExePath, StringComparer.OrdinalIgnoreCase))
            {
                info.ProcessPaths.Add(info.ExePath);
            }

            try
            {
                var dir = Path.GetDirectoryName(info.ExePath);
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;

                // Automatically add sibling helper executables inside the SAME install directory by exact Win32 path
                // (e.g. Cursor/VSCode's bundled node/helper or Steam's steamwebhelper, never affecting global node.exe!)
                string[] scopedHelpers = ["steamwebhelper.exe", "WeChatAppEx.exe", "WeChatPlayer.exe"];
                foreach (var helper in scopedHelpers)
                {
                    var cand = Path.Combine(dir, helper);
                    if (File.Exists(cand) && !info.ProcessPaths.Contains(cand, StringComparer.OrdinalIgnoreCase))
                    {
                        info.ProcessPaths.Add(cand);
                    }
                }

                // For Electron IDEs (Cursor / VS Code / Antigravity), add bundled helper binaries inside resources/app
                if (info.Id is "cursor.exe" or "code.exe" or "antigravity.exe")
                {
                    var resourcesDir = Path.Combine(dir, "resources", "app");
                    if (Directory.Exists(resourcesDir))
                    {
                        foreach (var subExe in Directory.EnumerateFiles(resourcesDir, "*.exe", SearchOption.AllDirectories).Take(12))
                        {
                            if (!info.ProcessPaths.Contains(subExe, StringComparer.OrdinalIgnoreCase))
                            {
                                info.ProcessPaths.Add(subExe);
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private static string ResolveFriendlyName(string exeName, string exePath, string windowTitle)
        {
            var key = exeName.ToLowerInvariant();
            if (KnownAppGroups.TryGetValue(key, out var grp))
            {
                return grp.FriendlyName;
            }

            if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
            {
                try
                {
                    var fvi = FileVersionInfo.GetVersionInfo(exePath);
                    var desc = fvi.FileDescription?.Trim();
                    var prod = fvi.ProductName?.Trim();
                    if (!string.IsNullOrWhiteSpace(desc) && desc.Length <= 40) return desc;
                    if (!string.IsNullOrWhiteSpace(prod) && prod.Length <= 40) return prod;
                }
                catch { }
            }

            if (!string.IsNullOrWhiteSpace(windowTitle) && windowTitle.Length <= 32)
            {
                return windowTitle;
            }
            return Path.GetFileNameWithoutExtension(exeName);
        }
    }
}
