# v2rayN Dual-NIC Edition V2（双出口智能分流 + 可视化应用分流 + 校园网防泄漏版）

基于开源项目 [2dust/v2rayN](https://github.com/2dust/v2rayN) (`v6.58`, GPL-3.0) 二次开发，专为 **Windows 多网卡校园网场景**与**非技术同学**打造：

- **打破“有线=校园网、Wi-Fi=代理”的固定假设**：采用「国内 / 校园网出口」+「海外 / 代理出口」**角色化双出口模型**，自由适配：
  - 有线校园网 + 手机 Wi-Fi 热点
  - **校园网 Wi-Fi + 手机 USB 共享热点（Android RNDIS / USB NCM / iPhone Apple Mobile Device Ethernet）**
  - 双 Wi-Fi（内置 Wi-Fi 连校园网 + USB 无线网卡连热点）
  - 双有线（主板网口 + USB 网卡/USB 共享）
- **小白友好的可视化应用分流 GUI**：直接集成在 `v2rayN` 顶部工具栏「双网卡分流」与底部实时状态栏中，带真实软件图标、中文友好名、一键搜索与 3 选 1 按钮（`智能分流` / `强制走海外` / `仅走国内/校园`），高级网络参数默认折叠隐藏。

---

## 核心特性

1. **角色化多网卡引擎 + USB 共享识别 + 防误选隔离**
   - 通过 Win32 `GetIfEntry2` + `wlanapi.dll` 自动识别物理有线、物理 Wi-Fi（实时显示已连 **Wi-Fi SSID 名称**，如 `[Wi-Fi · iPhone]`）以及**手机 USB 共享网卡**（`[手机 USB 共享]`），严格过滤 Sangfor aTrust、VMware、Hyper-V、sing-box TUN、Wintun、WireGuard、蓝牙 PAN 等虚拟适配器。
   - 支持一键互换两个出口角色；强制校验互斥（两出口绝不能相同）；已锁定的出口断开后绝不盲目拿另一张网卡顶替。
2. **校园网防泄漏多层保护 (`strictCampusZeroLeak`)**
   - **Wi-Fi 热点 SSID 防漏锁**：当代理出口为 Wi-Fi 时，可一键「锁定当前热点」并配置校园网禁止 SSID 列表；一旦电脑漫游切回校园网 Wi-Fi 或无法读取 SSID，立即暂停代理并提醒。
   - **代理出口断开强阻断**：代理出口断开时，海外代理自动变为 `block`、海外 DNS 返回 `REFUSED`；同时禁用原生 TCPing，测速/订阅更新/启动连通性检查均禁止直连回退。
   - **跃点防漏保护 (`Metric Guard`)**：双出口在线时在内存中（`store=active`，退出/重启自动还原）令代理出口跃点优先，降低核心重载切换窗口的泄漏风险。
   - **IPv6 TUN 接管 + `ipv4_only` DNS + Hysteria2 域名防环路**：杜绝手机热点 IPv6 绕过 TUN，并保证代理节点域名仅经代理出口解析。
3. **可视化应用分流（含多进程自动聚合）**
   - 异步读取真实应用图标与中文友好名称，自动关联多进程软件常见子进程（如微信 `WeChatAppEx.exe`、Steam `steamwebhelper.exe`、Cursor/VS Code 目录内工具进程）。
   - 严格防泄漏开启时，「仅走国内/校园」底层自动生成 `sing-box` 逻辑 `AND` 规则（`应用匹配 AND 批准的国内/校园目的地`），该应用内置的海外外链/遥测自动拦截，不会漏进校园网。
4. **一键解决 Edge 打不开校园网认证页**
   - 内置「校园网认证检测」按钮，以明文 HTTP 绕过 HSTS 探测网关 302 跳转并直接打开纯 IP 认证页。

> **安全边界说明**：本工具在应用层、`sing-box` 路由/DNS 层和 Windows 活动跃点层做了全面防泄漏保护，但纯用户态监听网卡/SSID 切换与核心重载之间仍存在极短瞬态窗口；在强审计校园网环境下，建议始终保持 TUN 开启、锁定代理热点 SSID，并在代理网卡上关闭校园网 Wi-Fi 的「自动连接」。

---

## 小白 3 步上手

1. 以管理员身份运行 `v2rayN.exe`，打开主界面底部的 **「启用 Tun」** 开关。
2. 点击顶部工具栏 **「双网卡分流」**，确认左右两张卡片分别对应你的 **「国内 / 校园网出口」** 和 **「海外 / 代理出口」**（若代理口是 Wi-Fi，建议点一下 **「锁定当前热点」**）。
3. 在中间应用列表里按需勾选软件走向，点击 **「保存并生效」**；如校园网尚未认证点「校园网认证检测」，最后点 **「一键体检」** 看到全绿即可。

---

## 编译命令

```powershell
dotnet publish v2rayN\v2rayN\v2rayN.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish
```

> 给未安装 `.NET 8 Desktop Runtime` 的小白打包绿色自包含版时，把 `--self-contained false` 改为 `--self-contained true` 即可。

## 开源协议与致谢

本项目基于 [2dust/v2rayN](https://github.com/2dust/v2rayN) 二次开发，遵循原项目 **GPL-3.0** 开源协议。请遵守所在网络环境与相关法律法规。
