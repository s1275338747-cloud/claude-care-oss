---
name: claude-care-oss
description: Claude Desktop 本地网络隔离、环境体检、配置修复回滚与 10 秒断线防泄漏验收工具（基于 Python 3.9+ 标准库与外部 sing-box）。适用于审计、调试、优化或引导用户执行本机桌面隔离与验证；不用于自动修改当前代理/系统网络或宣称未实测平台通过。
metadata:
  version: "2.0.0-rc3.1"
---

# 万象格 Claude Care OSS

针对 Claude Desktop 的极简开源本地隔离与诊断技能包（Python 3.9+ 零重型第三方依赖 + 外部 `sing-box`）。

## 安全红线（Agent 执行必守）

1. **禁止在 AI 会话中改动宿主机实时网络**：严禁代理进程擅自修改系统路由表、创建/销毁 TUN 网卡、更改系统 DNS 或启停用户的 VPN（避免断网失联及越权变更）。AI 仅负责代码修改、离线单元测试、`sing-box check` 语法校验、日志只读排查与脚本静态检查；需要管理员权限的启动/验收/恢复必须由用户在图形工作台或终端亲自触发认证。
2. **禁止泄露个人环境与节点敏感信息**：仓库与公开文档中严禁硬编码或回显真实服务器 IP、节点凭证、`nodes.json`、`logs/`、`backups/` 及本机绝对用户路径。
3. **禁止跨层外推验收结论**：单元测试通过、`sing-box check` 通过、macOS 实机验收 PASS 均不能外推为 Windows 真机通过或永久防封；缺少实测证据的项目保持 `pending`/`unknown` 或明确标注待实机验证。

## 正式入口与目录

- 图形工作台（macOS）：`macos/0-体检与一键优化.command`（主按钮「一键启动保护」/「修复并启动保护」，通过后维持隔离直至退出 Claude 或点击「停止保护」。只测试时使用高级选项「仅验收并恢复」，通过 `macos/_stage.sh` 在受 TCC 保护目录按受控目录与文件校验同步至 `~/Library/Application Support/ClaudeCareOSS/<VERSION>`）、`1-start-isolated.command`、`2-verify-killswitch.command`、`3-stop-restore.command`；或同级分发入口 `Claude-一键验收.command`。
- 纯净打包工具：`scripts/package_release.py`（自动排除 `logs/`、`backups/`、`bin/`、`nodes.json` 等个人文件并保留 macOS 启动脚本执行位）。
- 图形工作台（Windows）：`windows/0-check-and-optimize.bat`、`1-start-isolated.bat`、`2-verify-killswitch.bat`、`3-stop-restore.bat`。
- 命令行：
  - `python3 core/runner.py dashboard --view overview`
  - `python3 core/runner.py check --save`
  - `python3 core/runner.py setup --inspect`
  - `python3 core/runner.py vpn-check --save`
  - `python3 core/runner.py prepare --dry-run`
  - `python3 core/runner.py optimize --dry-run` / `rollback`

## 核心机制与关键文件

- [接入适配器](core/network_adapters.py)、[系统识别](core/net_platform.py) 和 [应用代理实验引擎](core/vpn_engine.py) 负责连接识别与实验方案校验。图形入口使用兼容 TUN。应用专属代理未通过实机验收，不能用旧版收据、端口应答或配置检查推定当前防护生效。
- 打开运行总览会自动识别。选择「仅使用这条隧道」后会再次核对接口身份，失效后需要重新选择或取消指定。

- [core/config_builder.py](core/config_builder.py)：生成标准节点模式（`build`）、macOS 复用现有 VPN 模式（`build_vpn`，支持 `lo0` 拒绝 IPv6 与经双查询证实无 IPv6 出口的纯 IPv4 布局）和 Windows 复用现有 VPN 模式（`build_windows_vpn`）的 `sing-box` 配置；覆盖全进程树规则、置顶 `hijack-dns` 与 `killswitch_test` 模式切换。
- [core/runtime.py](core/runtime.py)：外部 `sing-box` 发现、本地节点发现、macOS 隧道身份核对与认证环回桥接、macOS 原生管理员通道、Windows 活动全隧道 VPN（含内置 RAS、虚拟 TAP/Wintun 驱动识别、Loopback `2000::/4`/`3000::/4` 禁行路由准入、显式白名单 TCP 进程归属与按适配器/物理网关路径绑定的最多 8 条公网 `/32` 服务器确认）只读快照与出口核验。
- [core/env_check.py](core/env_check.py)：公网出口/地理风险画像、系统 DNS 路径检查、macOS PKTAP（`WireCapture`/`VPNWireCapture`）及 `mDNSResponder` DoH 实时与归档取证（含 TUN 生命周期回溯窗）。
- [core/mac_region.py](core/mac_region.py) 仅在 Mac 总览勾选后随本轮保护临时切换时区、地区和输入法。普通预检只读。
- [core/optimizer.py](core/optimizer.py)：默认只对 `claude_desktop_config.json` 执行逐字节保留修改、`NODE_TLS_REJECT_UNAUTHORIZED=0` 修复、原子备份及 SHA-256 回滚。
- [core/runner.py](core/runner.py)：CLI、macOS/Windows 隔离监督器、10 秒断线验收与内嵌本机回环 Web 控制台（`DASHBOARD_HTML`，精简为 5 个无重合导航页：`overview`/`ip`/`claude`/`history`/`settings`）。

## 离线验证标准

在仓库根目录执行以下离线校验（不改动系统网络）：

1. 全量单元测试：`python3 -m unittest discover tests -v`
2. macOS 启动脚本语法检查：`for f in macos/*.command; do bash -n "$f"; done`
3. 若本机或 `bin/` 下已安装 `sing-box`，验证 `normal`、`killswitch_test` 与 VPN 叠加配置的 `sing-box check`。
4. 修改核心或 macOS 启动器后，同步核对本机 `~/Library/Application Support/ClaudeCareOSS/<VERSION>/` 是否与开发源码一致，确保 `Claude-一键验收.command` 加载新版。
