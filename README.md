# Claude Care OSS

Claude Care OSS 是 Claude Desktop 的本地网络诊断与隔离工具。图形工作台可以检查出口与 DNS、预览和回滚配置优化，并通过真实 Claude 请求验证断线保护。Python 3.9+ 标准库负责诊断和进程管理，独立安装的 sing-box 负责 TUN 和网络分流。

## macOS 与 Windows 本机读取与优化（1.0.1-rc4.8 测试版）

保持自己的 VPN 或代理客户端在线，解压本测试版。Mac 双击 `macos/0-体检与一键优化.command`（若位于「下载 / 文稿 / 桌面」目录，会自动同步纯净副本到 `~/Library/Application Support/ClaudeCareOSS/<版本>` 以避开 macOS 隐私目录拦截），Windows 双击 `windows/0-check-and-optimize.bat`。左侧导航精简为 5 个无重合页面（`运行总览`、`网络与检测`、`配置与隔离`、`历史报告`、`系统设置`）。「运行总览」会自动读取本机配置。Mac 上如无配置要改，直接点「一键检测并优化」（发现配置冲突时显示为「一键检测并修复优化」）。工作台自动完成配置校验、公网/DNS 与 VPN 体检、一次授权启动、10 秒断线防泄漏验证与自动恢复，并展示阶段进度及最终结果。

Mac 上若 Claude 已打开，请先保存并按 ⌘Q 退出，工作台会继续。测试启动信号超时时，工作台自动取消过期启动并进入恢复流程。10 秒采样结束后，总览先显示正在核对证据，取得本轮结果即显示防泄漏 PASS 或 FAIL。网络恢复单独显示；如果另一会话打开了 Claude，工作台保留该会话，等它退出再核对网络。阶段结果与最终结果写入同一份本地报告。

首次预览使用普通用户权限读取系统选路，只尝试本机配置已声明的回环代理端口。Mac 对两个不同地址段的 IPv4 目标查询内核路由表，并核对选中的隧道是否活动。这个步骤无需公网探针、节点账号或 VPN 配置文件。已有本版本的 VPN 预检记录时，页面显示上次通过时间；每次实际复用 VPN 启动前都会重新预检。

现有代理和绕过设置会列在保留项中。若发现 Claude 配置显式关闭 TLS 证书校验，可核对字段后点一次「授权并执行本次方案」。工具在本机备份、修复并读回核验；无差异时无需授权。已有 VPN 即使没有代理端口，也可以完成这部分。

工作台分别显示连接识别、配置优化、隔离会话和断线验收结果。Windows 通用版可通过已验证的代理节点启动隔离，也可复用系统自带 VPN 或第三方全隧道 VPN（如 OpenVPN / WireGuard / Mullvad 等；尚待 Windows 真机实机验收）。只有无法确认外层传输或分流布局的场景，页面会显示已知信息以及未验证的部分。

### 下载双端通用预发布包（1.0.1-rc4.8）

| 选择系统 | 压缩包 | 解压后双击 |
| --- | --- | --- |
| **macOS 通用版**（保留脚本执行权限 + 下载目录自动落盘 + 双栈/纯 IPv4 VPN 兼容） | **[claude-care-oss-v1.0.1-rc4.8-macos.zip](https://github.com/s1275338747-cloud/claude-care-oss/releases/download/v1.0.1-rc4.8/claude-care-oss-v1.0.1-rc4.8-macos.zip)** | `macos/0-体检与一键优化.command` |
| **Windows 通用版**（支持代理节点 + 通用全隧道 VPN 确认 + OpenVPN Connect IPv6 环回禁行兼容） | **[claude-care-oss-v1.0.1-rc4.8-windows.zip](https://github.com/s1275338747-cloud/claude-care-oss/releases/download/v1.0.1-rc4.8/claude-care-oss-v1.0.1-rc4.8-windows.zip)** | `windows/0-check-and-optimize.bat` |

## 下载 V1.0 源码

| 选择系统 | 解压后双击 |
| --- | --- |
| **[下载 macOS 源码 ZIP](https://github.com/s1275338747-cloud/claude-care-oss/releases/download/v1.0/claude-care-oss-v1.0.zip)** | `macos/0-体检与一键优化.command` |
| **[下载 Windows 源码 ZIP](https://github.com/s1275338747-cloud/claude-care-oss/archive/refs/tags/v1.0.zip)** | `windows/0-check-and-optimize.bat` |

两个 ZIP 都包含同一版本的完整源码和两个平台的启动脚本。macOS 链接提供保留脚本执行权限的发布包，Windows 链接直接下载 GitHub 的 `v1.0` 标签源码。首次运行请先按[准备](#准备)安装 Python 和 sing-box。Windows 桌面隔离目前为实验性支持。

## V1.0 实机验收

2026 年 12 月 5 日，一台 Mac 在**复用已连接 IPv4 全隧道 VPN** 的模式下，使用发布候选版 RC5.6 的「一键验收并恢复」完成整轮实测。**防泄漏 PASS，停止恢复 PASS。** V1.0（`1.0.0`）沿用此次实测的分流配置和验收逻辑。

| 检查项 | 本轮结果 |
|---|---|
| Claude 断线保护 | 10 秒窗口内拒绝 28 次 Claude 请求。已采样报文中，Claude 直连和明文 UDP 53 计数均为 0。 |
| 三路抓包 | VPN 使用的物理网卡捕获 1,231 个包，原 VPN 隧道捕获 1 个，其余物理网卡捕获 0 个。三路均取得最终计数，丢包均为 0。 |
| 系统 DNS | 实时日志和系统归档各自确认，同一条原生查询的 HTTPS 连接经过项目 TUN。另一条独立 UDP 53 查询命中劫持规则并收到应答。 |
| 停止恢复 | 工作台正常关闭了本轮启动的 Claude。项目 TUN 已移除，默认路由和 DNS 与启动前快照一致，原 VPN 的恢复核对通过。 |

本次结果覆盖上述网络布局、接口和采样窗口。标准节点模式已做配置校验和回归测试。Windows 的桌面隔离仍属实验性支持，尚待 Windows 实机验收。可在自己的 Mac 上按下方步骤生成独立报告。

## 开源底座怎样接入

主上游是 **SagerNet/sing-box**。本项目核对的源码基线为 `v1.12.12`（`54ed58499d70`），包括该提交指向的 Apple 和 Android 子模块。独立发布目录保留 Python 启动器，通过外部 CLI 复用上游的 TUN、进程匹配、出站和 DNS 劫持。配置生成后先调用 `sing-box check`。用户授权启动后，程序通过限于本机的认证 Clash API 切换模式，再读回验证。上游检查命令能验证配置是否可构建；应用实际命中哪条规则，以及 macOS 的加密 DNS 用哪张网卡，另由本机采样确认。[固定版本源码](https://github.com/SagerNet/sing-box/tree/54ed58499d7063136ed52dabf87d179d252425d0) · [配置检查实现](https://github.com/SagerNet/sing-box/blob/54ed58499d7063136ed52dabf87d179d252425d0/cmd/sing-box/cmd_check.go) · [模式切换实现](https://github.com/SagerNet/sing-box/blob/54ed58499d7063136ed52dabf87d179d252425d0/experimental/clashapi/configs.go)

## 准备

| 环境 | 所需软件 |
|---|---|
| macOS · Apple Silicon / Intel | Python 3.9+、`/Applications/Claude.app`、系统 tcpdump。用 `brew install sing-box` 安装网络核心。 |
| Windows · x64 / arm64（实验性） | 64 位 Python 3.9+、开始菜单中可启动的 Claude、Windows 自带的网络管理及事件采集组件。用 `winget install SagerNet.sing-box` 安装网络核心。 |

在普通桌面账户下解压或克隆到自己可写的本地目录。在 macOS 上建议把整个项目目录放在个人资源库的 Application Support 下，例如 `~/Library/Application Support/ClaudeCareOSS/1.0.0/`。Finder 的「前往文件夹」可以打开这个位置。macOS 隐私保护可能阻止已取得管理员授权的进程从「文稿」读取代码。准备好系统认证，供启动 TUN 和抓包使用。运行时依次查找项目 `bin/`、系统 PATH、适用平台的固定安装位置。手动安装时，只将可信的官方 CLI 放到 `bin/`。所选版本需要提供 Clash API。Python 只调用标准库，解释器、驱动和网络核心均独立安装。[Python 下载](https://www.python.org/downloads/) · [sing-box 安装](https://sing-box.sagernet.org/installation/package-manager/) · [上游发行版](https://github.com/SagerNet/sing-box/releases)

**首次使用可在「配置与隔离」选择连接或启动隔离。** 程序读取系统手动代理、sing-box 本地配置、macOS 上的 SFM 配置，以及 Clash/Mihomo 声明的本地监听端口。只有一个候选时会自动测试，有多个时可按来源选择。关闭的本地端口会被跳过。程序通过所选代理向 ipify 发起 HTTPS 请求，显示本次出口。在「自动读取或导入节点」中确认保存后，所选节点会写入本机的 `nodes.json`，其中可能含代理用户名、密码或 UUID。下次启动时会复测该连接。使用本地监听端口时，需要让提供该端口的客户端保持运行。

已有本地导出时，图形页面的连接选择提示可选 **F** 打开文件选择器，或复制单节点链接后选 **L**。程序仅在选择 L 后读取剪贴板。发现阶段只查询本机设置和本地端口。验证阶段如需认证，由所选代理接收连接所需的认证信息；公网 IP 查询服务只接收 HTTPS 查询。若本机仅有 `.ovpn`，程序能识别这是 VPN 隧道配置，其中的信息无法生成这五种协议的独立代理。macOS 上如果该 VPN 已连接、也未发现兼容代理，入口 1 的授权范围包括识别并预检本次可复用的活动隧道。进阶用户也可参照 `nodes.example.json` 手动配置。

## 双击打开图形控制台

**Windows 首次启动。** 体检可以在没有 `nodes.json` 时完成，此时工作台使用示例文件检查配置语法。要启动隔离，可在「配置与隔离」检测并验证可用代理（HTTP/SOCKS5 或五种节点协议）；若本机未配置代理但已连接可识别的 IPv4 全隧道 VPN，也可直接复用该活动 VPN 启动桌面隔离（`1.0.1-rc4.7` 起进一步兼容 OpenVPN Connect 等在系统 Loopback 安装 `2000::/4` / `3000::/4` 禁行路由的通用第三方全隧道 VPN，收紧 TCP 进程归属并在启动前核对/确认物理网关保留的公网 `/32` 服务器例外（最多 8 条）及具体阻断原因；尚待 Windows 真机复测验收）。找到可用连接或全隧道 VPN 后，保存工作，从系统托盘完全退出 Claude，再点「启动桌面隔离」并按 UAC 提示授权。工作台会在 TUN 就绪后重新打开 Claude。看到 `READY — Windows TUN 在线，normal` 说明本轮已启动，防泄漏结果仍需执行「10 秒断线验收」。

在 macOS 打开 `macos/0-体检与一键优化.command`，在 Windows 打开 `windows/0-check-and-optimize.bat`。编号入口会共用当前分发目录下的同一个本机控制台。页面只在回环接口监听。首次打开会在本机自动预览配置差异。桌面图标也可指向任意编号入口。工作台使用「Claude Care OSS」文字标识，页面和样式随源码分发。

**macOS 一键验收**

1. 保存当前工作并退出 Claude。保持原 VPN 在线，双击入口 0 打开「运行总览」。
2. 在总览首屏核对本轮操作。直接点「一键检测并优化」（如有配置差异则会显示为「一键检测并修复优化」，请先核对列出的文件与字段），按 macOS 提示完成一次系统认证。工作台会串联执行体检、隔离建网并打开测试用的 Claude。
3. 留在总览查看进度。工作台会自动采样、退出本轮打开的 Claude 并恢复网络。分别查看本轮的防泄漏与恢复结果。

如果程序发现多个可用连接，需要先选定一个。若 Claude 弹出保存提示或暂时拒绝退出，请按提示处理，工作台会继续恢复。

macOS 也可在手动控制面板保留长期隔离会话，Windows 目前使用手动入口。下表列出各编号所定位的页面。

| 入口 | 在页面做什么 |
|---|---|
| **0　运行总览** | 自动预览配置。Mac 可在同一页点「一键检测并优化」完成体检、配置修复、10 秒验收与恢复并查看实时阶段进度；下方「仅检测出口（不启隔离）」仅做只读公网出口与 DNS 体检。 |
| **1　桌面隔离** | 在「配置与隔离」查看作用范围，点一次授权启动。macOS 会验证连接，若 Claude 正在运行，会等你保存工作并按 ⌘Q 退出。随后在系统授权框完成本次会话的管理员认证。 |
| **2　10 秒验收** | 在同一工作台点「10 秒断线验收」。看到采样开始后，在 Claude 重载在线页面，查看真实拒绝、物理口与 DNS 证据。通过后再重载一次，确认正常模式恢复。 |
| **3　停止恢复** | 完全退出 Claude，点一次「停止与恢复」。查看默认路由、DNS、项目 TUN 的恢复结论。桌面运行收据与体检报告可在历史报告中重新查看。 |

系统弹窗负责管理员认证，工作台不保存管理员密码。同一工作台通过启动时建立的会话处理后续验收和停止。配置优化使用当前账户的文件权限。合并操作先备份并验证配置，再启动隔离。如果后来取消系统认证，已完成的修复可在「配置与隔离 → 配置详情与备份」按当次备份回滚。配置写入绑定页面上当次确认的方案，文件或备份发生变化就需要重新预览。可以在同一页面完成全部步骤；编号 1–3 也能直接定位对应操作。独立的 CLI 命令和显式 `--dry-run` 参数供脚本和自动化使用。

关闭浏览器标签后，双击入口 3 可返回仍在运行的工作台。若 macOS 工作台后台意外退出而隔离仍在运行，请先保存并用 ⌘Q 退出 Claude，然后在发行目录中执行 `sudo python3 -I -B core/runner.py stop`，在系统终端认证并核对恢复结果。该工作台持有的会话授权在后台退出时失效。

## macOS 复用已连接 VPN（实验）

在「配置与隔离」点击现有 VPN 预检，可用普通账户核对绑定隧道的 HTTPS 出口、普通 IPv4 出口、外层传输及两种模式的配置。程序会关闭这次预检的临时本机代理并保存结果。正式使用时保持原 VPN 在线，启动按钮会先说明复用范围。点击授权后，程序自动验证符合条件的现有隧道。临时端口和认证数据通过本地匿名管道交接，无须填写节点。一键验收会自动进入拒绝窗口并停止恢复；手动面板可分别执行。

启动流程先完成普通账户预检。一次系统认证后，工作台复用同一临时代理、既有 VPN 和目标 HTTPS 服务，依次核对普通账户、管理员辅助进程、普通账户的出口与基线。每次探针最多 15 秒，三次交接共用 50 秒准入时限。工作台记录探针进程、本地连接、CONNECT、TLS、出口响应，以及代理端的认证、加密解析和绑定接口拨号。记录只含阶段、分类结果和耗时。

首次对照失败即阻止建立项目 TUN。部分超时或连接重置容许普通用户补测，以区分两种运行身份的现象。补测成功仍保留首次失败。证书错误、VPN 身份丢失或出口不符时直接结束启动。页面把本轮收据与历史报告分开展示。云端目标查询、十秒拒绝窗口和停止恢复各有独立结果。

- **准入条件。** 支持能够核实内外层归属的 IPv4 全隧道布局（两条 IPv4 /1 路由、外层服务器有物理主机路由，公网 IPv6 已受 `lo0` 拒绝路由约束或已核实本机无活跃 IPv6 默认及公网路由）。程序按实况选择新 TUN 的地址，并核对路由冲突。分流 VPN、多外层路径或无法归属的套接字会导致预检停止。
- **两个隧道怎样共存。** 实验模式把保留地址段 `0.0.0.0/8` 留给系统，以便 macOS 为绑定原 VPN 的连接查找路由。其余 IPv4 使用比原 VPN 两条 /1 更具体的前缀。启动前和接管后都检查原 VPN 的两条 /1、零地址以及这两半各一个未缓存公网目标的接口选路。随后对照普通连接和绑定原 VPN 的代理连接实际取得的 HTTPS 出口。[Darwin 作用域路由查找](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/net/route.c) · [sing-tun 的 Darwin 路由前缀](https://github.com/SagerNet/sing-tun/blob/v0.7.3/tun_rules.go#L103-L140)
- **受保护范围。** Claude 进入项目 TUN 的公网 IPv4/TCP 交给临时代理。代理绑定原隧道的接口索引及 IPv4 源地址，并核对接口名称和世代。进入该 TUN 的 Claude UDP 和公网 IPv6 会被拒绝。DNS 劫持与代理域名解析使用经过绑定隧道的 DoH。被劫持的共享查询同样使用该解析服务，企业内网或分域 DNS 可能受影响。
- **物理路由例外。** 系统中更具体的本地网段路由及 VPN 外层服务器主机路由继续生效。直接访问这些目的地、其他进程代发、显式绑定物理网卡的流量可能绕过项目 TUN。
- **故障行为。** 原隧道身份变化会关闭旧代理连接，旧实例不自动改用另一张网卡。原 VPN 真正中断时，其他经项目 TUN 转发的连接和共享 DNS 也可能暂停。请完全退出 Claude，再双击 3 撤销本项目的隔离。程序不会替你重连原 VPN。若 sing-box 自身崩溃、项目 TUN 消失，操作系统可能恢复日常选路。
- **怎样判定。** 10 秒验收需要真实 Claude 拒绝、物理口及原隧道的正向对照、普通 IPv4 出口一致和 DNS 探针证据。PASS 的范围是这次采样的接口、端口及时间窗口。原 VPN 实际断开与重连、组件崩溃、所有目标的防泄露仍须分别验证。
- **系统使用加密 DNS 时。** 系统可自行通过 HTTPS 解析域名，sing-box 此时只能转发密文。复用 VPN 模式下，程序从本机系统日志核对这一笔原生查询、HTTPS 应答和实际套接字经过的项目 TUN；普通 HTTPS 出站由本模式绑定在原 VPN 上。普通 DNS 路径则要求同一条 sing-box 连接命中劫持规则并处理本次原生 A 查询。两种情况下都另向一个当前默认解析器发送独立的 UDP 53 查询，核对项目 TUN 路由、查询编号、应答和对应的 sing-box 劫持记录。证据缺失、只有缓存应答，或系统日志无法唯一匹配时，验收返回 FAIL。工具保持原有系统 DNS 设置。

## 体检报告怎么看

「预览优化方案」会在按钮旁显示这次扫描的进度、完成时间、已扫描文件数与发现的冲突数。零冲突时可以直接继续使用，「授权并执行」仅在有差异时可用。

公网地址卡按地址族显示本次样本和采样时间。IPv6 目标路由被系统拒绝、连接超时或没有取得有效应答时，页面显示相应原因。Claude 目标卡读取体检进程通过 HTTPS 访问 `claude.ai/cdn-cgi/trace` 得到的出口与地区，不使用账号或 Cookie。Claude Desktop 连接使用的接口另由本机套接字采样确认。历史记录保留当时采集的内容；新字段需要再做一次体检。

- **范围。** ipify 查询体检进程的公网出口。ipapi.co 按同一 IP 提供 ASN、组织、国家、地区和时区。报告给出采样时间、来源和地址族。检查失败、IP 不匹配或字段不足时保留缺口。Claude 采用节点后的出口需要在实际应用链路另行核对。
- **Claude 此刻使用的接口（macOS）。** 入口 0 同时检查正在运行的 Claude 和 Helper，列出当前能归属到应用的 TCP/UDP 连接数量及接口名。报告只保存这项观察的汇总。如果 Claude 已经退出或当时没有可归属的连接，报告会说明采样状态。看到 `utun` 表示该连接使用了隧道接口；这个快照无法验证 VPN 掉线后的行为。
- **风险。** 命中本地网段表或托管/VPN 组织关键词列为高风险；明确住宅宽带标记支持低风险推断；其余有效地址列为中风险需观察。可自行提供 `data/datacenter-ipv4.txt` 和 `data/vpn-ipv4.txt`，UTF-8 编码，每行一个 IPv4 CIDR，支持空行和 `#` 注释。这两份可选数据不随仓库分发。
- **地区与 DNS。** 系统地区偏好、时区和 IP 国家分别对照。一个国家可能跨多个时区。DNS 体检展示解析器配置和可取得的路由，物理口抓包证据来自第 2 步。使用企业分域 DNS、其他网络扩展或显式代理时，结果与默认网络可能有差异。
- **隐私。** 查询公网画像时，上述服务可看到查询地址。备份保留原始配置的完整字节，包括其中已有的凭证。请使用仅自己可访问的项目目录。公开源码包只提供节点占位模板，排除用户的 `nodes.json`、`logs/`、`backups/`、`bin/` 和运行时配置。分享验收结果时可摘录判定和计数。

## 配置优化与恢复

优化器检查当前用户的 `claude_desktop_config.json`（macOS 应用支持目录、Windows 漫游配置及匹配的商店包路径）和 `~/.claude/settings.json`。本测试版会保留指定层级的代理、绕过字段和 MCP 代理环境变量，仅列出字段名。明确关闭 TLS 校验的 `NODE_TLS_REJECT_UNAUTHORIZED=0` 进入修复预览。授权绑定本次文件及准确差异。

确认绑定当前预览。工具重新扫描并检查版本变化，以 UTC 时间建立 `backups/txn-*/`，保存原始字节与前后 SHA-256，再按文件原子替换并独立读回。跨文件恢复依赖事务清单；中断后重跑 `rollback`。每次回滚最近一个尚未恢复的事务，哈希不符时保留外部改动。重新启动 Claude 后，按自己的日常场景确认配置实际生效。

## 分流、DNS 和防封边界

macOS 按 `^/Applications/Claude\.app/` 匹配应用包内主进程和 Helper。Windows 按 `Claude.exe` 匹配。正常模式将命中流量交给 `claude-node`，没有备用直连节点。macOS 会拒绝无法识别进程路径的流量；Windows 依赖能取得的进程名。包外服务、其他应用代发或显式绑定网卡的流量需单独考虑。

标准节点模式的 TUN 开启 IPv4、IPv6 和入站嗅探。置顶的 DNS 规则及目的端口 53 规则执行 `hijack-dns`；嗅探之后还有一条劫持规则。可归属 Claude 的查询通过节点内的 DoH。引导解析和系统共享解析使用直连加密 DNS；系统代查可能使用本机公网出口。故障测试通过本地认证控制接口在同一 TUN 内切换 `clash_mode`，关闭 Claude 的旧连接，让后续请求命中 `reject`。脚本在退出测试模式时读回 `normal`。[TUN 配置](https://sing-box.sagernet.org/configuration/inbound/tun/) · [规则动作](https://sing-box.sagernet.org/configuration/route/rule_action/) · [控制接口](https://sing-box.sagernet.org/configuration/experimental/clash-api/)

**10 秒采样的判定。** macOS 使用 PKTAP 的普通与有效进程 PID 匹配可执行路径，同时要求观察到正向 TCP 对照和本轮系统 DNS 探针。Windows 使用系统自带的 NetEvent/ETW，在活动物理接口上检查出站帧，并用窗口前后的 TCP 四元组、连接创建时间和进程树核对归属；无法排除 Claude 的 TCP 443 会返回 FAIL。Windows 用 TCP 853 作正向物理口对照。两端均要求窗口中出现真实 Claude TCP 443 拒绝证据；物理口出现明文 UDP 53 会失败。Windows 的受限抓包临时文件在本轮结束后清理。[Windows 物理抓包提供程序](https://learn.microsoft.com/en-us/powershell/module/neteventpacketcapture/add-neteventpacketcaptureprovider?view=windowsserver2025-ps)

固定出口能减少会话期间的意外 IP 切换。它无法清洗脏 IP、解决支付风控、改变账户资格或保证不封号。TUN 消失后系统可以恢复日常路由。一次 PASS 只覆盖本轮窗口、采样的物理接口和端口，不代表整机永久防泄露。

## 命令行

在项目根目录执行；Windows 可将 `python3` 换成 `py -3`。

| 命令 | 作用 |
|---|---|
| `python3 core/runner.py dashboard` | 打开完整本机图形控制台。可选 `--view overview/protection/verify/stop`。 |
| `python3 core/runner.py prepare` | 命令行体检、授权和优化。加 `--dry-run` 可保存体检报告并只读预览差异。 |
| `python3 core/runner.py setup` | 自动发现、选取、验证并保存连接；`--inspect` 仅盘点候选与本机端口，`--ready` 优先复测已保存的连接。 |
| `python3 core/runner.py vpn-check --save` | macOS 普通用户实验预检并保存报告，临时代理结束后即关闭。 |
| `python3 core/runner.py check --save` | 体检及两种模式的语法检查；省略 `--save` 仅打印。 |
| `python3 core/runner.py optimize --dry-run` | 只打印差异；省略 `--dry-run` 可在预览后确认应用。 |
| `python3 core/runner.py rollback` | 恢复最近一个待回滚事务，逐字节校验。 |
| `python3 core/runner.py start`、`verify`、`stop` | 对应入口 1–3；macOS 使用桌面账户经 sudo 认证，Windows 由普通桌面用户发起。 |

## 常见问题与验证状态

**为什么连接测试通过后还要验收？** 节点测试只检查候选能否代理这一次 HTTPS 请求。第三方客户端可能另按自己的规则分流。桌面验收会拒绝 Claude 的真实请求并观察物理网卡，可由一键流程自动完成，也可在手动面板单独执行。

**输完密码出现 `Connection reset by peer` 怎么办？** 启动时遇到短暂的连接重置，程序会重新核对接口和路由，并在有限次数内用新连接复测。出口不符、证书校验失败或确认命中拒绝规则时立即停止。窗口会显示失败阶段及清理结果。启动记录保存在本机 `logs/`，包含就绪时间、退出码和已核实的诊断类别，凭证和原始连接日志不写入记录。

**为什么没有 PASS？** 缓存页面可能完全不联网。手动验收可在采样窗口内重载在线页面；一键验收会在窗口内自行打开 Claude。无法确认物理接口、ETW/PKTAP 证据不足、抓包丢失、目标连接归属不明或系统配置发生变化时，程序会给出失败原因。若恢复模式未确认，请先退出 Claude，再执行第 3 步。

**怎样查看 DNS 验收结果？** 在本机启动记录中查看最近一次 `checks.verify.attempts` 的 `sample`。其中 `dns_seen` 表示原生探针命中了 sing-box 的 DNS 劫持。`dns_path.native_doh_on_tun` 表示系统日志已将该查询的 HTTPS 连接关联到项目 TUN。`udp53_hijack` 和 `udp53_result` 分别记录独立 UDP 53 查询的规则命中和应答。macOS 的一键 VPN 验收会提前监听本机解析器事件。探针的查询、HTTPS 收发与答复都必须位于原十秒窗口。对于复用连接，核查同一活动、同一连接和同一具体套接字在发送前与应答后的接口证据。上下文只采自本轮仍在线的项目 TUN，采集器在内存中限时保存并在收尾时清除。报告的 `native_doh_evidence` 会说明缺少哪一侧接口、是否发现路径变化或日志不完整。报告只保存判定类别，不保存查询内容、地址、进程 ID 或原始日志。停止恢复的结果单独保存在 `checks.stop`。

**看到「抓包证据不足」后，怎样查是哪一项？** macOS 使用的 Apple tcpdump 在收到结束信号时可能多输出一个换行。工作台按采样接口组分别统计报文，与 tcpdump 自报的捕获数逐组对账。在复用 VPN 模式下，本机启动记录会分别列出原 VPN 隧道、VPN 使用的物理网卡及其余被监测物理网卡的采样结果。查看 `checks.verify` 可核对断线验收，查看 `checks.stop` 可核对停止与恢复。有实际报文无法归属、捕获数不符或发现丢包时，验收仍会失败。[Apple tcpdump 结束时的输出](https://github.com/apple-oss-distributions/tcpdump/blob/tcpdump-158/tcpdump/tcpdump.c#L3159-L3177)

**一键结果如何判断？** 本轮报告分别列出真实 Claude 拒绝、独立 UDP 53 劫持、原生 DNS 回调与路径、各路抓包终值和停止恢复。采集器接到同时停止的请求后在后台排空，截止边界发起 normal 切回；恢复条件失效时按本轮安全策略处理。无真实请求或缺少必需证据时，整轮不能通过。回调的「无此记录」是随机测试名的一种有效答复，仍需核对经过的接口。四个编号入口均可回到同一版本工作台，历史报告标明版本。

**如何复核源码包？** 在项目根目录执行 `python3 -m unittest discover tests`。安装外部 sing-box 后，测试会校验五种节点、两种系统规则与两种模式的组合，并用真实 sing-box 在本机环回地址重放 DNS 验收。两个不同查询各自收到预期应答，校验器还须找到同一连接上的劫持记录；换错查询名时校验必须失败。此测试只用动态高端口，无需管理员权限。GitHub Actions 配置为在 macOS、Ubuntu、Windows 上运行测试。

## 许可证

Python 后端采用 MIT 许可。网页布局改编自 Wanxiang Claude Care R30 的 `assets/dashboard.html`，沿用 GPL-3.0-only。改编后的客户端源码位于 `core/runner.py` 的 `DASHBOARD_HTML`。两份完整许可随源码包提供。上游页面 SHA-256 为 `f21328a30733db8aa633033893559394fdb69656ccfd644ec13884328abe036f`。sing-box 是单独安装的外部依赖，适用其上游许可证。[项目许可证](LICENSE)

## 分发文件

```text
claude-care-oss/
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
├── README.md
├── SKILL.md
├── nodes.example.json
├── core/
│   ├── config_builder.py
│   ├── env_check.py
│   ├── optimizer.py
│   ├── runner.py
│   └── runtime.py
├── macos/
│   ├── _stage.sh
│   ├── 0-体检与一键优化.command
│   ├── 1-start-isolated.command
│   ├── 2-verify-killswitch.command
│   └── 3-stop-restore.command
├── scripts/
│   └── package_release.py
├── windows/
│   ├── 0-check-and-optimize.bat
│   ├── 1-start-isolated.bat
│   ├── 2-verify-killswitch.bat
│   └── 3-stop-restore.bat
└── tests/
    ├── test_config_builder.py
    ├── test_env_check.py
    ├── test_optimizer.py
    └── test_runtime.py
```
