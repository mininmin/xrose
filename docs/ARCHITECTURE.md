# Xrose 架构与编译约定

本文档说明 Xrose 的核心分层、`AppModel` 编译约定、双内核能力映射及平台边界。工作区分为三个 crate：`crates/xrose-core`（非 UI 核心与服务）、`crates/xrose-app`（GPUI 界面与托盘）和 `crates/xrose-cli`（无界面工具）。

## 1. 核心分层与 AppModel

直接以单一内核的 JSON 结构建模会导致适配第二个内核时状态与语义泄漏。Xrose 的 [`AppModel`](../crates/xrose-core/src/model/mod.rs) 仅保存与具体内核无关的用户意图：

- `work_mode`：`WorkMode::Direct`（本机直连）、`WorkMode::Proxy`（代理）或 `WorkMode::Mesh`（组网），与分流模板、出站组选择正交。
- `mesh_mode`：系统出口设备、DNS 策略（默认随出口 / 自定义）与本地 LAN 访问意图；与 `MeshProfile.exit_node` 保存的分流出口独立。
- `nodes`：协议、凭据、TLS / 传输参数及代理链跳点（`Protocol::Chain` + `chain_hops`），不含内核字段名。
- `groups`：出站组（`selector` / `urltest` / `fallback` / `loadbalance`）及各组切换策略 `switch_policy`。
- `routing`：自定义规则分组（`rule_groups`）、规则（`rules`，含 `geosite` / `geoip` / `rule_sets` / `process` 等语义匹配器）与规则集定义。
- `dns`：上游服务器（`tag` / `address` / `domains` / `detour`）、Fake-IP、Hosts 与 `final` 策略。
- `inbounds`：mixed / socks / http / TUN / tproxy / redirect。
- `default_group` 指定默认代理出站组。

协议字段名（如 `outbounds`、`protocol`、`route`）仅允许出现在 `adapters::xray` 与 `adapters::singbox` 中。UI 层只能通过 `AppService` 同步发起操作，并从 `UiSnapshot` 读取状态，不在 `render` / `tick` 路径中执行磁盘或网络访问。

面向本机 MCP Agent 与后续客户端内置 AI 辅助的接口统一复用桌面所有者持有的 `AppService`、脱敏视图与计划提交管线（核心位于 `crates/xrose-core/src/mcp/`，stdio 桥接位于 `crates/xrose-cli/src/mcp.rs`，授权管理界面位于 `SettingsTab::Mcp`）。组件读取、配置审查、变更提交与运行结果的契约见 [MCP 服务文档](MCP.md)。

## 2. 本机直连模式

新配置默认采用 `CoreKind::SingBox`、`WorkMode::Direct` 与系统 DNS，确保零订阅、零节点即可启动实时监控与诊断；默认广告拦截规则由用户按需启用，避免首次直连启动时因拉取外部规则集失败而阻塞。

- **虚拟身份隔离**：常量 `DIRECT_VIRTUAL_NODE_ID`（`__xrose_direct__`）仅用于界面与菜单展示，不写入 `model.nodes`，从而隔离节点计数、分享导出、订阅替换与组网同步。
- **直连编译策略**：
  - 省略远端代理出站，避免空节点编译报错；所有 `Proxy` 路由动作映射为直连。
  - 启用规则中的 `Block` 动作原样保留（sing-box `action: reject` / Xray `blackhole`），组网共建路由与 MagicDNS 照常注入。
  - 若配置的 DNS 上游依赖代理 `detour`，直连编译期跳过该上游及其分域规则并生成中文警告；无剩余可用上游时自动回退系统解析器，防止断网。
  - `required_rule_sets` 仅收集 `Block` 规则及有效直连 DNS 引用的规则集。
  - 未启用 TUN 且开启系统代理时，直连模式经本地混合 / HTTP 入站接管系统代理流量，保证统计与拦截规则可用。
- **无损切换**：点选「本机直连」更新 `work_mode`；点选代理节点切回 `WorkMode::Proxy`；在节点页点选组网出口进入 `WorkMode::Mesh`。三种模式均保留原分流模板与出站组配置。

### 代理与组网模式

代理模式按本地路由与 DNS 配置编译，组网网关仍可作为出站组成员和规则目标。组网模式由 `adapters::mesh` 构造临时运行模型：仅启用系统 TUN、选定出口和必要的组网共存路由，暂停本地代理规则（含阻止规则）、出站组自动切换与 Fake-IP，原配置不被覆写。系统代理与 PAC 暂停，TUN 必须保持启用；可独立允许本地 LAN 访问。组网模式下 IPv6 按所选出口后端实际能力放行：Tailscale 始终支持 IPv6，EasyTier 仅在本机与所选出口均具备虚拟 IPv6 地址时放行，否则阻止。

组网 DNS 默认交给出口路径：Tailscale 使用其用户态端点解析器（`127.0.0.153:53` / macOS `127.0.0.1:53`），EasyTier 对启用了 MagicDNS 的域名后缀经本地嵌入式解析器（`127.0.0.154:53` / macOS `127.0.0.1:53`）解析，外部查询向明确的上游发送并经所选出口转发。自定义模式保留 DNS 服务器与域名匹配设置，将查询统一发往组网出口；系统解析器占位值不被接受，避免解析回环或意外直连。

## 3. Xray 与 sing-box 能力映射

不支持的能力优先在 `CompiledConfig::warnings` 中生成中文降级提示，仅在输入无法编译时返回错误。

| 能力 | Xray | sing-box | Xrose 处理 |
| --- | --- | --- | --- |
| mixed 入站 | 无 | 有 | Xray 拆成 SOCKS + HTTP（`port + 1`），界面提示 |
| 局域网认证与独立端口 | SOCKS 与 HTTP 分别配置账号 | mixed 入站配置账号 | 共用端口时本机也需认证；独立端口模式保留本机回环入口 |
| TUN | 原生（自动路由需 26.6.27+） | 原生（支持 GSO 与双栈路由排除） | Xray 生成 `gateway`、`autoSystemRoutingTable` 与 `autoOutboundsInterface`；sing-box 自动排除 `127.0.0.153/32` 与 `127.0.0.154/32`；共享提权启动与进程回收 |
| Hysteria2 | 原生（需 26.x+，含多端口跳跃） | 原生（含多端口跳跃、hop 间隔与带宽） | 低于所需版本的 Xray 自动跳过并写入升级警告；支持上下行速率与混淆参数 |
| AnyTLS / TUIC | 不支持 | 原生（AnyTLS 需 1.12+） | AnyTLS 含空闲会话参数；Xray 跳过并警告 |
| ShadowTLS v3 / NaiveProxy / SSH / Tor / Tailscale | 不支持 | 原生（ShadowTLS / NaiveProxy 按 1.14–1.15+ 支持） | Xray 跳过并写入降级警告；Tailscale 节点作为普通出站编译 |
| 传输与 TLS 扩展 | XHTTP、HTTPUpgrade、mKCP、Finalmask、VLESS Encryption、26.9.9+ 明文防护 | TLS 分片、ECH、Mux、WS Early Data、UOT | 自动按内核能力映射与校验，不兼容字段生成中文警告 |
| OpenVPN / OpenConnect | 不支持 | 1.14+ endpoint | 支持 TLS/UDP/TCP、账号密码、PEM 证书、控制通道密钥、多种 OpenConnect 协议与分域 DNS；旧内核跳过并修复组引用 |
| WireGuard | 用户态出站 | endpoint | 单对端、密钥、地址、允许网段、MTU、reserved；不创建系统 WireGuard 网卡 |
| 代理链（多跳组合） | 克隆跳点 + `streamSettings.sockopt.dialerProxy` | 克隆跳点 + `detour` | 首跳支持单节点、组网网关或出站组，后续跳点为单节点。使用 UDP 的跳点要求前一跳能向其服务器端口转发 UDP。编译和探测均排除与后续跳点重复或无法转发所需 UDP 的入口组成员。Xray 的原生自动组前置降级为可用成员并提示。支持端到端 HTTP、吞吐与可达性检测 |
| 自定义规则分组 | 按组展开 | 按组展开 | 启用组按顺序先于未分组/预设规则；本地预览共用 `effective_rules()`；PAC 从启用规则收集直连条件 |
| selector 热切换 | 无 | Clash API | Xray 选择节点需改写配置并重启 |
| urltest | `balancer` + `observatory` | 原生 `urltest` | 分别生成 |
| 故障转移 / 自定义切换策略 | 路由固定到选中节点 | 单成员选择组，避免缓存覆盖 | 客户端按策略探测、校验并重启；故障组不再降级为最低延迟 |
| loadbalance（默认策略） | `random` | 无 | sing-box 映射为 `selector` + 警告 |
| block | `blackhole` 出站 | `action: reject` | 不生成旧版 `block` 出站 |
| geoip / geosite | 原生字段 | 1.8 起移除 | 自动生成 `.srs` rule-set 引用 |
| GFWList 来源 | `geosite:gfw`（需对应资产） | `geosite-gfw` rule-set | 使用 MetaCubeX `gfw.srs`；编译、预下载与手动更新共用来源解析 |
| fake-ip | 不支持 | 原生（1.12+ typed DNS） | Xray 跳过 DNS `fakeip` server |
| DNS schema | `servers[].address` | 1.12+ typed server + `domain_resolver`（含 Hosts 与 Fake-IP 过滤） | 只生成 1.12+ 新式 DNS 格式；支持规则集分域与多预设切换 |
| 连接列表与断开 | 无 | Clash API | 支持断开单条或确认断开全部连接 |
| 失败连接记录 | 错误日志拨号与 DNS 失败 | 日志关联 + 挂起检测 + 规则拦截 | 纯内存聚合环形缓冲，支持主窗口多选批量修复与托盘最近 3 条一键修复 |
| 实时进程视图 | 无 | 活跃连接按进程聚合 | 支持按进程查看连接与创建阻止规则 |
| 连接进程归因 | 无连接列表 | `route.find_process` | Linux/Windows/macOS 开启进程查找；权限或远端请求缺失时明确提示 |
| 实时统计 | `StatsService`（gRPC） | Clash API | Xray 通过 `xray api statsquery` 查询 |
| 历史流量统计 | 业务入站总量、节点与直连计数 | 总量及节点 / 进程 / 主域名分类 | 默认关闭，按会话与本地自然日保存，周一为每周起点；柱状图与表格共用查询 |
| 组网访问 | 优先 freedom 规则 + 专用 DNS | 绑定组网接口直连 + TUN 排除 + 专用 DNS | `CompileContext.mesh` 注入，不改变 `AppModel`；组网 MagicDNS（Tailscale `127.0.0.153` 与 EasyTier `127.0.0.154`）优先于 Fake-IP |
| 组网出口出站 | 本机认证 SOCKS 出站 | 本机认证 SOCKS 出站 | 每个组网配置维护稳定节点 ID，可继续作为出站组与分流目标 |
| 组网系统模式 | 原生 TUN + 组网出口 | 原生 TUN + 组网出口 | 节点页选定设备后接管系统流量；本地代理分流暂停，DNS 随出口或使用自定义上游 |
| 远端 Xrose 出口分流 | 独立策略进程；暂不能与本机 TUN 并行 | 独立策略进程；可与本机 TUN 并行 | 使用活动配置的路由与 DNS，独立于远端主机工作模式；限制见组网文档 |
| Windows 组网与 TUN 共存 | 自动路由排除组网网段 | 保留用户 `strict_route` 设置 | 严格路由可能影响组网 DNS，界面提示可手动关闭 |

### 协议与 TUN 适配说明

- **AnyTLS / ShadowTLS / NaiveProxy / WireGuard**：AnyTLS、ShadowTLS v3、NaiveProxy、SSH 与 Tor 字段依据 sing-box 1.12–1.15 文档生成与降级；WireGuard 依据 [sing-box endpoint](https://sing-box.sagernet.org/configuration/endpoint/wireguard/) 与 [Xray 出站文档](https://xtls.github.io/en/config/outbounds/wireguard.html)，`Credentials.wireguard` 随配置加密保存，`NodeDraft` 统一校验密钥长度与地址格式。
- **OpenVPN / OpenConnect**：依据 sing-box 1.14.9 类型定义（[OpenVPN](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/)、[OpenConnect](https://sing-box.sagernet.org/configuration/endpoint/openconnect/)）生成用户态 endpoint，通用 TLS / v2ray 传输层不叠加到 VPN。导入器不执行 `.ovpn` 指令或读取本地外部文件。启动时传入实际内核版本，低于 1.14 时跳过 VPN 节点并在纯 VPN 无法编译时提示升级。
- **Xray TUN 与原生扩展**：依据 [Xray TUN 文档](https://xtls.github.io/en/config/inbounds/tun.html) 与 [v26.6.27 定义](https://github.com/XTLS/Xray-core/blob/v26.6.27/infra/conf/tun.go)，通过 CIDR 差集排除用户与组网网段（含回环 MagicDNS 解析器地址），DNS 劫持规则先于 LAN 绕过并将系统解析器替换为显式上游以防回环；原生 Hysteria2、HTTPUpgrade、XHTTP、mKCP、Finalmask 与 26.9.9+ VLESS Encryption/明文防护按能力与版本生成并校验；Linux/macOS 不自动接管系统 DNS，Windows 配置 TUN 接口 DNS。

## 4. 出站组、节点切换与测速

- **出站组事务**（`service/outbound_groups.rs`）：成员与切换策略以单次配置事务提交，检查基线版本避免覆盖并发编辑。未显式改动首选节点时保留最新选择；移除当前选中节点后优先选择当前内核可用的成员。默认组及被路由（含禁用规则）或 DNS 引用的组禁止删除。
- **自动切换策略**（`service/node_switch.rs`）：`switch_policy` 支持关闭、仅故障切换、健康度优先、延迟优先或吞吐优先。策略任务仅在内核运行且无待应用编辑时按组独立探测已应用配置，不读取列表历史测速；延迟容差或吞吐提升达标（>=10%，单轮每节点最多下载 1 MiB）时触发切换；`SwitchMode::Health` 基于短窗评分、`+12` 分连续 3 轮迟滞、5 分钟冷却与可选会话粘性触发切换，并在连续失败或命中硬门槛时立即执行故障恢复，在内核操作锁内校验配置并重启，失败自动回滚。
- **节点健康评分与可达性探测**（`runtime/health.rs`、`runtime/reachability.rs`）：融合主动探测与实时流被动观测计算可用性（A）、延迟（L）、稳定性（S）、吞吐（T）与可达性（R）五维健康分及 `A–F` 等级，具备本机断网冻结保护、内存级盐哈希跨节点同源去重、24 小时分时晚高峰分析与每日探测流量上限；可达性探测经独立隔离测试内核同时校验 AI、流媒体、免验证环境与 SOCKS5 UDP STUN，结果按出口 IP 密钥哈希共享缓存 6 小时。
- **HTTP 延迟与下载探测**（`runtime::probe`）：启动短期隔离测试内核，仅包含目标节点与独立本地 HTTP 入站，关闭系统代理继承、重定向与自动解压；sing-box 测试内核开启 `auto_detect_interface`，Xray TUN 下检测上联网卡绑定 `sockopt.interface`。测速完成后立即停止进程并清理临时配置。

节点列表的三类出口复用同一行渲染器，统一单选、名称、类型徽标、HTTP 延迟与操作列；节点启用／禁用移入菜单。手动测速、批量测速与托盘测速使用 `service/http_tests.rs` 的 `HttpTestTarget`，本机直连使用独立直连内核，代理使用单节点内核，组网使用已连接且目标一致的本地出口通道。测试不切换工作模式或系统出口；未连接的组网出口提示先连接，批量测速仅包含已就绪出口。组网测速持有操作锁，避免测量期间切换到其他设备；缓存以设备 ID 区分，HTTP 数值与设备 RTT、旧 TCP 建连数值分别处理。

组网页保留设备连通性探测，数值标注为「设备延迟」；EasyTier 系统 ping 解析支持整数、小数及本地化回复。该探测不用于节点列表的 HTTP 延迟排序。

## 5. 路由、规则集与文件交换

- **规则编译**：`RoutingConfig.rule_groups` 保存自定义分组；启用分组按顺序优先于未分组与预设规则展开，内核编译、本地路由预览（`effective_rules()`）与 PAC 直连收集共用同一规则顺序。局域网与中国大陆 IP 直连仅由可见规则管理，适配器不再生成独立的优先直连规则。所有模板默认启用局域网 IP 和局域网域名直连两条规则，分别匹配地址与域名；GFWList 与指定应用模板未命中时直连，绕过大陆与全局代理模板未命中时代理，自定义模板保留当前默认动作。
- **规则集更新**：sing-box 启动只准备当前路由和 DNS 实际引用的文件。路由页的批量更新还包括其他内置路由模板、已保存但未启用的规则和 DNS 引用，按标签去重并优先采用配置的镜像。默认上游、MetaCubeX、jsDelivr 及自定义地址模板按配置档保存，供列表、编译与下载共用；显式指定的独立地址保留。列表从本地缓存恢复最后更新时间；条件请求按下载 URL 区分，切源后首次更新重新获取内容，失败与 HTTP 304 保留上一次写入时间。
- **路由交换**（`route/transfer.rs`）：定义独立于数据库版本的 `xrose-routing` v1 JSON（包含 `rules`、`rule_groups`、`rule_sets` 与用于跨配置解析出站组的 `outbound_names`），不含节点、订阅或运行状态。同标签且同定义的规则集直接复用，定义冲突则拒绝整批导入；规则集来源限制为无凭据与无查询参数的 HTTP(S) URL。
- **配置导入**（`config_import`、`service/config_import.rs`）：统一识别 Xrose 备份 JSON（含旧版备份迁移与多配置档选择）、Clash / Mihomo YAML（节点、策略组嵌套展开、规则、兼容规则集、DNS 与 HTTP `proxy-providers`）、sing-box JSON（1.12+ typed DNS 与旧格式回退、出站组、规则与远程规则集）及 Xray JSON（出站、`balancers`、规则与 DNS），并支持 JSONC 注释。解析结果仅暂存内存供预览，确认后按所选模块与合并／覆盖策略在单次加密 SQLite 事务内提交；本地文件规则集与不安全来源被跳过并汇总提示，覆盖节点时保留本机组网出口网关并修复悬空引用。
- **SwitchyOmega / AutoProxy 转换**（`route/transfer/omega.rs`）：按 [SwitchyOmega 解析顺序](https://github.com/FelisCatus/SwitchyOmega/blob/master/omega-pac/src/rule_list.coffee) 转换为统一意图模型并生成预览摘要，不支持的浏览器专有条件记入跳过提示。后台解析结果仅存内存，用户确认后验证预览 ID 与引用完整性再事务提交。

## 6. 异地组网架构

组网层独立于 `CoreKind`，由 `mesh::MeshProfile` 表达身份、入口、出口、子网与端口转发意图，`MeshController` 经带协议版本（`PROTOCOL_VERSION = 3`）与调用者鉴权的助手 IPC 管理会话。视图模型（`EasyTierOptionsView` / `TailscaleOptionsView`）与日志脱敏规则会剥离或遮罩 X25519 私钥、ACL 分组密钥、WireGuard 门户私钥、Tailscale Auth Key 与控制面代理凭据。

- **双后端运行**：EasyTier 2.7.1 静态库在 `--mesh-worker` 中初始化，支持自定义多协议监听/公网映射、WireGuard VPN 门户（`WgConfig::new_for_portal` 结合 HKDF-SHA256 派生 `"default"` 客户端私钥导出）、嵌入式 `MagicDnsServer`（`127.0.0.154:53` / macOS `127.0.0.1:53`）、Zstd 压缩、多种加密算法、静态 IPv6 与系统路由下发、X25519 安全模式、ACL v1 与中继策略；Tailscale 使用固定 sing-box 1.14.9 子进程与鉴权 gRPC，通过用户态 endpoint + 专用 TUN 实现，支持 Auth Key、临时节点、标签、SSH 服务端、Taildrop、WireGuard 监听、Peer Relay、控制面/DERP 代理与增量状态导出，仅将批准路由写入 `route_address` 并为当前 tailnet 后缀设置带归属记录的 DNS（Windows NRPT / macOS `/etc/resolver` / Linux `systemd-resolved`）。
- **双向端口转发**（组网协议 v9+ / 助手 `v3`）：服务将「本机 → 组网」与「组网 → 本机」统一为 `ForwardRules` 在线更新事务，先由工作进程校验并热更新监听，再落库持久化，失败自动回滚。EasyTier 与 Tailscale 均在已分配的虚拟 IPv4/IPv6 地址上接收服务转发；TCP 规则可选启用 `http_rewrite` 进行 HTTP/1.1 反向代理、上游 HTTPS（含 SNI 与可选跳过校验）、`Host` / `Origin` / `Referer` / `Location` 重写、自定义请求与响应头、Cookie 隔离及 WebSocket 升级透传。
- **自动重连与出口选择**：重连监控（`service/mesh_reconnect.rs`）在提权助手恢复后按网络类型串行恢复会话并重新校验共存路由。`service/mesh_mode.rs` 使用临时组网配置选择系统出口，在组网与 TUN 启动成功后提交工作模式与目标；失败恢复原会话，退出组网模式时恢复已保存的分流出口与代理设置。系统出口选择不修改出站组成员或选择。
- **远端出口分流与遥测**：`service/mesh_gateway.rs` 为 `ExitRoutingMode::Rules` 启动独立内核进程，将活动配置按代理模式编译，使用随机认证的回环 SOCKS 入站，隔离 TUN、系统代理、PAC 与 API 端口。EasyTier 通过用户态 IPv4/IPv6 双栈 `tokio-smoltcp` 网关转发（`easytier_exit` 与 `easytier_gateway`），Tailscale 通过端点路由接入；远端主机处于直连或组网模式时，出口服务仍按自己的策略运行。工作进程同时汇总双后端对端遥测（P2P/中继路径、隧道协议、端点、中继区域、延迟、丢包率、NAT 类型与收发字节）。
- **运行边界**：EasyTier 策略出口分流支持 IPv4 与 IPv6 TCP/UDP，不支持 ICMP，单包上限 8192 字节，IPv6 策略入口严格丢弃扩展头并拒收 RFC 8200 零校验和 UDPv6 报文；Rules 模式在网关就绪前注入 `xrose-exit-startup` 临时 ACL 并在运行期保持关闭入站 KCP/QUIC 加速。同一网络配置只有一个出口网关，远端策略正在引用该网关时，不能让系统出口与分流出口指向不同设备。Xray 出口策略进程暂不支持与本机 TUN/组网模式同时运行，服务明确拒绝该组合；sing-box 可并行运行。
- **设备发现、远程协同与配置共享**：使用版本化 TCP 协议仅向已连接网络的成员发送握手，并在主机本地运行 TailRemote 时附带广播端口（`tailremote_port`）；共享码模式使用挑战应答，无认证模式通过 Noise NN 临时密钥协商传输本次共享数据密钥。预览在内存中完成，确认时以单次 SQLite 事务写入加密配置，协议本身、共享码与预览不落库；本地隐私或基础设施字段（如静态地址、监听、门户、私钥与 Auth Key）不参与跨端覆写。
- **终端 SSH、Taildrop 进度与可选 TailRemote**：`system/terminal.rs` 验证主机与用户名后唤起 OS 默认终端连接 EasyTier / Tailscale 设备，单设备 SSH 偏好与自定义远程桌面 URL 经 ChaCha20-Poly1305 加密保存于 `mesh_peer_prefs`；Tailscale worker 通过双向 gRPC 流式调用 `SendTaildropFiles`、`SubscribeTaildropInbox`、`CancelTaildropReceiving` 与 `MarkTaildropInboxRead` 汇报字节进度并支持取消与默认下载目录 `Downloads/Taildrop`；`tailremote.rs` 按需下载校验 GitHub Release 中的官方可执行文件，以 CLI 子命令与浏览器 URL 驱动主机状态与唤醒；HTTP 直连远程桌面由 `TailRemoteBridgeManager` 在本地 `127.0.0.1` 自动拉起带 `Host`/`Origin` 重写与按对端 Cookie 隔离的临时桥接监听。

完整权限、路由隔离与构建细节见 [异地组网文档](MESH.md)。

## 7. 订阅导入与链接识别

### 订阅抓取与合并

1. `fetch_subscription`：发送条件请求（`ETag` / `If-Modified-Since`）并解析 `subscription-userinfo`。
2. `parse_subscription`：自动识别 Base64、分享链接、Clash YAML、SIP008 与 sing-box JSON。
3. **合并与去重**：按订阅 ID 替换旧节点（保留其他订阅），按指纹去重；Clash `proxy-groups` 按名称合并，新节点加入默认出站组。更换订阅 URL 会清理旧缓存验证信息，跨来源更换清除自定义请求头。
4. **更新代理策略**：订阅更新与资源下载各有独立开关。启用时优先使用设置中的 SOCKS5 前置代理，由代理解析目标域名。前置代理留空时使用运行中内核的 HTTP 或混合入站。关闭时请求直接连接。两类请求均支持自定义 User-Agent。

### 链接与二维码导入、分享

- **分享**：节点与订阅共用复制链接操作和二维码弹窗。执行时按 ID 读取当前快照；节点导出协议链接，订阅仅分享完整订阅 URL，不附带自定义请求头或节点列表。二维码在内存生成。

- **多通道导入**：节点页与订阅页共用 `ui/qr` 管线，支持剪贴板粘贴、文件/图片拖放及屏幕二维码扫描，最终统一交由 `AppService::import_shared_content` 与订阅解析器处理，识别 v2rayN VMess JSON、标准 URI 与 Shadowrocket 编码链接（参考 [v2rayN 导出](https://github.com/2dust/v2rayN/tree/master/v2rayN/ServiceLib/Handler/Fmt) 与 [Shadowrocket 生成格式](https://github.com/cedar2025/Xboard/blob/master/app/Protocols/Shadowrocket.php)）。
- **屏幕取景扫描**：添加节点、添加订阅及主窗口快捷键共用取景会话。每个显示器有一个透明窗口，仅在指针所在屏幕显示准星和预览。按住 ⌘（macOS）或 Ctrl 滚动可缩放取景框；点击目标或预览、按回车或空格导入，右键或 Esc 取消。一次确认只导入一个二维码。点击二维码或预览后，根据导入结果播放成功或失败提示音；键盘确认保持静音。预览沿用节点与订阅的隐私遮罩，不写入扫码历史、剪贴板，也不保留截图。
- **采集与快捷键**：截屏和 QR 解码在后台执行，识别图像最长边为 1024px；滚动底层页面或切屏会丢弃旧结果。macOS 使用 ScreenCaptureKit；Windows 使用 XCap 的 Windows Graphics Capture；X11 按 RandR 显示器定位，KDE Wayland 经截图门户按逻辑坐标裁切。Windows 与 Wayland 在内存中短暂复用当前屏幕的截图。扫码快捷键为 macOS 的 `⇧⌘S` 和 Windows / Linux 的 `Ctrl+Shift+S`，仅在 Xrose 主窗口有焦点时生效，包括窗口内的对话框。其他应用占用该组合键时，可使用添加节点或订阅对话框中的扫码按钮。

## 8. 连接诊断与流量统计

- **实时速率与进程视图**（`flow::FlowRateTracker`）：后台监控按 ~1.2 秒采样活跃连接并结合单调时钟计算瞬时上下行速率，聚合生成进程实时流量排行 `ProcessLiveTraffic` 写入 `RuntimeView`；支持按连接或活跃进程查看、按需加载进程图标缓存、断开单条/全部连接，以及一键生成精确域名、单 IP 或进程阻止规则（去重后置顶保存）。
- **失败连接记录与快速修复**（`failed_connections::FailedConnectionTracker`）：通过 `LogBus` 旁路实时解析 `sing-box`（按连接上下文 ID 关联嗅探域名、出站、拨号/中断/DNS 报错与规则拦截）与 `Xray` 错误日志，并融合 Clash API `/connections` 的活跃 TCP 无响应挂起检测（`upload > 0 && download == 0` 持续 4 秒标记为无响应，恢复自动撤销、断开自动升级）与元数据交叉补全；采用纯内存有界聚合（15 分钟 TTL、上限 300 条、绝不落盘），在主窗口「连接 → 失败记录」支持按失败类型筛选、勾选后按 PSL 主域名后缀或精确域名去重合并并单次热重载提交，并在托盘浮窗提供可展开的最近 3 条未修复记录一键修复与跳转入口。
- **会话录制与链路测试**：录制维护最多 2000 条连接元数据与 100 次测试结果（不采集内容正文，停止即冻结）。链路测试（`trace.rs`）结合工作模式预览命中规则（含直连 `Block` 规则解释），并与 DNS A/AAAA 并发对比（`dns/probe.rs`）、STUN UDP/NAT 探测及免内核系统网络体检（`system/net_diag.rs`）共同服务于诊断页与 `xrose-cli doctor`。组网模式使用已应用配置，先检查出口连接与 TUN 接管，再通过 TUN 查询当前 DNS 策略并将结果用于 HTTP/TCP/UDP 请求；不要求代理入站、不执行本地代理分流，远端策略只提示需在出口设备查看，ICMP 明确拒绝。组网 DNS 对比查询系统解析器、TUN DNS 和经组网访问的加密解析器；STUN 反映出口路径。诊断规则保存指定出站组，组网模式下仍只修改本机规则。
- **历史流量统计**（`traffic_statistics`）：默认关闭，开启后在 `service/traffic_statistics` 中串行采样、保存与查询。按会话与采集时本地自然日归档，使用离线 PSL 归并主域名并脱敏程序路径；实体身份与名称经 `SecretBox` 加密存入 `traffic_sessions` / `traffic_entities` / `traffic_daily`，每 10 秒增量覆盖写入脏记录（运行中清零或切换内核通过代次隔离防错账）。前端共享 `UiSnapshot.traffic_statistics` 缓存，渲染与 tick 零磁盘读取。

## 9. 生命周期、配置重载与启动

### 编译与进程生命周期

```
UI 操作 ──▶ AppModel 变更 ──▶ SQLite(加密) ──▶ config_dirty = true
                                                   │
             点击「应用配置」/ 启动 / 热重载触发 ◀────┘
                              │
                    compile(model, settings)
                              │
                   写入 runtime/<core>-config.json
                              │
                  xray run -test / sing-box check
                       │ok                 │fail
                     spawn            保留原内核并报告错误
                       │
               stdout/stderr → LogBus → 滚动文件
                       │
             Clash API / StatsService → 快照 → UI 轮询
```

启动流程依次完成设置同步、预编译检查与缺失内核/规则集/地理数据补齐、配置编译与校验，最终交由 `ProcessSupervisor` 启动进程、收集日志并执行退避崩溃重启。

### 配置热重载与设置生效范围

「设置 → Core → 热重载」默认开启。开启时，服务防抖合并连续配置编辑，在运行中先校验候选配置，再替换内核进程，失败时尝试恢复原配置并保留待应用标记；应用更新后若检测到已安装的提权助手需要更新，也会按需自动触发更新。`AppService::save_settings` 仅在影响当前内核运行的参数变更时标记 `config_dirty`：

| 设置项 | 生效方式 |
| --- | --- |
| 内核类型、当前内核版本或自定义路径 | 下次启动生效；运行时按热重载设置应用 |
| 已启用入站端口、监听地址、局域网配置 | 校验并重载内核后生效 |
| TUN 开关与严格路由 | 运行时校验并重启内核；停止时仅保存 |
| 内核日志级别、sing-box API 端口、Xray 统计端口 | 对应内核重载后生效 |
| 默认测速地址 / 间隔 | 自动出站组或 Xray observatory 需重载；手动测速即时读取 |
| 崩溃自动重启策略与重试次数 | 即时更新监控策略 |
| 系统代理、PAC 开关与端口 | 经系统代理 / PAC 流程应用，不重启内核 |
| 外观、语言、材质、隐私、托盘、通知、日志轮转限制等 | 客户端处理，不重启内核 |

### 启动动作与系统通知

- macOS 应用包由 `scripts/build-macos.sh` 在构建时生成。签名优先使用 `XROSE_SIGN_IDENTITY` 指定的身份，其次使用本机有效的 Apple Development 证书；没有可用证书时使用临时签名。从 Finder 或 `open` 启动 `Xrose.app` 时使用其应用身份；直接运行 `xrose-app` 不创建应用包，也不重新启动进程。
- `Settings.autostart` 独立控制系统登录入口 `--autostart`；`startup_proxy` 与各组网 `startup_*` 配置由 `run_startup_actions()` 在 GUI 每次启动时按序执行一次。
- `AppService::toast()` 仅维护应用内轻量提示（停留 6 秒、悬停暂停、同文案去重、最多展示 3 条）；`AppService::notify()` 用于关键后台与异常事件，在启用系统通知（Windows WinRT Toast / macOS UserNotifications / Linux 桌面通知）时后台投递（30 秒内同内容去重，投递失败仅记日志并应用内提醒而不递归弹窗），未启用时回落为应用内提示。
- `tasks.rs` 与 `service/tasks.rs` 提供统一「后台任务」注册表，跟踪 Taildrop 文件收发、内核下载、规则集更新、Xray 地理数据、Tailscale/Wintun 组件与 TailRemote 下载进度、速率与可取消状态，汇总进 `UiSnapshot.tasks` 并在收发完成或失败时触发 `notify()`。

## 10. 托盘、窗口材质与发布选项

桌面发布分 full 与 lite。full 在启动 GUI 前调用 `bundled::prepare`，将已校验的离线资源安装到用户数据目录，通过 `BinaryManager` 注册 sing-box。完成标记按数据目录保存。应用更新按当前平台、架构和格式匹配 lite 产物。资源布局与工作流见[发布说明](RELEASE.md)。

```
Shell_NotifyIcon / AppKit status item / Linux StatusNotifierItem
                          │ 回调仅排队 TrayCommand
         GPUI 立即唤醒（200 ms 兜底）打开 / 收起独立 PopUp 窗口
                          │
         GPUI Kit dashboard (400 ms 快照刷新)
                          │
          AppService ◀── 用户动作 ──▶ 主窗口 / 设置 / 退出
```

- **托盘浮窗**：三端共用 `tray::popup` 渲染与 `tray::dashboard` 快照，包含状态、直连/节点切换、路由预设下拉、TUN 开关、组网状态与测速入口；Windows 按显示器 DPI 定位并在任务栏方向执行 250ms/167ms 非阻塞滑入动画，遵循系统动态效果开关；Linux D-Bus 注册在独立线程完成，无宿主时 `available()` 返回 `false`，关闭窗口直接退出。主窗口句柄独立跟踪，浮窗复用不影响主窗口隐藏恢复。Wayland 通过 xdg-output 的逻辑坐标选择显示器，支持 layer-shell 时沿托盘所在面板的边缘定位，否则使用普通浮窗。
- **关闭到托盘**：Windows 和 macOS 隐藏主窗口。KDE 撤下主窗口及其任务栏条目，服务和托盘继续运行。从托盘恢复时重建控件并恢复页面和筛选条件。托盘宿主离线时自动恢复隐藏的主窗口。其他 Linux 桌面最小化主窗口。
- **窗口材质**：`Settings.backdrop` 仅影响客户端外观，主题切换后重新执行 `window_effects::make_surface_translucent`；Windows 切换时清理旧 accent policy 并重设 DWM 客户区扩展（支持 Mica / Mica Alt / Acrylic），macOS 提供 vibrancy 毛玻璃，Wayland 按合成器公布的模糊能力（`ext-background-effect-v1` / KWin blur）为侧栏与托盘浮窗提供毛玻璃，X11 与不支持模糊的环境使用纯色面板。
- **调试与发布变量**：
  - 发布构建设置 `XROSE_GITHUB_REPOSITORY=<owner>/<repo>` 可启用「关于」页项目链接与客户端版本检查；未配置仍可检查内核更新。
  - 开发验证可在隔离 `XROSE_HOME` 下设置 `XROSE_TRAY_PREVIEW=1` 自动弹出托盘浮窗（debug 构建主窗口支持 `Ctrl/Cmd+Shift+T` 复现打开）。

## 11. 持久化与安全边界

- **加密存储与迁移**：使用 SQLite WAL 模式。新库按 [v1 建表定义](../crates/xrose-core/src/storage/schema_v1.sql) 一次创建，版本由 `PRAGMA user_version` 记录。v2 停止使用旧配置中的前置节点 ID，手动 SOCKS5 地址保存在加密设置中。v3 增加组网系统模式与远端出口策略，沿用 JSON 字段默认值迁移，保留原有工作模式与分流配置。v4 将旧的局域网和中国大陆 IP 直连开关转为可见规则，并拆分旧局域网规则中的 IP 与域名条件；v5 新增节点健康探测样本、加密可达性缓存与 7 天分时桶表（仅存数值、状态与脱敏摘要，不写入任何目标域名）。数据库升级在事务内解密、迁移并重新加密全部配置档，导入旧备份执行相同转换。开发版 v14、v15 使用相同表结构，首次打开时先备份数据库，再更新标识和版本号。更早的开发库须先用支持 v14 或 v15 的开发版打开，或另用新的数据目录。节点凭据、订阅令牌、局域网认证、组网配置、可达性报告与统计实体均使用 ChaCha20-Poly1305（`SecretBox`，`enc:v1:` 前缀）加密，密钥文件权限 `0600`（支持通过 `XROSE_SECRET_KEY` 覆盖，详见 [`storage/crypto.rs`](../crates/xrose-core/src/storage/crypto.rs)）。
- **提权助手隔离**：GUI 以普通用户权限运行；`--helper` 在进程入口最早期分流，不加载用户配置库与界面。助手经受限单行 JSON IPC（Unix domain socket / Windows 命名管道）执行 TUN 内核代启、组网工作进程托管、系统 DNS 与透明代理规则，通过 `Ping` 校验应用版本、TUN 助手协议版本、组网协议版本与助手修订号。Unix 校验 `SO_PEERCRED` / `LOCAL_PEERCRED` euid，Windows 校验同用户 DACL、调用者 PID 与 SID，并仅对通过 SHA-256 摘要校验的已登记内核使用固定参数启动，通过进程句柄与 Job Object / 独立进程组确保异常退出回收。安装、更新与卸载通过系统原生授权（UAC / `osascript` / `pkexec`）完成，不提供 setuid 包装。
- **系统代理还原**：在修改网络设置前保存快照。macOS 分别使用内核实际监听的 HTTP 和 SOCKS 端口，还原时先写地址，再还原启用状态并回读验证。设置页与菜单栏浮窗订阅 macOS 当前网络的代理变更，显示 Xrose、部分使用或外部代理状态。自动重载和退出还原会跳过用户或其他应用已修改的条目。还原失败会保留快照供重试，GUI 在获得单实例锁后执行崩溃恢复。
