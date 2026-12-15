# 异地组网

Xrose 支持 **EasyTier** 与 **Tailscale** 两种异地组网后端，允许双后端同时在线，且独立于代理内核运行。

## 后端实现与组件边界

- **EasyTier（内置静态库）**：集成 EasyTier `2.7.1`（固定提交 `0d9c52b169dc2112687ddefcf571cd01d383193c`），保留上游默认特性，无需外部可执行文件。普通 GUI 仅持有加密配置与脱敏快照；实际运行由提权助手托管当前可执行文件的 `--mesh-worker` 工作进程，在独立 Tokio 运行时中启动 `NativeCoreInstance`。
- **Tailscale（独立组件）**：使用独立的 sing-box `1.14.9` 实例运行，组件下载与启动前均校验固定 SHA-256。管理 API 仅监听 loopback，随机 Bearer 凭证通过受保护文件传递；启动后经 gRPC 进行版本协商、状态订阅、设备探测与注销。身份目录独立于代理内核，断开保留身份，注销执行 Tailscale Logout；删除配置不会撤销控制台上的设备记录。

## 平台要求与构建

### 运行要求

Windows、macOS 与 Linux 均支持组网连接。Tailscale 固定组件提供 x64 / ARM64 官方发行包，下载和解压前校验固定摘要：

- **Windows**：使用 Wintun 驱动（连接前自动下载签名分发包并校验官方 SHA-256）。
- **macOS**：使用系统 `utun` 接口。
- **Linux**：需要 `/dev/net/tun` 与 `iproute2`；系统 MagicDNS 依赖 `systemd-resolved`（`resolvectl`），不可用时提示解析配置失败，仍保留虚拟 IP 与应用代理访问。

### macOS / Linux 构建

需要 Rust `1.100+`、C/C++ 工具链及 `protoc`，直接执行 `cargo build --workspace`。macOS 调试构建使用完整 DWARF 展开信息，避免静态链接 GPUI 与 EasyTier 后超出 compact unwind 偏移上限。

### Windows 构建

需安装 Rust MSVC、Visual Studio C++ 构建工具与 7-Zip，执行构建脚本：

```powershell
powershell -NoProfile -File scripts/build-windows.ps1
powershell -NoProfile -File scripts/build-windows.ps1 -Action test
```

构建脚本将校验后的 `protoc 26.1` 置入 `target/tools` 且仅作用于当前进程环境。EasyTier 上游构建脚本在首次编译时会从 GitHub 下载 VC-LTL / YY-Thunks 原生兼容库，缓存完成后可离线复用。

- Xrose 构建层修正上游 `Packet.lib` 搜索路径并延迟加载可选 `Packet.dll`，不分发 Npcap DLL 或抓包驱动；常规接口枚举使用 Windows API，暂不提供依赖抓包驱动的入口协议。
- 静态库不包含内核驱动，运行时由提权助手将经过摘要和签名校验的 Wintun DLL 解压至私有工作目录并仅由工作进程加载。
- 若使用 Cargo vendor，可通过 `XROSE_EASYTIER_SOURCE` 指定同一固定提交的源码根目录。

## 使用说明

### 提权助手与初始化

组网操作由提权助手统一执行（当前组网助手协议版本为 **v3**）。首次使用或升级 Xrose 后，请先在「设置 → 提权助手」或「诊断」页安装或更新助手，再发起组网连接。

- **Windows 权限隔离**：GUI 保持普通权限，计划任务绑定当前安装用户 SID（`InteractiveToken` + `HighestAvailable`），后台静默运行且不弹出命令行窗口；安装器仅对数据目录中的 `helper/xrose-helper.exe` 副本设置 High 完整性标签，权限检测同时校验管理员身份与 High 完整性。
- **设备名称**：新建 EasyTier 或 Tailscale 网络时，设备名默认使用 `xrose-{hostname}`（`hostname` 为本机短主机名），保存前可修改。

### EasyTier 连接与高级设置

EasyTier 需配置网络名称、网络密钥及入口节点地址；虚拟 IPv4 留空时由入口连接与对端发现自动分配，并支持可选的静态虚拟 IPv6（与虚拟 IPv4 并存）。若入口连通但未取得地址，请检查同网络设备是否在线，或填写网络内未占用的静态 IPv4，并核对入口协议、端口及网络名称（TCP 连通不代表握手完成）。默认配置不主动使用/发布出口，也不发布本机网段；远端子网与双栈出口转发同时支持 IPv4 与 IPv6。

在「组网 → 添加网络」或已断开网络的「⋯ → 编辑」中点击右上角「高级设置」，可调整按网络生效的高级参数（对照 [EasyTier 官方配置表单](https://github.com/EasyTier/EasyTier/blob/0d9c52b169dc2112687ddefcf571cd01d383193c/easytier-web/frontend-lib/src/components/Config.vue) 与[参数说明](https://easytier.cn/en/guide/network/configurations.html)）：

| 类别 | 可选项 |
| --- | --- |
| 连接与路由 | P2P 策略（自动 / 按需 / 关闭）；仅直连；请求对端主动连接；延迟优先；使用 IPv6 连接对端；绑定物理网卡；私有模式 |
| 传输、压缩与加密 | TCP 加速（关闭 / KCP / QUIC）；数据压缩（关闭 / Zstd）；隧道加密算法（AES-GCM / AES-256-GCM / ChaCha20 / XOR）；关闭传输加密；允许接收 KCP / QUIC 代理；用户态 TCP/IP 栈；多线程；MTU（400–1380） |
| 监听与中继 | 本地监听地址（支持 `tcp` / `udp` / `quic` / `ws` / `wss` / `wg` / `faketcp`）；公网映射监听；中继网络白名单；跨网中继限速（KiB/s）；禁止中继转发数据 |
| MagicDNS 与 VPN 门户 | 嵌入式 MagicDNS（自定义后缀，默认 `et.net`）；WireGuard VPN 门户（监听地址、客户端 IPv4 CIDR 及客户端配置弹窗导出） |
| 安全模式与访问控制 | X25519 安全模式（本机密钥生成/派生公钥、对端节点公钥绑定）；ACL v1（入站 / 出站 / 转发默认策略、加密分组声明与规则过滤） |
| NAT 穿透与转发 | TCP / UDP / 对称 NAT 打洞；UPnP / NAT-PMP 端口映射；中继对端 RPC；系统转发；Windows 局域网 UDP 广播中继 |

> 默认保持传输加密、绑定物理网卡与多线程；关闭传输加密需与对端一致。选择「系统转发」需自行配置宿主机转发和回程路由；为保留 Xrose 的网卡生命周期、路由白名单与 DNS 清理机制，未开放无 TUN 及由 EasyTier 直接接管系统全局 DNS 等选项，MagicDNS 通过本地限定后缀解析器注入。

### Tailscale 连接与授权

Tailscale 连接时自动校验并补齐运行组件（也可点击「安装 Tailscale 组件」预先下载）。支持留空控制服务器以接入官方服务，或填写自建 HTTPS 控制服务器（如 Headscale）。

- **授权与运行参数**：保存配置并点击「连接」后，按提示点击「在浏览器登录」完成设备授权（也可在高级设置中预填 Auth Key 跳过交互登录、启用 Ephemeral 临时节点或声明 `tag:*` 设备标签）；若停留在「等待管理员批准」，需由控制台管理员在设备列表中批准，重连保留登录状态。高级设置还支持开启 Tailscale SSH 服务端、设置 Taildrop 接收目录、固定 WireGuard 监听端口、启用 Peer Relay 端口与静态端点，以及配置控制面与 DERP HTTP/SOCKS5 代理。
- Windows 上未选择出口时，控制面登录请求走系统路由，网络受限时可配置控制面代理或先建立代理连接；选择出口后启用上联网卡检测，避免组网连接被系统接管 TUN 再次捕获。Windows 首次创建虚拟网卡的 API 就绪等待上限为 30 秒。
- **独立客户端冲突**：独立 Tailscale 客户端与 Xrose 使用相同地址空间，不可同时接管系统路由；使用 Xrose 前请先断开独立客户端（如执行 `tailscale down`）。macOS 冲突检查覆盖普通网卡与 `utun` 点对点网卡的 IPv4/IPv6 地址。

### 启动连接与自动重连

- **随应用启动**：创建或编辑网络时可启用「随应用启动连接」（与「设置 → 启动与窗口」同步）。每种组网后端各保留一个启动配置，独立于「登录时启动应用」开关。
- **自动重连**：每个网络默认启用「意外断开后自动重连」。更新或重启提权助手后，Xrose 会检查连接状态并自动重连（间隔最长 1 分钟）；手动断开、注销、删除配置或退出应用时停止重连。卡片处于「等待重连」时可随时取消。

## 设备发现与配置同步

组网卡片可展开「设备列表」，标出出口节点、子网路由、客户端类型、已知版本，以及实时直连/中继链路协议、物理端点、中继区域、延迟、丢包、NAT 类型、累计收发字节与 Taildrop 状态（Tailscale 公布主机密钥时显示 `Tailscale SSH`，对端广播 TailRemote 端口时显示「远程桌面」徽标，实际访问仍受访问策略约束）。悬浮在线设备行或在 `⋯` 菜单可执行以下快捷操作：

- **终端 SSH**：支持 Tailscale 与 EasyTier 设备；首次点击弹出参数确认框（用户名、端口及是否记住此设备设置，凭据偏好随配置文件加密保存），后续可直接按默认系统终端启动连接，也可在菜单重新修改配置。
- **Taildrop 文件传输**：支持向已连接的 Tailscale 在线设备发起系统多文件选择发送；双方均通过顶栏「后台任务」弹窗与系统通知实时呈现传输进度、速率与失败状态，支持发送中取消（`SendTaildropFiles` / `SubscribeTaildropInbox` 双向 gRPC 流），并在网络基础信息区提供「打开目录」与「标为已读」快捷入口（接收目录留空默认使用用户下载目录下的 `Taildrop` 文件夹）。
- **可选 TailRemote 远程桌面**：可从「设置 → 更新与备份」或组网页头「远程桌面 ▾」按需下载并校验官方 Release 压缩包，由默认浏览器访问对端桌面会话（地址可在菜单自定义覆盖）；同组网 Xrose 节点在线运行时自动广播监听端口，离线设备支持 Wake-on-LAN 唤醒。TailRemote 原生「Tailscale」页签依赖系统官方 Tailscale 客户端，无法检测 Xrose 内置用户态 Tailscale 端点；未安装官方客户端时，Xrose 启动 TailRemote 会自动开启其 `LAN / VPN` 直连模式（HTTP 端口 `7444`），经「远程桌面」入口打开时会自动在本地 `127.0.0.1` 建立带 `Host`/`Origin` 同步与按设备 Cookie 隔离的临时 HTTP 桥接，确保浏览器处于 Secure Context 并可在 EasyTier 虚拟局域网或 Tailscale 直连下跨网正常使用剪贴板等能力。

对已知地址的设备（含离线设备）可执行「探测设备」，结果在标签区显示 6 秒；已启用 WireGuard VPN 门户的 EasyTier 网络可在卡片与操作菜单直接查看并复制客户端配置文件。

两台运行支持发现的 Xrose 设备接入同一组网（且网络策略放行成员间 `TCP 46973`）后，即可点对点共享配置：

1. **发送端**：在网络卡片「⋯ → 共享配置」中勾选要分享的节点、节点订阅、组网配置或自定义规则。默认生成一次性「共享码」，也可选择「无认证」开启公开共享；两种模式均在 10 分钟后过期，期间可随时停止（提示：无认证模式下同组网成员均可接收其中包含的节点凭据、订阅地址与网络密钥）。
2. **接收端**：在发送设备行右侧选择「⋯ → 接收配置」，输入共享码（或直接接收无认证共享），在弹窗中逐项预览差异并选择性合并；新增项目默认勾选，冲突项可选择是否覆盖；确认后保存至本机。

**同步边界**：
- 组网配置同步网络名称、入口、控制端、密钥及远端子网（EasyTier 同步 P2P、路由偏好、IPv6 传输、TCP 加速、压缩、加密、MTU、MagicDNS 及 ACL 默认策略与规则；Tailscale 同步设备标签及 SSH 选项）；本机身份、静态 IPv4/IPv6 地址、发布子网、监听器、WireGuard 门户、X25519 私钥、ACL 分组密钥、Auth Key、控制面代理、出口、端口转发、自动重连与开机启动项由各端独立保留，正在连接的组网不会被覆盖。
- 自定义规则可连带规则分组与规则集同步；引用其他出站组时要求接收端存在同标识或唯一同名出站组。

## 出口、子网与端口转发

### 出口节点与工作模式

- **远端子网与本机子网**：远端子网支持逗号分隔 CIDR（不接受默认路由）；本机发布子网中 EasyTier 使用内置转发，Tailscale 使用用户态 endpoint，均无需改动宿主机 IP forwarding 开关。Tailscale 发布子网或出口仍需控制端批准。
- **三种独立模式**：本机直连保留本地阻止规则与 DNS；代理模式执行本地分流；组网模式让指定出口通过 TUN 接管系统流量，暂停本地代理分流与 Fake-IP。切换模式不删除规则、节点或出站组配置，恢复代理后继续使用原有设置。
- **选择系统出口**：连接组网后，在「节点」页、顶栏或托盘选择已发现的出口设备，进入组网模式，无需先加入手动出站组。远端可为官方 EasyTier/Tailscale 客户端或 Xrose。切换设备会短暂重连对应网络；只有网络与接管内核启动成功后才提交选择。此模式强制启用 TUN，暂停系统代理与 PAC，可在设置中选择是否允许访问本地 LAN。
- **保留分流出口**：网络配置中的出口地址与本地出站端口继续用于代理模式。配置未占用的 `1024–65535` 本地端口后生成「网络名 · 出口」节点，可加入出站组并被规则引用。系统出口设备与分流出口独立保存，退出组网模式后恢复已保存的分流出口。网关仅监听回环地址并使用随机认证，出口不可达时请求失败，不自动改为直连。
- **DNS 随出口**：组网模式默认为「随出口」。Tailscale 使用其端点 DNS；EasyTier 将启用了 MagicDNS 的后缀交给嵌入式解析器，外部 DNS 查询将明确上游（`1.1.1.1`）经出口发送，不使用本机系统解析器。远端 Xrose 启用出口分流后，可由其 DNS 策略处理查询。选择「自定义 DNS」时使用 DNS 页保存的服务器与域名匹配设置，查询仍经过出口；必须填写明确的服务器地址，本地 Fake-IP 保持暂停。
- **组网连接自身的流量**：系统接管为提权助手实际运行的组网进程添加精确路径直连规则，仅匹配系统 TUN 收到的该进程连接，保留其 P2P、打洞与控制通信；组网承载的应用业务仍按所选出口转发。进程路径仅从认证 IPC 获取并保存在运行时，不进入配置同步或设备快照。该方式依赖内核的进程识别；UDP 经用户态直连后可能改变 NAT 端口映射，切换接管后需重新确认打洞与中继行为，不等同于操作系统直接排除原始 socket。

### 远端 Xrose 出口分流

在网络配置中启用发布出口后，可选择「出口流量处理」：

- **直接转发**：按后端默认行为转发出口流量。
- **按规则分流**：使用远端 Xrose 当前活动配置的节点、出站组、路由规则与 DNS，启动独立出口策略进程。该服务不依赖远端主机当前处于直连、代理还是组网模式，也不复用其本机监听端口或系统代理。故障切换、延迟优先与吞吐优先出站组使用独立检查状态，在本机代理停止时继续检查与切换；检查与手动测速共享并发约束。更改活动配置后，按热重载设置校验并更新出口服务；更新失败保留原策略并报告错误。

当前运行边界：

- 远端流量不携带客户端进程身份，出口桥也不保留原始源地址；相应的进程和来源条件规则会跳过并产生警告。域名分流依赖出口 DNS 与协议识别；客户端自行使用加密 DNS、隐藏域名或直接访问 IP 时，可能只能匹配 IP、端口与默认动作。

- EasyTier 出口及其规则转发已支持 IPv4 与 IPv6 双栈 TCP/UDP，暂不支持 ICMP；规则转发的 IP 包（含 IPv4 分片重组）最大为 8192 字节，IPv6 策略转发拒绝携带扩展头的报文及零校验和 UDPv6 报文。「按规则分流」模式关闭入站 KCP/QUIC 加速，防止连接绕过分流策略。
- sing-box 可同时运行本机 TUN 与独立出口策略。Xray 的出口策略暂未实现物理上联网卡绑定，因此与本机 TUN 或组网模式并行时会明确报错，避免流量被再次捕获形成回环。
- 每个网络配置只有一个运行中的出口网关。远端分流服务正在引用某个网络的网关时，系统出口与该网络保存的分流出口必须指向同一设备；不同目标的切换会被拒绝。
- 请求经出口失败时不会改走直连；但助手或 TUN 进程崩溃后没有独立的持续断网保护，不等同于系统级断网保护（Kill Switch）。

### 双向端口转发

在组网卡片的「端口转发」标签页可配置两个方向的 TCP / UDP 规则（IPv6 地址需加方括号）：

- **本机 → 组网**：将本地地址/端口（`127.0.0.1` 仅限本机，`0.0.0.0` 向局域网开放）转发至目标组网设备的 IP 与端口。
- **组网 → 本机**：将本机虚拟地址上的指定服务端口转发至本机可达的服务（如 `127.0.0.1:8080` 或局域网服务），无需发布整个子网。EasyTier 与 Tailscale 均绑定已分配的虚拟 IPv4/IPv6 地址接收请求；访问需符合组网访问策略与本机防火墙规则。
- **TCP HTTP 重写（可选）**：启用后按 HTTP/1.1 反向代理处理连接，支持升级转发至上游 HTTPS（自动使用 `Host` 作为 SNI，可选跳过自签名证书校验）、重写 `Host`、同源同步 `Origin` / `Referer` 与 3xx `Location`、增删自定义请求与响应头、按规则隔离 `127.0.0.1` 不同端口的 Cookie，以及 `101 Switching Protocols`（WebSocket）双向透传。

> 两种方向均可在连接期间热更新（增删、修改或切换方向），不中断组网或已有其他规则连接，断开组网时释放监听并在下次连接时自动恢复。端口转发规则仅保存于本机，不参与配置同步。

## CLI 使用示例

所有调试与脚本操作建议配合隔离目录 `XROSE_HOME`（`save -` 从标准输入读取 JSON，避免密钥进入命令行历史）：

```powershell
$env:XROSE_HOME = "$env:TEMP\xrose-mesh-test"
xrose-cli mesh install
xrose-cli mesh check
xrose-cli mesh api-check
xrose-cli mesh save profile.json
xrose-cli mesh list
xrose-cli mesh connect <EasyTier-ID> <Tailscale-ID> --seconds 120
xrose-cli mesh use-exit <ID> <出口设备ID> --seconds 120
xrose-cli mesh status
xrose-cli mesh probe <ID> <设备IP>
xrose-cli mesh disconnect <ID>
xrose-cli mesh logout <ID>
xrose-cli mesh doctor
```

示例 JSON（仅使用虚构保留地址与占位密钥）：

```json
{
  "name": "测试网络",
  "provider": "easy_tier",
  "hostname": "xrose-test",
  "network_name": "example-network",
  "network_secret": "replace-in-private-file",
  "peers": ["tcp://192.0.2.1:11010"],
  "ipv4": "10.126.126.2/24",
  "remote_subnets": []
}
```

> `connect` 与 `use-exit` 在前台保持会话；`use-exit` 等待出口上线并成功接管系统流量，Ctrl+C 或到达时限后清理本次会话。已有其他 Xrose 会话管理同一网络时，先断开该会话再使用。`mode mesh` 恢复已保存的系统出口、确认启动结果后结束临时会话；持续运行使用 `mesh use-exit`。隔离测试提权助手时须使用同一 `XROSE_HOME`，避免身份目录混入正式环境。

## 路由、DNS 与安全边界

- **路由白名单与共存**：EasyTier 显式配置远端网段白名单；Tailscale 使用用户态 endpoint 与专用 TUN（地址 `10.255.253.1/30` 及 `fdfe:dcba:9877::1/126`，启动前校验冲突），其 `route_address` 仅包含 tailnet 范围与用户指定的远端网段，防止控制端下发路由直接改写系统路由表。
- **代理联动**：连接前与运行中持续校验接口网段、默认路由及双后端冲突。组网运行期间会自动为代理配置补充 TUN 排除、直连优先、PAC 绕过与 MagicDNS 规则，不影响原有的节点与路由配置。代理 TUN 重启引发的虚拟接口短暂空 DNS 变化不会误报，而已有解析器被外部修改或默认路由变动仍会严格告警。设置中的「TUN 严格路由」由用户控制，组网连接不会覆盖该选择。
- **用户态探测提示**：Tailscale 设备探测经自带 gRPC ping 完成；用户态转发业务建议以 TCP/UDP 连通性为准，不以系统 `ping` 的 ICMP 超时直接判定不可用。
- **MagicDNS 边界**：Tailscale DNS 在 Windows / Linux 监听 `127.0.0.153:53`，EasyTier 嵌入式 MagicDNS 监听 `127.0.0.154:53`，macOS 上均监听 `127.0.0.1:53`（端口占用时 EasyTier 提示警告并保持隧道连接）。仅针对完整组网域名后缀设置带归属记录的域名路由（不改动全局 DNS 或覆盖其他程序的 `/etc/resolver`），代理侧对相同后缀优先交由对应解析器处理而非 Fake-IP。正常退出及下次助手启动只清理 Xrose 自身归属的 DNS 规则。
- **进程与 IPC 隔离**：Windows 命名管道显式限制同用户 ACL 与 Medium 完整性标签，每次请求校验协议版本、调用者 PID、进程 SID 与随机会话凭证，并通过 Job Object 确保工作进程随助手退出；Unix 校验内核对端 UID/PID，工作进程置于独立进程组以便整体回收。
- **凭据脱敏**：SQLite 中的 `mesh_profiles` 全量加密保存；普通快照与日志不含网络密钥、Auth Key、X25519 私钥、ACL 分组密钥、WireGuard 门户私钥或临时登录链接，标准输出错误仅在内存中归类为脱敏诊断信息。

## 校验与冒烟测试

- **离线与配置校验**：单元测试覆盖配置转换、迁移、密钥脱敏、网段冲突与 DNS 归属约束，不依赖管理员权限、虚拟网卡或外网；`mesh check` 使用真实 sing-box 执行离线校验；`mesh api-check` 启动无网卡临时端点验证 gRPC 协议、无效凭证拒绝与状态订阅。
- **Windows 独立冒烟脚本**：
  - `scripts/mesh-smoke-windows.ps1`：以随机 `XROSE_HELPER_SOCKET` 与 TEMP 隔离目录运行独立组网验证（支持 `-ProbeAddresses`、`-ProbeTcpPort`、`-DnsName`、`-CrashOwner`），并在结束或异常退出时核对虚拟网卡、NRPT 规则、原有默认路由与 DNS 基线完好。
  - `scripts/tun-smoke-windows.ps1`：配合 `cargo run -p xrose-cli --example tun_smoke` 验证受限 TUN（`auto_route=false`、`dns_mode=disabled`）的助手代启、日志与异常退出回收。

> 注：以上受限测试不替代全流量代理 TUN、组网出口接管、跨网段真实流量及跨平台桌面环境的完整实机验收。离线配置与转发桥测试通过不表示已完成各平台的系统路由、DNS 和异常退出实机验证。

上游参考：[EasyTier](https://github.com/EasyTier/EasyTier/tree/v2.7.1/easytier) · [sing-box Tailscale](https://sing-box.sagernet.org/configuration/endpoint/tailscale/) · [Wintun](https://www.wintun.net/)
