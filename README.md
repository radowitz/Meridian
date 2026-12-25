<p align="center"><img src="docs/assets/logo.svg" width="88" alt="Meridian 图标"></p>

<h1 align="center">Meridian</h1>

<p align="center">自托管的局域网分流网关。国内流量直连，境外流量按规则走自有出口。隧道不可用时，网关拦截应走隧道的流量。</p>

<p align="center">简体中文 · <a href="README.en.md">English</a> · 许可 <code>AGPL-3.0-only</code></p>

## 为什么用它

- **从一台设备开始。** 把测试设备的 IPv4 网关和 DNS 指向 Meridian 即可试用。接管 IPv6 还需要配置客户端默认路由，见 [RouterOS 双栈指南](docs/user/lan-dual-stack.md)。
- **看清流量去向。** 概览默认显示最近 24 小时用量，可切换到最近 60 秒或 7 天，查看国内、境外流量和 IPv4、IPv6 字节占比。连接日志可查命中规则和实际去向。
- **自动切换线路。** 多中继按路径质量分担新连接。即使 ping 正常，持续发送 TCP 却收不到回包的线路也会被降权或剔除。恢复时先试流，再逐步增加权重。
- **分步部署。** 在面板维护拓扑、分流规则和出口，先预检再按顺序下发。预览不会用未保存的拓扑替换 WSS 证书和路径。

[快速上手](#快速上手) · [升级与回滚](docs/user/upgrade-rollback.md) · [更新记录](CHANGELOG.md) · [性能实测](docs/performance-local.md)

```mermaid
flowchart LR
  dev["局域网设备<br/>网关和 DNS 指向 Meridian"] --> gw["Meridian 网关<br/>Debian 13"]
  gw -->|"国内名单 / chnroute"| rt["家里路由器"] --> cn["国内互联网"]
  gw -->|"WireGuard（UDP / WSS）"| mid["可选：国内中继 → 枢纽 / 专线"]
  mid --> ex["境外出口（按地区分组）"]
  gw -.->|"直连出口模板"| ex
  ex --> net["境外互联网"]
```

## 界面一览

面板是一个网页，电脑和手机都能用，深色、浅色跟随系统，也可以手动切换。截图来自面板自带的演示数据（合成的拓扑和设备），不是真实网关。

- **顶部灵动岛**：一眼看到现在走哪条线路、网关有没有同步、防泄露是否正常；有待部署的改动、部署进行中或出现告警时，会在旁边多出一颗胶囊，点一下就到对应页面。进入不同页面，灵动岛会换成这一页的关键数字，比如「14 个节点 · 21 条链路」「7/7 地区组连通」。
- **底部导航**：玻璃质感的导航栏放最常用的概览、拓扑、出口、日志；其余页面在「全部」里，电脑上按 ⌘K（Ctrl+K）随时搜索打开。
- **为排查而设计**：日志里点开一条连接，就能看到它命中的规则和去向，一键测命中或为这个域名新建规则；危险操作默认停在「取消」，编辑到一半离开会先问你。
- **手机也好用**：表格自动变成卡片，拓扑有节点和链路列表可直接点选，告警永远排在顶栏最前。

<p align="center"><img src="docs/assets/ui/overview-dark.png" width="100%" alt="概览（深色）：灵动岛、网速、出口、国内中继和连接状态"></p>

| 浅色概览 | 拓扑 |
|---|---|
| <img src="docs/assets/ui/overview-light.png" alt="概览（浅色）"> | <img src="docs/assets/ui/topology-dark.png" alt="拓扑：网关、中继、枢纽组和各出口，圆点表示到各枢纽的链路状态"> |
| **出口与地区组** | **连接日志** |
| <img src="docs/assets/ui/exits-light.png" alt="出口：枢纽运行状态、国内中继分担和各地区组"> | <img src="docs/assets/ui/conn-log-dark.png" alt="连接日志：正在转发的连接和历史记录，可按去向、结果、名字筛选"> |
| **部署** | **⌘K 命令面板** |
| <img src="docs/assets/ui/deploy-light.png" alt="部署：网关、远端节点、待安装的改动和自动部署"> | <img src="docs/assets/ui/palette-dark.png" alt="命令面板：搜索并打开任意页面"> |

<p align="center">
  <img src="docs/assets/ui/phone-overview.png" width="30%" alt="手机：概览">
  <img src="docs/assets/ui/phone-topology.png" width="30%" alt="手机：拓扑">
  <img src="docs/assets/ui/phone-exits.png" width="30%" alt="手机：出口">
</p>

## 支持哪些形态

首次配置向导有四种模板，每种一张图见 [docs/user/topologies.md](docs/user/topologies.md)：

| 模板 | 路径 | 适合 |
|---|---|---|
| 直连出口 | 网关 → 出口 | 出口到家里的线路本身就够好 |
| 单中继 | 网关 → 国内服务器（兼枢纽）→ 出口 | 需要一跳国内中转 |
| 中继 + 枢纽 | 网关 → 中继 → 枢纽 → 出口，可选备用枢纽（网关经 WSS 直拨，或经一组备用中继） | 多出口、需要备用路径 |
| 专线 | 网关 → 中继 → 专线（受管主枢纽）→ 出口，可选备用枢纽 | 有专线的情况 |

## 能力与原理

```
局域网设备 ─┬─ DNS（53/853 一律劫持）→ SmartDNS 按规则解析，答案写进该规则的 nftset
            └─ 连接 → nft 按规则顺序查集合 → 打 fwmark
                 ├─ 国内 → 家里路由器直连
                 ├─ 出口 / 地区组 → 改写源地址 → WireGuard → 中继 / 枢纽按源地址选出口
                 ├─ 拒绝 → RST / ICMP 不可达
                 └─ 分不出类 / 隧道不通 → 黑洞
```

- **分流**：有序规则列表，第一条命中决定去向（地区组、出口、直连、拒绝），之后是国内名单、chnroute、默认组。网关按 DNS 学到的地址分类。
- **按域名嗅探**（可选）：从 TLS SNI / HTTP `Host` 读名字再选去向，设备绕开网关 DNS 时也能按名字分流。
- **双栈与防泄露。** 支持固定或动态 LAN IPv6 前缀。默认抑制隧道域名的 AAAA。确认客户端 IPv6 默认路由经过网关后，可为支持 IPv6 的目标放行 AAAA。设备的其他网关、加密 DNS 和本地地址仍需单独检查。
- **WebRTC。** 可通过 `settings.webrtc_group` 把能识别的境外 UDP STUN/TURN 连接送到指定双栈地区组。浏览器本地候选、加密中继和其他未识别连接仍有边界，见 [WebRTC 出口](docs/architecture.md#webrtc-出口)。
- **传输与切换。** 支持 UDP 和 WSS。常驻控制器根据可达性、TCP 回包和测速分配新连接。持续的业务下载足以证明线路健康时，可暂缓一次到期测速，最长间隔为四个配置周期。
- **Cloudflare Mesh**（可选）：枢纽可在到同一出口的直连与 Mesh 之间切换。出口页显示当前承载链路、延迟、丢包和切换原因。
- **解锁探测**：从指定出口探测平台，按地区推荐出口，确认后采用。见 [docs/unlock-methods.md](docs/unlock-methods.md)。
- **日志与接入。** 查看[连接、解析和链路日志](docs/logging.md)，通过 [WireGuard 远程接入](docs/remote-access.md)使用家中的分流规则。
- **广告拦截与误拦排查。** 使用 Dler AdBlock 时，在「名单 → 广告拦截」查看近 24 小时的拒绝记录，核对域名范围后临时或永久放行。可单独关闭 PCDN 拦截，保留其他广告规则。见[配置和排查示例](docs/user/adblock.md)。
- **名单更新。** 默认 IPv4 地址库来自 [chnroutes2](https://github.com/misakaio/chnroutes2)，IPv6 来自 [china-ip-list](https://github.com/mayaxcn/china-ip-list)。遇到条目骤减，可核对来源和数量后单次确认覆盖，见[常见问题](docs/user/faq.md#名单骤减时怎么处理)。
- **安装安全**：只读预检、事务式安装与回滚、撤回；下发二进制的版本与 SHA-256 固定在 `internal/artifacts/artifacts.lock`。

细节见 [架构](docs/architecture.md)。

## 快速上手

在已有静态局域网地址的 Debian 13 主机上运行。支持 amd64 和 arm64。下例从当前源码构建，先把文档地址 `192.0.2.88` 换成网关的实际地址。

```sh
git clone https://github.com/radowitz/Meridian.git && cd Meridian
sudo bash deploy/debian/install.sh --lan-addr 192.0.2.88 --build
sudo docker compose -f deploy/docker-compose.yml exec meridian meridian setup-code
```

在局域网浏览器打开 `http://192.0.2.88:8787`，用一次性初始化码创建管理员。按[快速上手](docs/user/quickstart.md)添加服务器，核对指纹，预检后部署。

如果使用[已发布镜像](https://github.com/radowitz/Meridian/releases)，把 `--build` 换成对应的 `--version` 参数。预构建镜像只包含该版本的功能。已有部署请先阅读[升级与回滚](docs/user/upgrade-rollback.md)。

## 文档

用户文档（[docs/user/](docs/user/)）：

- [快速上手](docs/user/quickstart.md)
- [拓扑模板](docs/user/topologies.md)
- [RouterOS 局域网双栈](docs/user/lan-dual-stack.md)
- [安装网关](docs/user/install.md)
- [升级与回滚](docs/user/upgrade-rollback.md)
- [安全模型](docs/user/security.md)
- [常见问题](docs/user/faq.md)：NAT 端口转发、UDP 被封、MTU、SSH 限速与跳转管理、IPv6
- [排错](docs/user/troubleshooting.md)：预检报告、链路日志

参考与开发文档：[架构](docs/architecture.md)、[安装参考手册](docs/install-debian13.md)、[验收清单](docs/verification.md)、[日志](docs/logging.md)、[远程接入](docs/remote-access.md)、[解锁探测](docs/unlock-methods.md)、[测试设备](docs/test-device.md)、[mihomo 配置导入](docs/mihomo-import.md)。

## 安全提示

面板握有**全部服务器的 SSH 凭据**，并能经宿主代理以 root 改动网关的数据面：拿到面板管理员权限就等于拿到所有服务器。面板没有默认口令，只监听确认过的局域网地址，宿主防火墙只放行局域网；凭据只靠文件权限保护，没有静态加密。不要把面板端口转发到公网。详见 [docs/user/security.md](docs/user/security.md)。

## 验证程度

GitHub Actions 运行 Go 和面板回归测试，部分数据面还使用 Linux 网络命名空间测试。真实环境验收请使用 [验收清单](docs/verification.md)，核对自己的网关、出口和故障切换路径。

## 开发

```sh
go test ./...                     # netns 测试需要 Linux root 和 MERIDIAN_NETNS_TEST=1，这里跳过
npm --prefix web ci
npm --prefix web test             # 面板用例（vitest，假 API）
npm --prefix web run build        # 类型检查 + 打包
MERIDIAN_BIND=127.0.0.1:8787 MERIDIAN_DATA=/tmp/meridian MERIDIAN_WEB_DIR=web/dist go run ./cmd/meridian
```

示例使用文档地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`、`example.invalid`）。公网地址判定测试还会用公开 DNS 地址作为输入。请勿提交实际部署的地址、密钥或令牌。

## 许可

Meridian 以 **AGPL-3.0-only**（SPDX: `AGPL-3.0-only`）发布，全文见 [LICENSE](LICENSE)。修改后通过网络向他人提供面板时，须向这些用户提供对应源码。面板打包和下发的第三方组件（其中 SmartDNS 是 GPL-3.0）及其许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

