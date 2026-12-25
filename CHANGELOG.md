# Changelog

Each release has a `## vX.Y.Z` section; the release workflow
(`.github/workflows/release-images.yml`) uses that section as the release
notes and refuses a version without one.

## Unreleased

- 「名单」新增 Dler AdBlock 面板，可查看近 24 小时的拦截排行、预览放行范围、设置时长和撤销例外。新订阅默认关闭 PCDN 拦截，升级保留已有订阅的行为。见[使用说明](docs/user/adblock.md)。
- 规则集更新会核对网关实际使用的内容和重载结果。手动更新可重试已有失败记录的规则集，批量更新合并派生请求。
- 修复同名换源、排队下载和导入时可能沿用旧来源凭据的问题。换源中断后，旧凭据仍只对原来源有效。
- 使用新功能前需更新宿主程序和已启用的嗅探服务。降级前先恢复兼容的网关规则，见[升级与回滚](docs/user/upgrade-rollback.md)。

## v1.0.13

本版加入局域网双栈分流、分时段流量统计和中继故障恢复改进。已有部署请先确认备份与备用管理通道。安装网关规则或重启透明转发服务时，现有连接可能短暂中断。

### 网关与分流

- 新增动态 LAN IPv6 前缀支持、RouterOS 双栈切换说明和用户态 RA 预检。可将识别到的境外 UDP STUN/TURN 连接指定到双栈地区组。
- 多中继控制器常驻运行，稳定时定期核对路由和 nftables。TCP 长期无回包会触发故障处理，恢复后先试流。业务下载持续达标时可暂缓主动测速。
- IPv4、IPv6 地址库分别从 misakaio/chnroutes2 和 mayaxcn/china-ip-list 更新。名单骤减时支持针对单一来源确认覆盖。
- 改善 WireGuard 在 IPv4 与 IPv6 端点间切换时的退避，回收已退出的测速实例。只修改规则域名或匹配方式时，也会刷新解析服务。

### 面板与日志

- 首页增加 IPv4、IPv6 字节占比，默认显示最近 24 小时用量，也能查看最近 60 秒和 7 天。统计未满窗口时显示实际覆盖时长。
- 拆分首屏资源并预压缩静态文件，精简概览数据，复用编译和防泄露检查结果。同一登录会话可在支持 SharedWorker 的浏览器中共用流量请求。
- 优化 TCP 转发计时、日志分页、设备汇总和落盘。修复连接日志清空后旧记录重新出现，以及关闭域名记录后删除失败的分段仍可能保留名字的问题。

### 运维与兼容

- 修复 WSS 预览和并发读取可能改写已保存凭据的问题。链路、监听端、拨号端必须匹配，材料不全时拒绝安装。
- 增加离线镜像构建与无引用镜像检查工具。升级后按[升级与回滚指南](https://github.com/radowitz/Meridian/blob/v1.0.13/docs/user/upgrade-rollback.md)核对待部署差异和运行进程，旧版计数器无法补出历史协议占比。
- 先确认客户端的 IPv6 默认路由经过 Meridian，再启用「客户端 IPv6 经本网关」。参阅 [RouterOS 双栈指南](https://github.com/radowitz/Meridian/blob/v1.0.13/docs/user/lan-dual-stack.md)。
- 同一份拓扑仍应避免多标签同时编辑。WebRTC 分流仅覆盖能识别的连接，浏览器的本地候选地址仍需单独核对。

### 源码与许可

镜像基于 Debian 13，系统包源码可从 [Debian 源码库](https://sources.debian.org/) 和 [Debian 快照归档](https://snapshot.debian.org/) 查阅。随镜像分发的 SmartDNS 使用 [Release48.4](https://github.com/pymumu/smartdns/tree/21c940edc65520849ba03544c5cf8d9cf326e680)。对应源码与 GPL-3.0 全文见本次发布附件。其他组件见[第三方声明](https://github.com/radowitz/Meridian/blob/v1.0.13/THIRD_PARTY_NOTICES.md)。

## v1.0.12

面板整体换了新外观，日常操作也顺手了很多，电脑和手机都适用。

- 新外观：页面顶部的「灵动岛」一眼看到现在走哪条线路、网关有没有同步、防泄露是否正常，进入不同页面会显示这一页的关键数字；底部是新的玻璃质感导航栏（概览、拓扑、出口、日志），其余页面在「全部」（电脑上按 ⌘K）里。深色、浅色都重新调过配色、字号和间距。
- 网站走错出口时更好查：连接日志、解析日志里点开一条记录，可以直接「测它命中哪条规则」或「为这个名字新建规则」；规则和去向都能点过去修改；分流规则可以按中文去向搜索。
- 部署更放心：任何页面的顶部都能看到「有几个节点待部署」「自动部署进行到第几台」「部署已暂停」；回滚前写明会回到哪个版本、是哪天的快照，两个页面同时点回滚也不会来回切换；部署页右上角可以直接回滚。
- 新服务器变成出口少走弯路：服务器连接测试一通过就能「作为新出口加入拓扑」，新出口可以一键连到所有枢纽，没加入地区组时出口页会直接展开提示你加入。
- 防误操作、防丢输入：危险操作的确认框默认停在「取消」；编辑到一半关闭、后退、刷新或切页都会先问；只显示一次的远程接入配置打开时离开页面也会先问；关闭远程接入总开关前会确认。
- 手机上更好用：防泄露异常等告警始终排在顶部最前；拓扑有节点和链路列表可直接点选；看不到鼠标提示的地方点一下就能看原因；日志每页 20 条、筛选和看到第几页都会记住，返回或刷新不会丢；新设备的配置可以直接用系统分享发给家人。
- 概览：网速、出口、国内中继、连接状态排版更整齐；出口延迟没测过时可以就地「测延迟」；远程接入显示在线设备名。
- 已知限制：同一份拓扑或同一个出口的解析设置不要在两个浏览器页面里同时修改，后保存的会覆盖先保存的。

## v1.0.11

- 拓扑图更清爽：有两个以上枢纽时，枢纽框成一组，每个出口只画一条线连过去；出口卡片右上角的小圆点分别表示到各枢纽的链路是已启用、走 Mesh、待命/停用还是异常，点圆点打开那条链路。
- 鼠标指到出口（或点选它）才亮出它的全部链路和说明文字；平时没在用的 Mesh 备用收起，右上角「显示待命」可以展开。
- 出口详情里新增「关联链路」，一点就进对应链路；「自动排列」让出口按地区排成一列、主枢纽在上。
- 枢纽更新路由失败时，画布和圆点会显示为异常，不再显示为正常。

## v1.0.10

- 出口可以装在 Alpine Linux 上了（3.19 及更新，包括只有 200MB 内存的 LXC 小鸡）。在拓扑里把出口的「服务器系统」选成 Alpine 即可；它只能直连枢纽，不支持 Mesh、WSS 和外部 SOCKS 承载。服务器上要先装好 bash 和 iproute2（apk add bash iproute2），预检会核对。
- 国内中继连不上的境外服务器，面板现在可以经香港等地的受管枢纽跳转去管理它。
- 撤回 Alpine 出口时，没能完全撤掉的服务会如实列为残留，不会报成功。

## v1.0.9

- 远程接入新增「允许接入设备互相访问」开关，默认关闭。打开并安装到网关后，连回家的设备之间可以互相访问，比如在外面用笔记本访问另一台也连着回家的电脑。
- 「只连家里」模式的设备在开关打开后要重新生成配置，面板会把需要的设备标出来；「全部流量」模式的设备不受影响。

## v1.0.8

- 新图标：一个带经线的地球，浏览器标签页、面板左上角和项目主页统一使用。
- 概览打开就能看到每个地区组正在用哪个出口、延迟多少，不再显示「实际未知」；隧道卡片不再把已经删掉的旧检查项当成故障。
- 部署页更简洁：上面三张卡片说明网关、远端节点和上次部署的情况，其余内容收起；有改动时右上角直接显示「按顺序部署 N 个节点」，确认框会写明要安装哪几台，名单以外的节点不会被安装。
- 分流规则和拓扑的保存栏都放在页面顶部，没有改动时只占一行。
- 防止误操作：放弃修改、删除解析账户、在有未保存修改时锁定面板，都会先问一句。
- 连接日志的去向显示地区组和出口的名字；时间统一显示为「2026-11-24 23:50:41」这样的格式，「几分钟前」会自动更新。
- 其他细节：解析上游的输入框有了字段名，备选出口延迟带上单位，保存后都有提示，登录输错密码时不再清空用户名。

## v1.0.7

- 出口页改成一张表：每个地区组一行，直接看到正在用哪个出口、延迟多少和备选出口；成员顺序和枢纽细节点开才显示，排查信息放在页面底部的「诊断」。
- 左侧菜单从 15 项减到 11 项：三个日志页合成「日志」，名单和解析设置合成「解析与名单」，服务器和密钥合成「服务器与密钥」，页面顶部用标签切换。原来的地址和收藏照常能用。
- 部署页更短：WSS 证书、当前安装和撤回网关收进一个折叠区。
- 快速跳转可以按菜单上的组名搜索。

## v1.0.6

- 面板打字更顺手：分流规则、连接日志、解析日志的搜索框不再卡顿；编辑拓扑时输入也更流畅。
- 界面更清爽：标题更轻，卡片和表格改为圆角、柔和阴影；成功、警告、错误提示的底色不再发灰。
- 连接日志的实时连接表更整齐：判断依据收进展开详情，整页只有一个暂停按钮。
- 修复改分流规则后提示「未自动生效」的问题：开启远程接入的网关，规则保存后又能自动生效了。
- 操作反馈更明确：清空日志、修改规则后有提示；删除 Hosts 记录和部署记录前先确认；规则、地区组、服务器编辑框按回车即可提交。
- 出口页各地区默认展开；远端服务器的操作统一叫「下发」，网关叫「安装」，整个流程叫「部署」。

## v1.0.5

- 网关新增 DNS 缓存和 Hosts 管理。
- 连接日志查询更快，可主动断开连接；网关事件触发自动刷新，实时刷新默认开启。
- 正在转发的连接每秒刷新，显示每条连接的实时上传、下载速度和累计流量，可按速度或流量排序。
- 连接日志可从 DHCP 租约和反向 DNS 识别设备名，按手动备注、主机名、IP 的顺序显示。

## v1.0.4

- 受管出口支持保存并自动部署。面板展示逐节点进度、阻断原因、SSH 限流倒计时和自动修复记录。
- 新建的非 NAT 受管 WireGuard 链路可自动分配端口。预检发现自动分配的端口冲突时可换端口并复检，MTU 超过上联承载能力时可采用预检建议值。
- 自动部署可有限重试暂时性 SSH 故障和过期预检。安装结果不明时先复核服务器记录，确认已安装后继续。
- 优化导航、拓扑编辑栏、出口列表和窄屏操作。延迟与丢包分开显示，延迟色块区分较低、中等、较高、过期和无响应。
- 首页网速图支持查看同一时刻的上传和下载。采集暂停时保留历史和空档，国内外累计流量显示可用的起始采样时间。

## v1.0.3

- 重写面板布局和常用操作，加入键盘快速跳转、出口筛选和部署章节导航。
- 首页网速每秒更新，显示最近 60 秒曲线，持久保存国内和境外累计流量。
- 出口显示直连与 Mesh 的当前选择、延迟、丢包和切换原因。双路零丢包时，Mesh 延迟低至少 5% 可触发质量切换。
- 支持已永久退役节点的 Mesh 离线撤回，以及拓扑保存后的自动检测、预检和按序下发。
- 预检可识别旧 Mesh 回程路由残留，自动部署可重试受阻的预检并复用仍有效的结果。
- 名单支持定时更新，关键词无匹配单独展示。编译后的解析路径默认收起。
- 部署页独立显示当前待安装节点和上次应用快照差异，队列为空时提示无待部署节点。

## v1.0.2

- Exits page measures gateway-to-exit TCP handshake latency through the
  selected tunnel, shows results beside region-group members, and labels
  external SOCKS measurements as reaching the carrier resolver.
- Clarifies missing region-group health reports and keeps historical sniff
  targets outside the current monitoring scope out of current alerts.

## v1.0.1

- Lists page shows every rule-set (entries, last update, state, error) with
  per-set and bulk updates; failed rule-set fetches retry after 5/15/60
  minutes instead of waiting a full interval.
- Sniff self-check no longer blocks installs on slow exit resolvers: UDP
  timeout with TCP 53 reachable is a warning, the query timeout is 5 s, and
  a bare SERVFAIL header counts as an answer.
- `install.sh`: picks the panel image from an archive that also carries
  SmartDNS instead of the first image `docker load` lists.

## v1.0.0

First public release.

- Policy rules survive `systemd-networkd` restarts (e.g. a systemd upgrade by
  unattended-upgrades): nodes and the gateway get a networkd drop-in, failover
  loops re-install missing rules, preflight warns when the drop-in is missing.
- DNS journal no longer loses records when a rotated audit file's inode is
  reused.
- SSH through a relay: a refusal sent before the version exchange is read and
  reported as rate limiting instead of an early close.
- One-command gateway install (`deploy/debian/install.sh`): prebuilt image by
  version, image archive or local build; management firewall for the panel
  port (IPv4/IPv6, Docker port rules); safe to re-run.
- One-command upgrade and rollback (`deploy/debian/upgrade.sh`,
  `deploy/debian/rollback.sh`) with volume backups and automatic rollback on a
  failed health check; `deploy/debian/api.sh` for API calls from the gateway.
- Multi-arch (amd64/arm64) image workflow definition, manual and build-only by
  default.
