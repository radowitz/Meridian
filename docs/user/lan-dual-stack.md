# RouterOS 与 Meridian 局域网双栈

本文使用文档专用网段。示例中的 RouterOS 地址为 `192.0.2.1`，Meridian 为 `192.0.2.88/24`。操作时请替换成实际局域网地址。两台设备接在同一个 LAN。RouterOS 仍管理 DHCPv4、运营商 DHCPv6-PD 和公网前缀通告。Meridian 按现有规则、`chnroute` 和 `chnroute6` 分流。国内流量走 RouterOS。境外 IPv6 先转换为出口或地区组的隧道中转地址，再由 WireGuard 承载。出口缺少 IPv6 时，相关域名按现有 DNS 策略回落到 IPv4。

## 切换

1. 备份 RouterOS 配置与 Meridian 上一次安装的拓扑。预留可直接访问两台设备的有线管理终端。先把 Meridian 的 LAN IPv4 固定在 DHCP 池之外，保留其自身 IPv4 默认路由经 `192.0.2.1`。
2. 在 Meridian 填写实际 LAN 网卡、上述 IPv4 地址和 RouterOS bridge 的实际 IPv6 链路本地地址。清空静态 IPv6 前缀，打开「动态局域网 IPv6」，保留「客户端 IPv6 经本网关」为关闭，应用到 Meridian。LAN 在 Linux 主路由表中应有 RouterOS 通告的公网前缀直连路由。
3. 在 RouterOS 的现有 `192.0.2.0/24` DHCP 网络条目中，把 `gateway` 和 `dns-server` 都设为 `192.0.2.88`，保留网段和地址池。测试终端更新租约后，先验证 IPv4 国内和境外出口，以及远程接入。 [RouterOS DHCP 文档](https://help.mikrotik.com/docs/spaces/ROS/pages/24805500/DHCP)
4. 在 Meridian 安装并配置 `radvd`。把下面的 `eth0` 替换成实际 LAN 网卡。先用 `radvd --configtest` 校验；Meridian 服务、LAN IPv6、国内 IPv6 出口和 WireGuard 均就绪后再启用 `radvd`。把服务安排在 `meridian.service` 成功启动之后。 [Debian radvd.conf 手册](https://manpages.debian.org/trixie/radvd/radvd.conf.5.en.html)

   ```conf
   interface eth0 {
       AdvSendAdvert on;
       MaxRtrAdvInterval 30;
       MinRtrAdvInterval 10;
       AdvDefaultPreference high;
       AdvDefaultLifetime 180;
       RemoveAdvOnExit on;
   };
   ```

   可以用 `systemctl edit radvd.service` 添加以下依赖。仅在试验终端验证通过后设为开机启动。

   ```ini
   [Unit]
   Requires=meridian.service
   After=meridian.service
   PartOf=meridian.service
   ```

5. 在 RouterOS 的 LAN → WAN 转发入口限制客户端直接绕过。根据现有规则顺序，在会提前放行的规则之前，按正确的 LAN bridge、WAN 接口列表和 Meridian 实际 MAC 拦截该 LAN 直达 WAN 且源 MAC 不是 Meridian 的 IPv6 数据流。保留现有 WAN 入站保护、PD、ND、必要 ICMPv6 和远程接入的端口转发。核对规则计数，覆盖已建立的直出流量，并在 RouterOS 的 LAN 输出阻止 ICMPv6 Redirect（类型 137）。IPv4 需要强制走 Meridian 时，在相应的 IPv4 转发路径做同样限制，核对并处理适用的 FastTrack。MAC 限制适用于受信 LAN。若客户端可能伪造 MAC 或另发 RA，需要在接入交换机实施源地址与 RA 门控。 [RouterOS 防火墙匹配器](https://help.mikrotik.com/docs/spaces/ROS/pages/250708064/Common%20Firewall%20Matchers%20and%20Actions)
6. RouterOS 的该 LAN ND 实例继续通告 PD 下发的 /64，保留 PIO 的 on-link 和 autonomous 标志，把 Router Lifetime 设为 `none`（通告线上值为零）。关闭该 LAN 的 RouterOS RDNSS 广告，并确认同一 LAN 上没有另一条 ND 实例或 DHCPv6 下发其他 DNS。客户端可通过 IPv4 向 `192.0.2.88` 请求 AAAA 记录。RouterOS WAN 的 PD 和默认路由继续使用原配置。确认 RouterOS 的默认路由没有通过 LAN 学到 Meridian。如果 Meridian 宿主机的本地流量需要 IPv6 上网，在其网络管理器中为宿主机的主路由表配置经 RouterOS 链路本地地址的默认路由。 [RouterOS IPv6 ND 文档](https://help.mikrotik.com/docs/spaces/ROS/pages/40992815/IPv6%2BNeighbor%2BDiscovery)
7. 用新接入的终端和更新过租约的终端核对两族默认路由、DNS、国内原生出口和境外隧道出口。确认手工把 IPv6 下一跳指向 RouterOS 后也无法直接出 WAN。临时断开受测出口的隧道，确认境外 IPv6 失败，国内仍通。随后恢复隧道，测试出口 IPv6，并确认远程访问所用的真实连接仍可用。只有这些检查通过后，才启用「客户端 IPv6 经本网关」以恢复有 IPv6 出口的境外域名的 AAAA。

PD 更换时，Meridian 使用系统根据 PIO 有效期维护的主表直连路由。隧道回包在旧直连路由消失后无法借主表默认路由返回 RouterOS。旧地址上的连接可能中断，客户端需收到新前缀。检查前缀变化时旧通告的有效期和新地址实际生效时间。远程接入仍使用原有 mra 地址池和隧道配置。动态模式不会将运营商前缀发布成远程客户端的 AllowedIPs。从 mra 主动访问局域网服务时，继续使用已有的局域网 IPv4 地址。动态公网 IPv6 前缀暂未用于 mra 到局域网服务的分流。

## 回滚

先关闭「客户端 IPv6 经本网关」并应用，随后停用 Meridian 的 `radvd`。确认客户端缓存的默认路由已经收到撤销通告或自然过期。手动清理动态模式新增的 Linux 路由规则，再安装上一份 Meridian 拓扑。

```bash
while ip -6 rule del priority 17099 to 2000::/3 fwmark 0x64 lookup 103 2>/dev/null; do :; done
while ip -6 rule del priority 17101 to 2000::/3 lookup main suppress_prefixlength 0 2>/dev/null; do :; done
while ip -6 rule del priority 17102 to 2000::/3 unreachable 2>/dev/null; do :; done
ip -6 route flush table 103
```

在 RouterOS 恢复原 DHCP 网关和 DNS、原 ND Router Lifetime 和原 RDNSS，再按原配置撤回本次新增的转发限制。若恢复 RouterOS 直连，先关闭境外 AAAA，并确认客户端已刷新 DNS 缓存。最后更新客户端租约并重新验证 IPv4、IPv6 和远程接入。
