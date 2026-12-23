// Package verify is the panel's leak checklist.
//
// Every item carries a Scope that says what kind of evidence could ever
// back it, and the status never claims more than that evidence:
//
//   - ScopeAutomated: automated regression. CheckBundle reads the generated
//     configuration (and go test runs the same code). Pass means "the
//     generated text contains this rule". It does not show the rule is
//     loaded on a host, and it is never evidence that nothing leaks.
//   - ScopeIntegration: isolated Linux integration evidence (netns test,
//     deploy/verify-*.sh, meridian-verify.sh on the gateway). The panel does
//     not run these, so they are always Unknown here until someone runs them
//     and archives the log.
//   - ScopeHuman: human sign-off on a real client, on ROS, with a tunnel cut
//     or a packet capture. Always PendingSignoff here.
//   - ScopeLimitation: documented limits, status KnownLimitation.
package verify

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/radowitz/meridian/internal/model"
)

const (
	Pass            = "pass"
	Fail            = "fail"
	KnownLimitation = "known_limitation"
	Skip            = "skip"
	// Unknown: the check exists but was not executed; no result.
	Unknown = "unknown"
	// PendingSignoff: needs a human with a real client, ROS or a capture.
	PendingSignoff = "pending_signoff"
)

const (
	ScopeAutomated   = "automated"
	ScopeIntegration = "integration"
	ScopeHuman       = "human"
	ScopeLimitation  = "limitation"
)

// Item is one checklist row.
type Item struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Scope  string `json:"scope"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// CheckBundle inspects a compiled topology. files is the bundle map.
func CheckBundle(t model.Topology, files map[string]string) []Item {
	gw := file(files, "nodes/gw/")
	gwp := gatewayPrefix(t)
	var auto []Item
	auto = append(auto, sysctlItems(gw)...)
	auto = append(auto, noRadvdItem(t, files, gwp))
	auto = append(auto, sameSubnetItem(t))
	auto = append(auto, nftItems(gw)...)
	auto = append(auto, routeItems(t, gw)...)
	auto = append(auto, iifRuleItem(t, files, gwp))
	auto = append(auto, meshItems(files)...)
	auto = append(auto, nat64Item(files))
	auto = append(auto, pureV6Item(t, files))
	auto = append(auto, groupMarksItem(files, gwp))
	auto = append(auto, bootGuardItem(files, gwp))
	auto = append(auto, chnrouteReaddItem(files, gwp))
	auto = append(auto, keyPlaceholderItem(files))
	auto = append(auto, remoteAccessItem(t, files, gwp))
	auto = append(auto, resolverItems(t, files, gwp)...)
	auto = append(auto, sniffItem(t, files, gwp))
	items := make([]Item, 0, len(auto)+24)
	for _, it := range auto {
		it.Scope = ScopeAutomated
		items = append(items, it)
	}
	items = append(items, integrationItems()...)
	items = append(items, humanItems(t)...)
	if t.RemoteAccess.Active() {
		items = append(items, remoteHumanItems(t)...)
	}
	if t.SniffOn() {
		items = append(items, sniffOtherItems()...)
	}
	items = append(items,
		Item{
			ID: "webrtc_host_gua", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "WebRTC host 候选里的运营商 GUA",
			Detail: "测试机继续使用 ROS 通告的 /64 时，host 候选仍可能出现家庭 GUA。这是单前缀 SLAAC 的限制，不是 srflx 走错出口。要去掉它，只能让测试机不用 GUA、改用 ULA 再在出口做 NAT66，国内 IPv6 就不再端到端。验收时只要求 srflx 是出口地址。",
		},
		Item{
			ID: "doh_not_exhaustive", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "DoH 清单不是绝对防护",
			Detail: "只拒绝已知公共解析器的 443，并让已知 DoH 域名返回 SOA。非常见的 DoH 地址仍可能绕过。",
		},
		Item{
			ID: "secrets_at_rest", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "凭据库只靠文件权限保护",
			Detail: "SSH 密码和私钥、口令、Cloudflare 令牌、WireGuard 私钥和预共享密钥存放在 meridian-secrets 卷里（目录 0700、文件 0600），没有静态加密。能以 root 读取宿主或 Docker 卷的人能读到它们。",
		},
	)
	if t.RemoteAccess.Active() {
		items = append(items, Item{
			ID: "remote_home_mode", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "远程接入「仅回家」模式不保护设备的上网流量",
			Detail: "仅回家模式下客户端只把家里的网段和网关 DNS 交给隧道，其余上网流量走手机自己的网络，不经过 Meridian 的分流、出口和防泄露规则。",
		})
	}
	return items
}

// gatewayPrefix is the bundle directory of the gateway node.
func gatewayPrefix(t model.Topology) string {
	for _, n := range t.Nodes {
		if n.Role == model.RoleGateway {
			return "nodes/" + n.ID + "/"
		}
	}
	return "nodes/gw/"
}

var (
	reGroupHeader = regexp.MustCompile(`(?m)^# group (\S+) mark (0x[0-9a-f]+)`)
	reMarkSet     = regexp.MustCompile(`meta mark set (0x[0-9a-f]+)`)
	reGuardRange  = regexp.MustCompile(`meta mark (0x[0-9a-f]+)-(0x[0-9a-f]+) oifname`)
)

// groupMarksItem: every mark the classifier sets and every region-group
// mark has a v4 and v6 lookup-102 rule with an unreachable behind it in
// the gateway's routes script, and lies inside the guard's exit range.
func groupMarksItem(files map[string]string, gwp string) Item {
	const id, title = "group_marks_routed", "出口与地区组标记都有策略路由和兜底"
	routes := files[gwp+"usr/local/sbin/meridian-routes.sh"]
	nft := files[gwp+"etc/nftables.d/meridian.nft"]
	marks := map[string]string{}
	for _, m := range reGroupHeader.FindAllStringSubmatch(nft, -1) {
		marks[m[2]] = "地区组 " + m[1]
	}
	for _, m := range reMarkSet.FindAllStringSubmatch(nft, -1) {
		// 0x64 is the home uplink, 0x65 the reject mark (dropped in
		// forward, never routed), 0 "unclassified": none is an exit mark.
		if m[1] != "0x64" && m[1] != "0x65" && m[1] != "0x00000000" && marks[m[1]] == "" {
			marks[m[1]] = "标记 " + m[1]
		}
	}
	if len(marks) == 0 {
		return Item{ID: id, Status: Skip, Title: title, Detail: "这份拓扑没有出口或地区组标记。"}
	}
	var lo, hi uint64
	if r := reGuardRange.FindStringSubmatch(nft); r != nil {
		lo, _ = strconv.ParseUint(r[1], 0, 32)
		hi, _ = strconv.ParseUint(r[2], 0, 32)
	}
	var bad []string
	for m, label := range marks {
		v, _ := strconv.ParseUint(m, 0, 32)
		ok := v >= lo && v <= hi
		for _, fam := range []string{"ip", "ip -6"} {
			ok = ok && strings.Contains(routes, fam+" rule add fwmark "+m+" lookup 102 priority") &&
				strings.Contains(routes, fam+" rule add fwmark "+m+" unreachable priority")
		}
		if !ok {
			bad = append(bad, label)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return Item{ID: id, Status: Fail, Title: title, Detail: "这些标记缺少 v4/v6 的 102 表规则、其后的 unreachable，或不在兜底表允许的范围内：" + strings.Join(bad, "、")}
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: fmt.Sprintf("生成的路由脚本给 %d 个出口和地区组标记都写了 v4/v6 的 102 表规则和其后的 unreachable，兜底表的范围覆盖它们。网关上是否真的加载由 meridian-verify.sh 的 policy_marks / guard_mark_range 检查。", len(marks))}
}

// guardBlock is the text of table inet meridian_guard in an nft file.
func guardBlock(s string) string {
	i := strings.Index(s, "table inet meridian_guard {")
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], "\n}\n")
	if j < 0 {
		return ""
	}
	return s[i : i+j+3]
}

func bootGuardItem(files map[string]string, gwp string) Item {
	const id, title = "boot_guard_matches", "开机兜底表与主规则里的兜底表一致"
	boot := guardBlock(files[gwp+"etc/nftables.d/meridian-guard.nft"])
	main := guardBlock(files[gwp+"etc/nftables.d/meridian.nft"])
	if boot == "" || boot != main {
		return Item{ID: id, Status: Fail, Title: title, Detail: "meridian-guard.nft 缺失，或与 meridian.nft 里的 inet meridian_guard 不同：开机时加载的兜底表会和运行时不一样。"}
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: "生成的 meridian-guard.nft 与 meridian.nft 里的兜底表逐字相同。已安装的两份文件由 meridian-verify.sh 的 guard_boot_file 比较。"}
}

func chnrouteReaddItem(files map[string]string, gwp string) Item {
	const id, title = "chnroute_readd", "重载时重新加入已保存的国内地址"
	up := files[gwp+"usr/local/sbin/meridian-up.sh"]
	if strings.Contains(up, "MERIDIAN_CHNROUTE_SAVED=/var/lib/meridian/lists/chnroute.nft") {
		return Item{ID: id, Status: Pass, Title: title, Detail: "生成的启动脚本在 nft -c / nft -f 之前把上次名单更新保存的 chnroute 批次接到规则后面。集合是否非空由 meridian-verify.sh 的 chnroute_loaded 在网关上检查；从没更新过名单时它会失败。"}
	}
	return Item{ID: id, Status: Fail, Title: title, Detail: "启动脚本没有重新加入已保存的 chnroute：每次重载后国内地址集合都会是空的，直到下一次名单更新。"}
}

// resolverItems: the gateway resolver config matches the two resolver
// settings (docs/architecture.md「客户端 IPv6 与 AAAA」「未列名单域名的国内解析」).
// Generated text only; meridian-verify.sh's dns_aaaa_tunnelled queries the
// running resolver.
func resolverItems(t model.Topology, files map[string]string, gwp string) []Item {
	conf := files[gwp+"etc/smartdns/smartdns.conf"]
	force := strings.Contains(conf, "\nforce-AAAA-SOA yes\n")
	var out []Item
	const aid, atitle = "dns_aaaa_policy", "走隧道的域名按设置返回 AAAA"
	switch {
	case !t.Settings.ClientsIPv6ViaGateway && force:
		out = append(out, Item{ID: aid, Status: Pass, Title: atitle, Detail: "「客户端 IPv6 经本网关」关闭：生成的解析器配置对国内名单以外的所有域名不返回 AAAA（force-AAAA-SOA，国内名单 -address -6 例外），手机等从家里路由器拿 IPv6 的客户端不会经家宽 IPv6 绕过隧道。运行中的解析器由 meridian-verify.sh 的 dns_aaaa_tunnelled 实际查询。"})
	case !t.Settings.ClientsIPv6ViaGateway:
		out = append(out, Item{ID: aid, Status: Fail, Title: atitle, Detail: "「客户端 IPv6 经本网关」关闭，但生成的解析器配置没有 force-AAAA-SOA：走隧道的域名会返回 AAAA。"})
	default:
		out = append(out, Item{ID: aid, Status: Pass, Title: atitle, Detail: "「客户端 IPv6 经本网关」打开：出口或地区组能承载 IPv6 时返回 AAAA。只有每台客户端的 IPv6 默认路由都指向本网关时这才不泄漏，那要在客户端上核对（docs/test-device.md）。"})
	}
	const uid, utitle = "unlisted_domestic_dns", "未列名单域名的国内解析"
	has := strings.Contains(conf, "\nserver 127.0.0.1:5356 ") && files[gwp+"etc/systemd/system/meridian-dns-split.service"] != ""
	switch {
	case t.Settings.UnlistedDomesticDNS && has:
		out = append(out, Item{ID: uid, Status: Pass, Title: utitle, Detail: "已打开：名单外的域名交给网关上的 meridian-dns-split，它同时问国内解析器和出口解析器，只有国内回答里的地址全是中国地址（chnroute 名单）时才采用，否则用出口解析器的回答。代价：国内解析器能看到所有名单外的域名，包括国外的，这些查询经家宽发出。服务是否在运行、名单是否为空由 meridian-verify.sh 的 dns_split_active、unlisted_domestic_lists 检查。"})
	case t.Settings.UnlistedDomesticDNS:
		out = append(out, Item{ID: uid, Status: Fail, Title: utitle, Detail: "设置已打开，但生成的配置里没有把名单外的域名交给 meridian-dns-split（或缺它的 systemd 单元），例如默认组没有解析器。"})
	case has:
		out = append(out, Item{ID: uid, Status: Fail, Title: utitle, Detail: "设置是关闭的，但生成的解析器配置把名单外的域名也发给国内解析器。"})
	default:
		out = append(out, Item{ID: uid, Status: Pass, Title: utitle, Detail: "关闭（严格）：名单外的域名只经隧道由出口解析器解析，国外域名的查询不经家宽发出。"})
	}
	return out
}

var reKeyLine = regexp.MustCompile(`(?m)^(PrivateKey|PresharedKey) = (.*)$`)

// keyPlaceholderItem: no WireGuard config in the bundle carries key
// material; only the install boundary fills the placeholders.
func keyPlaceholderItem(files map[string]string) Item {
	const id, title = "bundle_keys_placeholder", "编译产物里没有密钥"
	n := 0
	for path, body := range files {
		if !strings.Contains(path, "/etc/wireguard/") {
			continue
		}
		for _, m := range reKeyLine.FindAllStringSubmatch(body, -1) {
			n++
			if m[2] != "__MERIDIAN_PRIVATE_KEY__" && !model.SecretPlaceholderRe.MatchString(m[2]) {
				return Item{ID: id, Status: Fail, Title: title, Detail: path + " 的 " + m[1] + " 不是占位符。"}
			}
		}
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: fmt.Sprintf("%d 个 WireGuard 私钥和预共享密钥行都是占位符，只有安装到本机时才替换。", n)}
}

// remoteAccessItem checks the generated remote-access entrance, or its
// absence when the feature is off.
func remoteAccessItem(t model.Topology, files map[string]string, gwp string) Item {
	const id, title = "remote_access_config", "远程接入入口的生成配置"
	gw := file(files, gwp)
	ifc := model.RemoteAccessIface
	if !t.RemoteAccess.Active() {
		if strings.Contains(gw, `"`+ifc+`"`) || strings.Contains(gw, "'"+ifc+"'") || files[gwp+"etc/wireguard/"+ifc+".conf"] != "" {
			return Item{ID: id, Status: Fail, Title: title, Detail: "远程接入没有启用，生成的网关配置里却有 " + ifc + "。"}
		}
		return Item{ID: id, Status: Skip, Title: title, Detail: "没有启用远程接入；生成的网关配置里没有 " + ifc + "。网关上由 meridian-verify.sh 的 remote_absent 确认没有残留接口。"}
	}
	// The running ruleset, routes and mra.conf; the early-boot copy of the
	// guard is compared separately (boot_guard_matches).
	gw = files[gwp+"etc/nftables.d/meridian.nft"] + files[gwp+"usr/local/sbin/meridian-routes.sh"] + files[gwp+"etc/wireguard/"+ifc+".conf"]
	ra := t.RemoteAccess
	lan := t.Settings.LANInterface
	if lan == "" {
		lan = "eth0"
	}
	need := map[string]string{
		"兜底表把 " + ifc + " 和局域网口一样处理": fmt.Sprintf(`iifname { "%s", "%s" } counter drop`, lan, ifc),
		"DNS 劫持":          fmt.Sprintf(`iifname "%s" meta nfproto ipv4 udp dport { 53, 853 } redirect to :53`, ifc),
		"监听端口只在局域网口放行":    fmt.Sprintf(`iifname "%s" udp dport %d accept`, lan, ra.ListenPort),
		"其他接口丢弃监听端口":      fmt.Sprintf("udp dport %d drop", ra.ListenPort),
		"设备地址池路由到 " + ifc: fmt.Sprintf("ip route replace %s dev '%s'", ra.V4Prefix(), ifc),
		"设备地址池的 NAT":      fmt.Sprintf("ip saddr %s masquerade", ra.V4Prefix()),
		"网关私钥是占位符":        "PrivateKey = " + model.SecretPlaceholderPrefix,
	}
	var missing []string
	for label, needle := range need {
		if !strings.Contains(gw, needle) {
			missing = append(missing, label)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成配置缺少：" + strings.Join(missing, "、")}
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: "生成配置里 " + ifc + " 与局域网口同用兜底表、DNS 劫持和分流；监听端口只在局域网口放行；设备地址池有路由、黑洞和 NAT；网关私钥是占位符。是否已加载、对端是否只有已启用的设备由 meridian-verify.sh 检查；手机实测见人工签收项。"}
}

// remoteHumanItems: remote access needs a real phone and the router.
func remoteHumanItems(t model.Topology) []Item {
	port := t.RemoteAccess.ListenPort
	return []Item{
		{
			ID: "remote_phone_full", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "手机蜂窝网络拨入（全部流量模式）",
			Detail: fmt.Sprintf("待人工签收。关掉 Wi-Fi，用蜂窝网络导入「全部流量」配置并连接：握手成功（UDP %d），ipleak / dnsleaktest 显示出口地区且没有运营商 DNS，面板地址和其他远程设备都不通。截图存档。", port),
		},
		{
			ID: "remote_phone_home", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "手机蜂窝网络拨入（仅回家模式）",
			Detail: "待人工签收。家里的局域网主机和网关 DNS 可达；其余上网流量仍走运营商，这一点要在签收记录里写明（见已知限制）。",
		},
		{
			ID: "remote_router_forward", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "路由器 UDP 端口转发",
			Detail: fmt.Sprintf("待人工签收。面板从不修改路由器。只读查看路由器上 UDP %d → 网关的转发规则并存档；公网 IP 或 DDNS 是否指向家里也由人确认。", port),
		},
		{
			ID: "remote_ipv6", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "远程接入的 IPv6",
			Detail: "待人工签收。隧道内 IPv6（设备地址池）可用；端点有 AAAA 记录时，从支持 IPv6 的网络拨入也要试一次。网关上看不到这两件事。",
		},
	}
}

// integrationItems are run on Linux outside the panel. The panel has no way
// to know they ran, so they stay Unknown.
func integrationItems() []Item {
	return []Item{
		{
			ID: "gateway_verify_script", Status: Unknown, Scope: ScopeIntegration,
			Title:  "网关上运行 meridian-verify.sh",
			Detail: "未执行（面板不代跑）。在网关上 sudo /usr/local/sbin/meridian-verify.sh：缺 nft 或缺 inet meridian / inet meridian_guard 任何一张表都会失败；它还按已加载的状态核对每个出口和地区组标记的策略路由、兜底表范围与入口、开机兜底文件、国内名单是否为空、53 端口，以及远程接入的 mra（未启用时确认不存在）。最后一行 meridian-verify-local-ok 只代表本机检查通过，不是防泄露结论。把证据目录存档。",
		},
		{
			ID: "netns_reload_no_leak", Status: Unknown, Scope: ScopeIntegration,
			Title:  "持续流量下 nft 重载不漏（netns）",
			Detail: "未执行。sudo MERIDIAN_NETNS_TEST=1 go test ./internal/compile -run 'TestNetnsReloadNoLeak|TestNetnsULALANHomeAccess'，在隔离的 Linux 主机上跑并存档日志；没有日志就仍是未验证。",
		},
		{
			ID: "smartdns_runtime", Status: Unknown, Scope: ScopeIntegration,
			Title:  "SmartDNS 容器启动并写入 nftset",
			Detail: "未执行。sudo bash deploy/verify-smartdns.sh，最后一行应是 meridian-smartdns-verify-ok。",
		},
		{
			ID: "mesh_veth_forwarding", Status: Unknown, Scope: ScopeIntegration,
			Title:  "Mesh 腿的密封与底层承载（netns）",
			Detail: "未执行（面板不代跑）。sudo MERIDIAN_NETNS_TEST=1 go test ./internal/compile -run TestNetnsMeshLeg，在隔离的 Linux 主机上跑并存档日志：用编译出的密封脚本、底层路由和 nft，在命名空间里验证枢纽的 WireGuard 腿经两端 sidecar 到达出口、流量从出口自己的上联出去、sidecar 只放行这条腿的 WireGuard UDP、表 170 之外和默认路由都到不了 mmesh。它用命名空间里的一段路由代替 Cloudflare：不能证明真实 Mesh 承载这条 WireGuard。",
		},
		{
			ID: "host_exec_runtime", Status: Unknown, Scope: ScopeIntegration,
			Title:  "宿主执行、开机兜底与运行态回滚",
			Detail: "未执行。sudo bash deploy/verify-host-exec.sh，重启后再加 --boot 跑一次。",
		},
		{
			ID: "lists_update_runtime", Status: Unknown, Scope: ScopeIntegration,
			Title:  "名单更新与重载后国内地址仍在",
			Detail: "未执行。在网关上从面板「名单」更新一次（或 meridian-update-chnroute.sh / meridian-update-geosite.sh），再重新安装或重启 meridian.service，然后运行 meridian-verify.sh：chnroute_loaded 与 geosite_cn 应为 PASS，INFO 行列出实际的来源和版本。",
		},
	}
}

// humanItems need a real client, ROS or a capture. The panel cannot run
// them and never marks them passed.
func humanItems(t model.Topology) []Item {
	dnsleak := "待人工签收。需要一台已经把网关、DNS 和 IPv6 默认路由指到本机的测试设备；v4/v6 的 DNS 与出口都属于当前出口地区，家庭 WAN 抓包里没有这台设备的境外 53/853。截图和抓包存档。"
	if t.Settings.UnlistedDomesticDNS {
		dnsleak = "待人工签收。「未列名单的域名也问国内 DNS」已打开，保证与严格模式不同：出口 IP 属于当前出口地区；DNS 一栏会同时出现国内解析器和出口的解析器（测试用的名字不在名单里，网关也问国内解析器），这是预期结果；家庭 WAN 抓包里没有这台设备自己发出的 53/853，网关会向国内解析器发出名单外域名的查询。签收时写明这个设置是打开的。截图和抓包存档。"
	}
	return []Item{
		{
			ID: "real_exit_switch", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "真实出口与地区组切换",
			Detail: "待人工签收。在真实隧道握手的前提下，从测试机确认每个地区组当前出口的公网地址；让组内当前出口失效（或手动切换），确认流量换到下一个成员、切换期间没有经家宽出去的包。面板和 netns 测试都没有真实出口。",
		},
		{
			ID: "unlock_platform_verdicts", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "流媒体 / AI 平台的真实解锁结果",
			Detail: "待人工签收。面板的探测结论分级见 docs/unlock-methods.md；每个平台需要人在真实出口上按那里的方法核对一次并存档。本仓库从未对真实平台发过请求。",
		},
		{
			ID: "dnsleak_client", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "测试机 dnsleaktest / ipleak",
			Detail: dnsleak,
		},
		{
			ID: "webrtc_srflx", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "WebRTC srflx 是出口地址",
			Detail: "待人工签收。在测试机浏览器打开 browserleaks / ipleak 的 WebRTC 测试，srflx / 中继候选必须是出口地址。host 候选里的 GUA 见已知限制。",
		},
		{
			ID: "ros_ula_blackhole", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "ROS 上的 fd00::/8 黑洞",
			Detail: "待人工签收。只查看，不改 ROS：/ipv6 route print where blackhole and (dst-address=fd00::/8 or dst-address=fc00::/7)；或在网关上用 MERIDIAN_ROS_SSH=user@<ROS 地址> 运行 meridian-verify.sh，让脚本执行这条只读命令并保存输出。有没有这条都不改变 Meridian 的路由，隧道 ULA 不指向 ROS。",
		},
		{
			ID: "redirect_on_wire", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "同网段 ICMP 重定向抓包",
			Detail: "待人工签收。生成的 sysctl 关闭了 IPv4 的 send_redirects。IPv6 没有对应的开关（Linux 不存在 net.ipv6.conf.*.send_redirects），网关转发同网段 IPv6 时仍可能发重定向；ROS 自己也可能对客户端发重定向。这些都要在测试机上抓 IPv4 和 IPv6 包确认。",
		},
		{
			ID: "tunnel_cut", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "断隧道时不回落到 ROS",
			Detail: "待人工签收。测试机持续访问境外站点时停掉出口隧道，在网关局域网口和 ROS WAN 上抓包：境外流量不出现在 ROS / 家庭 WAN，测试机得到的是不通而不是家宽出口。",
		},
		{
			ID: "mesh_e2e_forwarding", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "Mesh 承载 WireGuard（真实 Cloudflare Mesh）",
			Detail: "待人工签收。面板部署显示「已发布」只代表 Cloudflare 路由（出口的一个专用 /32）已发布，不代表 Mesh 能承载这条 WireGuard。在枢纽上看 Mesh 腿的握手（wg show <Mesh 腿接口> latest-handshakes）并经它 ping 出口的隧道地址；把枢纽到该出口的那一跳放到 Mesh 腿上后，从测试机访问显示出口 IP 的站点：看到的必须是这个出口自己的公网地址，不是 Cloudflare 的；再用大包（1217–1280 字节的 UDP / ICMP）确认外层分片能通过。没有存档证据前 Mesh 数据面保持未验证。",
		},
	}
}

func file(files map[string]string, prefix string) string {
	var b strings.Builder
	for path, body := range files {
		if strings.HasPrefix(path, prefix) {
			b.WriteString("\n# ")
			b.WriteString(path)
			b.WriteByte('\n')
			b.WriteString(body)
		}
	}
	return b.String()
}

func sysctlItems(gw string) []Item {
	checks := []struct {
		id, title, needle string
	}{
		{"rp_filter", "rp_filter 为 loose（2）", "net.ipv4.conf.all.rp_filter=2"},
		{"rp_filter_device", "局域网口 rp_filter 为 2", "rp_filter=2"},
		{"send_redirects", "关闭 IPv4 发送 ICMP 重定向", "net.ipv4.conf.all.send_redirects=0"},
		{"accept_redirects", "不接受 ICMP 重定向", "net.ipv4.conf.all.accept_redirects=0"},
		{"accept_ra", "网关作为 SLAAC 客户端接受 RA", "accept_ra=2"},
	}
	var out []Item
	for _, c := range checks {
		status := Pass
		detail := "生成的 99-meridian.conf 里有这一项（只核对生成文本，运行值由 meridian-verify.sh 在网关上查）。"
		if !strings.Contains(gw, c.needle) {
			status = Fail
			detail = "网关 sysctl 里没有 " + c.needle
		}
		out = append(out, Item{ID: c.id, Status: status, Title: c.title, Detail: detail})
	}
	return out
}

var startRadvd = regexp.MustCompile(`\b(?:enable|start|restart)[ \t]+(?:--[\w-]+[ \t]+)*radvd(?:\.service)?(?:$|[ \t;])`)

func noRadvdItem(t model.Topology, files map[string]string, gwp string) Item {
	const id, title = "no_radvd", "生成配置不管理 radvd"
	// Even in dynamic mode, the operator's default-router-only RA is
	// configured outside the generated bundle.
	for path, body := range files {
		rel, gatewayFile := strings.CutPrefix(path, gwp)
		if !gatewayFile {
			continue
		}
		if rel == "etc/radvd.conf" || strings.HasPrefix(rel, "etc/radvd.conf.d/") || rel == "etc/systemd/system/radvd.service" {
			return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关配置含有 radvd 配置或服务文件。"}
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "#") && startRadvd.MatchString(line) {
				return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关配置包含启用或启动 radvd 的命令。"}
			}
		}
	}
	detail := "生成的网关配置没有配置或启动 radvd。静态模式预期由 ROS 发送路由通告，实际通告需在局域网核对。"
	if t.Settings.DynamicLANIPv6 {
		detail = "生成的网关配置没有配置或启动 radvd。动态模式下，ROS 负责通告运营商前缀，Meridian 可在宿主机上单独配置为只通告默认路由。两台设备实际发送的内容需现场核对。"
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: detail}
}

func sameSubnetItem(t model.Topology) Item {
	ok, detail := SameSubnet(t.Settings.GatewayLANIP, t.Settings.ROSIPv4)
	status := Pass
	if !ok {
		status = Fail
	}
	if detail == "" {
		detail = fmt.Sprintf("网关与 ROS %s 在同一 IPv4 子网，且不是同一个地址。", t.Settings.ROSIPv4)
	}
	return Item{ID: "same_subnet", Status: status, Title: "与 ROS 同网段且地址不同", Detail: detail}
}

// SameSubnet reports whether the gateway and ROS share a subnet without
// being the same host. gw is a CIDR (192.0.2.10/24) and ros is a host.
func SameSubnet(gw, ros string) (bool, string) {
	p, err := netip.ParsePrefix(gw)
	if err != nil {
		if addr, err2 := netip.ParseAddr(gw); err2 == nil {
			p = netip.PrefixFrom(addr, 24)
		} else {
			return false, "网关局域网地址无法解析。"
		}
	}
	rip, err := netip.ParseAddr(ros)
	if err != nil {
		return false, "ROS 地址无法解析。"
	}
	if p.Addr() == rip {
		return false, "网关地址不能是 ROS " + ros + "。"
	}
	if !p.Contains(rip) {
		return false, fmt.Sprintf("网关 %s 与 ROS %s 不在同一子网。国内回程会不对称，rp_filter 必须是 loose，而且重定向必须关掉。", p, rip)
	}
	return true, ""
}

func nftItems(gw string) []Item {
	var out []Item
	if strings.Contains(gw, "flush ruleset") {
		out = append(out, Item{ID: "no_flush", Status: Fail, Title: "不 flush 整个 nftables", Detail: "生成结果里出现了 flush ruleset。"})
	} else {
		out = append(out, Item{ID: "no_flush", Status: Pass, Title: "不 flush 整个 nftables", Detail: "只在一个 nft 事务里替换 Meridian 自己的表（网关上是 inet meridian 和 inet meridian_guard）。运行中重载不漏尚未在 Linux 上验证。"})
	}
	need := []struct{ id, title, needle string }{
		{"dns_hijack_53", "劫持 53", "dport 53"},
		{"dns_hijack_853", "劫持 853", "dport 853"},
		{"dns_input_drop", "非局域网的 53/853 丢弃", "udp dport { 53, 853 } ip saddr != "},
		{"ula_drop", "ULA 不转发给 ROS", "ip6 daddr fc00::/7 drop"},
	}
	for _, n := range need {
		if strings.Contains(gw, n.needle) {
			out = append(out, Item{ID: n.id, Status: Pass, Title: n.title, Detail: "生成的 nftables 规则里有这一条。是否已加载到内核由 meridian-verify.sh 检查，是否真的不漏要靠实机签收。"})
		} else {
			out = append(out, Item{ID: n.id, Status: Fail, Title: n.title, Detail: "缺少 " + n.needle})
		}
	}
	return out
}

func routeItems(t model.Topology, gw string) []Item {
	var out []Item
	bad := false
	for _, line := range strings.Split(gw, "\n") {
		if strings.Contains(line, "fd66") && strings.Contains(line, t.Settings.ROSIPv4) && !strings.Contains(line, "#") {
			bad = true
		}
	}
	if bad {
		out = append(out, Item{ID: "ula_not_via_ros", Status: Fail, Title: "fd66 不指向 ROS", Detail: "有一条 ULA 路由的下一跳是 ROS。"})
	} else {
		out = append(out, Item{ID: "ula_not_via_ros", Status: Pass, Title: "fd66 不指向 ROS", Detail: "网关脚本没有把 fd66::/48 指向 " + t.Settings.ROSIPv4 + "。"})
	}
	if strings.Contains(gw, "blackhole default metric 32767 table 102") && strings.Contains(gw, "priority 17000") {
		out = append(out, Item{ID: "fail_closed", Status: Pass, Title: "境外表黑洞且策略优先级从 17000 起", Detail: "生成的路由脚本里有黑洞和 17000 起的优先级，按设计 WireGuard 设备路由消失时不会落到 ROS 的默认路由。断隧道实测见「断隧道时不回落到 ROS」。"})
	} else {
		out = append(out, Item{ID: "fail_closed", Status: Fail, Title: "境外表黑洞且策略优先级从 17000 起", Detail: "缺少 table 102 的黑洞或 17000 优先级。"})
	}
	if strings.Contains(gw, "send_redirects=0") && strings.Contains(gw, "rp_filter=2") {
		out = append(out, Item{ID: "redirect_sysctl", Status: Pass, Title: "同网段重定向与 rp_filter 脚本", Detail: "路由脚本会对每个接口再写一次 rp_filter=2 和 send_redirects=0，避免 all 被单口覆盖。"})
	} else {
		out = append(out, Item{ID: "redirect_sysctl", Status: Fail, Title: "同网段重定向与 rp_filter 脚本", Detail: "路由脚本没有对每个接口关闭重定向。"})
	}
	return out
}

// Global ip options may take a separate argument, as in -family inet.
// Keep the policy command and its selector within the same shell statement.
var addIIFRule = regexp.MustCompile(`^ip(?:[ \t]+-[^ \t#;&|]+(?:[ \t]+[^ \t#;&|-][^ \t#;&|]*)?)*` +
	`[ \t]+rule[ \t]+(?:add|replace)(?:[ \t]+[^ \t#;&|]+)*[ \t]+iif[ \t]+[^ \t#;&|]+`)

// IPv4 reverse-path validation looks up the source with the output NIC as
// iif and mark zero. Dynamic IPv6 instead needs narrowly scoped rules for
// domestic forwarding and a non-default lookup followed by a terminal
// unreachable on each tunnel, so an expired LAN prefix cannot use main's
// default. The rules below mirror writeDynamicLANIPv6Routes.
func iifRuleItem(t model.Topology, files map[string]string, gwp string) Item {
	const id, title = "no_iif_unreachable", "入接口策略规则符合局域网模式"
	routes := gwp + "usr/local/sbin/meridian-routes.sh"
	lan := t.Settings.LANInterface
	if lan == "" {
		lan = "eth0"
	}
	expected := map[string]bool{}
	if t.Settings.DynamicLANIPv6 {
		expected[fmt.Sprintf("ip -6 rule add priority 17099 iif '%s' to 2000::/3 fwmark 0x64 lookup 103", lan)] = true
		wgDir := gwp + "etc/wireguard/"
		for path := range files {
			name, ok := strings.CutPrefix(path, wgDir)
			iface, conf := strings.CutSuffix(name, ".conf")
			if !ok || !conf || strings.Contains(iface, "/") || iface == model.RemoteAccessIface {
				continue
			}
			expected[fmt.Sprintf("ip -6 rule add priority 17101 iif %q to 2000::/3 lookup main suppress_prefixlength 0", iface)] = true
			expected[fmt.Sprintf("ip -6 rule add priority 17102 iif %q to 2000::/3 unreachable", iface)] = true
		}
	}
	var bad []string
	for path, body := range files {
		if !strings.HasPrefix(path, gwp) {
			continue
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if !addIIFRule.MatchString(line) {
				continue
			}
			if path != routes || !expected[line] {
				bad = append(bad, line)
				continue
			}
			delete(expected, line)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关配置含有多余或不符合当前模式的入接口策略规则。" + strings.Join(bad, "；")}
	}
	if len(expected) > 0 {
		var missing []string
		for line := range expected {
			missing = append(missing, line)
		}
		sort.Strings(missing)
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关路由脚本缺少动态 IPv6 所需的入接口策略规则。" + strings.Join(missing, "；")}
	}
	commands := "\n" + files[routes] + "\n"
	if !strings.Contains(commands, fmt.Sprintf("\ndel_rule ip -4 rule del priority 17850 iif '%s' unreachable\n", lan)) ||
		!strings.Contains(commands, "\ndel_rule ip -4 rule del priority 17851 iif "+model.RemoteAccessIface+" unreachable\n") {
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关路由脚本缺少旧版 IPv4 入接口规则 17850 或 17851 的清理命令。残留的旧规则可能导致 IPv4 转发丢包。"}
	}
	if guardBlock(files[gwp+"etc/nftables.d/meridian.nft"]) == "" {
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成的网关防火墙配置缺少兜底表 inet meridian_guard，未分类的转发流量缺少这一层拦截。"}
	}
	detail := "生成的路由脚本没有添加入接口策略规则。"
	if t.Settings.DynamicLANIPv6 {
		detail = "生成的路由脚本只为动态 IPv6 添加入接口策略规则。国内流量按标记查表，隧道回包只查主表的非默认路由，找不到路由时由下一条规则拦截。"
	}
	detail += "生成配置含旧版 IPv4 规则 17850、17851 的清理命令及转发兜底表。网关实际路由需用 meridian-verify.sh 核对。"
	return Item{ID: id, Status: Pass, Title: title, Detail: detail}
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func meshItems(files map[string]string) []Item {
	gw := file(files, "nodes/gw/")
	var out []Item
	if strings.Contains(gw, "dev mmesh") || strings.Contains(gw, "cloudflare/mesh") {
		out = append(out, Item{ID: "mesh_not_on_gateway", Status: Fail, Title: "网关不跑 Mesh", Detail: "网关的生成文件里出现了 Mesh 路由或镜像。"})
	} else if strings.Contains(gw, "Mesh is not a candidate") || strings.Contains(gw, "# Relay sharing: every relay carries new connections") {
		// The relay-sharing failover picks among relays and the backup hub only.
		out = append(out, Item{ID: "mesh_not_on_gateway", Status: Pass, Title: "网关不跑 Mesh", Detail: "网关故障切换只在 UDP、WSS 和预置的网关到枢纽 WSS 之间选择。"})
	} else {
		out = append(out, Item{ID: "mesh_not_on_gateway", Status: Fail, Title: "网关不跑 Mesh", Detail: "没有找到「Mesh 不是候选」的说明，也没有确认网关文件不含 mmesh。"})
	}
	hub := file(files, "nodes/hk-hub/")
	if strings.Contains(hub, "refused on table") && strings.Contains(hub, "100|102|150") {
		out = append(out, Item{ID: "mesh_not_ix", Status: Pass, Title: "Mesh 不能替换 IX 西向路径", Detail: "枢纽脚本拒绝改动 100、102、150 和 main 的默认路由；Mesh veth 上只有到各出口 Mesh 专用地址的主机路由，不进任何策略表。"})
	} else if !strings.Contains(hub, "mmesh") {
		out = append(out, Item{ID: "mesh_not_ix", Status: Skip, Title: "Mesh 不能替换 IX 西向路径", Detail: "这份拓扑没有 Mesh 边。"})
	} else {
		out = append(out, Item{ID: "mesh_not_ix", Status: Fail, Title: "Mesh 不能替换 IX 西向路径", Detail: "枢纽引用了 mmesh，但没有拒绝把它装到 IX 表上。"})
	}
	// A hub with Mesh legs carries their underlay routes ("# mesh leg …").
	// Without one the group switch's shell still names the veth (a topology
	// without Mesh edges compiles byte for byte as before), but the host has
	// no veth and nothing asks for that hop.
	const title = "Mesh 只承载 WireGuard 底层包"
	defaults := []string{"default dev mmesh", `default dev "$MESH_DEV"`, "default via 169.254.66.2", "default via fe80::66:2"}
	switch {
	case !strings.Contains(hub, "# mesh leg "):
		out = append(out, Item{ID: "mesh_nexthop", Status: Skip, Title: title, Detail: "这份拓扑没有 Mesh 边。"})
	case containsAny(hub, defaults) || strings.Contains(hub, `default via "$MESH_NH4"`) || strings.Contains(hub, `default via "$MESH_NH6"`):
		out = append(out, Item{ID: "mesh_nexthop", Status: Fail, Title: title, Detail: "枢纽脚本里有指向 mmesh 的默认路由。Mesh 只做 WireGuard 的底层承载：出口表和地区组表的默认路由只能指向到出口的 WireGuard 接口，否则流量会从 Cloudflare 而不是从该出口出去。"})
	case strings.Contains(hub, "dev mmesh"):
		out = append(out, Item{ID: "mesh_nexthop", Status: Fail, Title: title, Detail: "枢纽脚本还把路由装到旧版 sidecar 的 mmesh 上；Mesh 节点现在都是主机级，重新下发枢纽。"})
	case strings.Contains(hub, "never a next hop") && strings.Contains(hub, "blackhole \"$a/32\" metric 32767") && strings.Contains(hub, "mesh_host_output"):
		out = append(out, Item{ID: "mesh_nexthop", Status: Pass, Title: title, Detail: "枢纽到各出口 Mesh 地址的 /32 只在两端都是主机级节点时经 WARP 接口安装，其下有同一 /32 的黑洞，nft 丢弃走其他接口的外层包；没有默认路由指向 Mesh。这只说明生成文本正确；真实承载见「Mesh 承载 WireGuard」。"})
	default:
		out = append(out, Item{ID: "mesh_nexthop", Status: Fail, Title: title, Detail: "枢纽有 Mesh 腿，但生成的脚本里缺少黑洞兜底、nft 外层包限制，或组切换没有拒绝 Mesh。"})
	}
	return out
}

func nat64Item(files map[string]string) Item {
	all := file(files, "nodes/")
	routes := ""
	for path, body := range files {
		if strings.HasSuffix(path, "meridian-routes.sh") {
			routes += "\n" + body
		}
	}
	for _, line := range strings.Split(routes, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		low := strings.ToLower(trim)
		if strings.Contains(low, "64:ff9b") || strings.Contains(low, "nat64") {
			return Item{ID: "nat64_reserved", Status: Fail, Title: "NAT64 只是预留", Detail: "路由脚本里有 NAT64 命令：" + trim}
		}
	}
	if strings.Contains(all, "nat64.reserved") || strings.Contains(all, "NAT64 reservation") {
		return Item{ID: "nat64_reserved", Status: Pass, Title: "NAT64 只是预留", Detail: "有一份占位配置，路由脚本没有安装 NAT64 前缀，也没有改 IPv4 默认路由。"}
	}
	return Item{ID: "nat64_reserved", Status: Fail, Title: "NAT64 只是预留", Detail: "没有生成 NAT64 占位文件。"}
}

func pureV6Item(t model.Topology, files map[string]string) Item {
	var pure []model.Node
	for _, n := range t.Nodes {
		if n.Role == model.RoleExit && !n.PathV4 && n.PathV6 {
			pure = append(pure, n)
		}
	}
	if len(pure) == 0 {
		return Item{ID: "pure_v6", Status: Skip, Title: "纯 IPv6 出口有绕行", Detail: "拓扑里没有纯 IPv6 出口。"}
	}
	for _, n := range pure {
		if n.V6Workaround == "" {
			return Item{ID: "pure_v6", Status: Fail, Title: "纯 IPv6 出口有绕行", Detail: n.Name + " 没有选择绕行。枢纽没有 IPv6。"}
		}
	}
	hub := file(files, "nodes/hk-hub/")
	if strings.Contains(hub, "pure-v6") || strings.Contains(hub, "mmesh") || strings.Contains(hub, "dualstack") {
		return Item{ID: "pure_v6", Status: Pass, Title: "纯 IPv6 出口有绕行", Detail: "枢纽侧的下一跳是双栈中继，或经 Mesh 承载的 WireGuard 腿（端点是出口的 Mesh 专用 IPv4 地址），不是把 IPv6 端点写在没有 IPv6 的枢纽上。"}
	}
	return Item{ID: "pure_v6", Status: Fail, Title: "纯 IPv6 出口有绕行", Detail: "绕行标志已选，但枢纽路由里没有对应的数据面。"}
}

// CheckSysctl evaluates a snapshot of sysctl values (name → value).
// Missing keys are failures. This is what meridian-verify.sh checks on the host.
func CheckSysctl(values map[string]string) []Item {
	want := []struct{ id, key, val, title string }{
		{"live_rp_filter", "net.ipv4.conf.all.rp_filter", "2", "运行中 rp_filter=2"},
		{"live_rp_filter_default", "net.ipv4.conf.default.rp_filter", "2", "default rp_filter=2"},
		{"live_send_redirects", "net.ipv4.conf.all.send_redirects", "0", "运行中 send_redirects=0"},
		{"live_accept_redirects", "net.ipv4.conf.all.accept_redirects", "0", "运行中 accept_redirects=0"},
		{"live_forward", "net.ipv4.ip_forward", "1", "IPv4 转发已开"},
	}
	var out []Item
	for _, w := range want {
		got, ok := values[w.key]
		if !ok {
			out = append(out, Item{ID: w.id, Status: Fail, Title: w.title, Detail: "没有读到 " + w.key})
			continue
		}
		if strings.TrimSpace(got) != w.val {
			out = append(out, Item{ID: w.id, Status: Fail, Title: w.title, Detail: w.key + "=" + got + "，需要 " + w.val})
			continue
		}
		out = append(out, Item{ID: w.id, Status: Pass, Title: w.title, Detail: w.key + "=" + got})
	}
	return out
}

// sniffItem: the name-sniffing forwarder in the generated gateway files
// (compile/render_sniff.go). Off: nothing of it may be there.
func sniffItem(t model.Topology, files map[string]string, gwp string) Item {
	const id, title = "sniff_config", "按域名嗅探：接管、失败关闭与限制出站的生成配置"
	nft := files[gwp+"etc/nftables.d/meridian.nft"]
	unit := files[gwp+"etc/systemd/system/meridian-sniff.service"]
	acct := files[gwp+"etc/systemd/system/meridian-sniff-account.service"]
	if !t.SniffOn() {
		if strings.Contains(nft, "sniff_") || unit != "" || acct != "" {
			return Item{ID: id, Status: Fail, Title: title, Detail: "按域名嗅探没有开启，生成的网关配置里却有它的链或单元。"}
		}
		return Item{ID: id, Status: Skip, Title: title, Detail: "没有开启按域名嗅探：全部连接按目的地址分类。"}
	}
	need := map[string]string{
		"只接管新连接的第一个 SYN":    "tcp flags & (fin | syn | rst | ack) != syn return",
		"不接管本机地址":           "fib daddr type local return",
		"重定向到转发服务":          "meta l4proto tcp redirect to :",
		"转发服务端口只收重定向的连接":    "ct status & dnat == 0 drop",
		"其他监听保持标记 0":        "meta mark set 0x00000000",
		"转发服务的出站没有合法标记一律丢弃": `counter name "sniff_denied" drop comment "fail closed`,
		"转发服务的出站按标记换成中转源地址": "snat ip to 10.66.200.",
		"转发服务经隧道的 WireGuard 外层包只放行到隧道端点（没有固定端点时经隧道的转发失败关闭）": `counter name "sniff_wg_outer" accept comment "WireGuard outer packets of `,
		"转发服务停止时不回落（单元在停止后关闭标记继承）":                          "ExecStopPost=+/usr/sbin/sysctl -q -w net.ipv4.tcp_fwmark_accept=0",
		"专用账号": "User=meridian-sniff",
		"账号由独立的账号单元先建好（systemd 在执行任何 Exec 前解析 User=）": "Requires=meridian-sniff-account.service",
		"状态套接字目录宿主代理可进入（只答复 uid 0）":                   "RuntimeDirectoryMode=0755",
		"连接日志目录只有 root 和转发服务可读":                       "StateDirectoryMode=0700",
	}
	var missing []string
	for label, needle := range need {
		if !strings.Contains(nft+unit, needle) {
			missing = append(missing, label)
		}
	}
	if !strings.Contains(acct, "StopWhenUnneeded=yes") || !strings.Contains(acct, "ExecStop=") {
		missing = append(missing, "账号单元（不再需要时停止并删除账号）")
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return Item{ID: id, Status: Fail, Title: title, Detail: "生成配置缺少：" + strings.Join(missing, "、")}
	}
	return Item{ID: id, Status: Pass, Title: title, Detail: "生成配置里有接管链、重定向、转发服务出站限制（按 uid 和标记）、中转源地址和单元。是否已加载、服务是否在跑由 meridian-verify.sh 和面板的嗅探状态显示；运行时证明见 netns 测试项。"}
}

// sniffOtherItems: the forwarder's runtime and real-client evidence, and
// its documented limits.
func sniffOtherItems() []Item {
	return []Item{
		{
			ID: "netns_sniff", Status: Unknown, Scope: ScopeIntegration,
			Title:  "按域名嗅探的命名空间测试",
			Detail: "未执行（面板不代跑）。sudo MERIDIAN_NETNS_TEST=1 go test ./internal/compile -run 'TestNetnsSniff' -v，在隔离的 Linux 主机上跑并存档日志：共用地址的两个域名分别从不同出口出去、不经网关 DNS 也按名字分流、停机时连接失败且没有包从局域网口或错误的隧道出去、无标记出站被拒绝、读不到名字时与地址分类一致、出口解析不向国内解析器发查询、远程接入、规则热更新。",
		},
		{
			ID: "sniff_real_client", Status: PendingSignoff, Scope: ScopeHuman,
			Title:  "按域名嗅探的真实设备表现",
			Detail: "待人工签收。在开启后的真实网关上，用一台用自己加密 DNS 的设备访问两个按规则去不同地区、共用 CDN 地址的站点，确认各自的出口地区；停掉 meridian-sniff.service，确认网页连接失败而不是绕过；面板「最近决策」与实际一致。",
		},
		{
			ID: "sniff_ech_residual", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "ECH 与读不到名字的连接",
			Detail: "带 ECH 扩展的连接按明文名字判断（GREASE ECH 时是真名字）；明文名字是已知 ECH 公共名时按地址判断；真启用 ECH 而公共名不在列表里时会按公共名分流。UDP（含 QUIC）、其他端口、没有 SNI/Host 的连接仍按地址。",
		},
		{
			ID: "sniff_relay_drain", Status: KnownLimitation, Scope: ScopeLimitation,
			Title:  "中继被淘汰时转发服务的已建立连接",
			Detail: "转发流量的 TCP 在中继被淘汰时会被重置以便重连到其他中继；转发服务自己发起的连接不会，留在原中继上直到结束。新连接按新的权重分配。",
		},
	}
}
