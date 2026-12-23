package verify

import (
	"maps"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/remoteaccess"
)

func TestExampleChecklistPasses(t *testing.T) {
	b, err := compile.Compile(defaults.Example())
	if err != nil {
		t.Fatal(err)
	}
	items := CheckBundle(defaults.Example(), b.Files)
	for _, it := range items {
		if it.Status == Fail {
			t.Errorf("%s: %s", it.ID, it.Detail)
		}
	}
	found := false
	for _, it := range items {
		if it.ID == "webrtc_host_gua" && it.Status == KnownLimitation {
			found = true
		}
	}
	if !found {
		t.Fatal("WebRTC GUA host-candidate limitation missing")
	}
}

func TestSameSubnet(t *testing.T) {
	ok, _ := SameSubnet("192.0.2.88/24", "192.0.2.1")
	if !ok {
		t.Fatal("gateway and ROS should share 192.0.2.0/24")
	}
	ok, msg := SameSubnet("192.0.2.88/24", "192.0.2.88")
	if ok || !strings.Contains(msg, "不能") {
		t.Fatalf("same address accepted: %v %s", ok, msg)
	}
	ok, _ = SameSubnet("192.0.2.88/24", "203.0.113.1")
	if ok {
		t.Fatal("different subnet accepted")
	}
}

func TestSysctlSnapshot(t *testing.T) {
	good := map[string]string{
		"net.ipv4.conf.all.rp_filter":        "2",
		"net.ipv4.conf.default.rp_filter":    "2",
		"net.ipv4.conf.all.send_redirects":   "0",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.ip_forward":                "1",
	}
	for _, it := range CheckSysctl(good) {
		if it.Status != Pass {
			t.Errorf("%s %s", it.ID, it.Detail)
		}
	}
	bad := map[string]string{
		"net.ipv4.conf.all.rp_filter": "1",
	}
	failed := false
	for _, it := range CheckSysctl(bad) {
		if it.ID == "live_rp_filter" && it.Status == Fail {
			failed = true
		}
	}
	if !failed {
		t.Fatal("strict rp_filter was accepted")
	}
}

// The panel never runs integration tests, real clients, ROS queries or
// captures, so none of those items may say "pass": they are unknown or
// pending human sign-off. Automated items only read generated text.
func TestChecklistDoesNotClaimUnexecutedEvidence(t *testing.T) {
	b, err := compile.Compile(defaults.Example())
	if err != nil {
		t.Fatal(err)
	}
	items := CheckBundle(defaults.Example(), b.Files)
	seen := map[string]Item{}
	for _, it := range items {
		seen[it.ID] = it
		switch it.Scope {
		case ScopeAutomated:
			if it.Status == Unknown || it.Status == PendingSignoff {
				t.Errorf("%s: automated item with status %s", it.ID, it.Status)
			}
		case ScopeIntegration:
			if it.Status != Unknown {
				t.Errorf("%s: integration evidence the panel did not run is %s, want unknown", it.ID, it.Status)
			}
		case ScopeHuman:
			if it.Status != PendingSignoff {
				t.Errorf("%s: human item is %s, want pending_signoff", it.ID, it.Status)
			}
		case ScopeLimitation:
			if it.Status != KnownLimitation {
				t.Errorf("%s: %s", it.ID, it.Status)
			}
		default:
			t.Errorf("%s has no evidence scope", it.ID)
		}
		if strings.Contains(it.Detail, "不泄漏") && !strings.Contains(it.Detail, "不是") {
			t.Errorf("%s claims no leak: %s", it.ID, it.Detail)
		}
	}
	for id, scope := range map[string]string{
		"dnsleak_client": ScopeHuman, "webrtc_srflx": ScopeHuman, "ros_ula_blackhole": ScopeHuman,
		"tunnel_cut": ScopeHuman, "redirect_on_wire": ScopeHuman,
		"netns_reload_no_leak": ScopeIntegration, "gateway_verify_script": ScopeIntegration,
	} {
		if it, ok := seen[id]; !ok || it.Scope != scope {
			t.Errorf("%s missing or in the wrong scope: %+v", id, it)
		}
	}
}

// Mesh: the generated next-hops are an automated pass at most; the
// forwarding evidence is integration (unknown) and human (pending), never pass.
func TestMeshItemsNeverClaimForwarding(t *testing.T) {
	b, err := compile.Compile(defaults.Example())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Item{}
	for _, it := range CheckBundle(defaults.Example(), b.Files) {
		got[it.ID] = it
	}
	if it := got["mesh_nexthop"]; it.Status != Pass || it.Scope != ScopeAutomated {
		t.Fatalf("mesh_nexthop %+v", it)
	}
	if it := got["mesh_veth_forwarding"]; it.Status != Unknown || it.Scope != ScopeIntegration {
		t.Fatalf("mesh_veth_forwarding %+v", it)
	}
	if it := got["mesh_e2e_forwarding"]; it.Status != PendingSignoff || it.Scope != ScopeHuman {
		t.Fatalf("mesh_e2e_forwarding %+v", it)
	}
	files := map[string]string{}
	for k, v := range b.Files {
		files[k] = v
	}
	// Any default route onto the Mesh veth fails the item: the Mesh is only
	// the underlay of the WireGuard legs.
	p := "nodes/hk-hub/usr/local/sbin/meridian-routes.sh"
	for _, bad := range []string{
		"ip route replace default dev mmesh table 212\n",
		"ip route replace default via 169.254.66.2 dev mmesh table 212\n",
		"ip -6 route replace default via fe80::66:2 dev mmesh table 212\n",
	} {
		files[p] = b.Files[p] + bad
		for _, it := range CheckBundle(defaults.Example(), files) {
			if it.ID == "mesh_nexthop" && it.Status != Fail {
				t.Fatalf("%q not flagged: %+v", bad, it)
			}
		}
	}
	// Without the blackhole behind the underlay routes it fails too.
	for k, v := range b.Files {
		files[k] = strings.ReplaceAll(v, "ip route replace blackhole \"$a/32\" metric 32767", "true")
	}
	for _, it := range CheckBundle(defaults.Example(), files) {
		if it.ID == "mesh_nexthop" && it.Status != Fail {
			t.Fatalf("missing underlay blackhole not flagged: %+v", it)
		}
	}
	// A topology without Mesh edges: nothing to check, although its hub's
	// group switch still names the veth.
	dual, err := compile.Compile(defaults.DualHubExample())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range CheckBundle(defaults.DualHubExample(), dual.Files) {
		if it.ID == "mesh_nexthop" && it.Status == Fail {
			t.Fatalf("a topology without Mesh edges fails mesh_nexthop: %+v", it)
		}
	}
}

func itemsByID(items []Item) map[string]Item {
	got := map[string]Item{}
	for _, it := range items {
		got[it.ID] = it
	}
	return got
}

// raTopology is the example with remote access on and one enabled device.
func raTopology(t *testing.T) model.Topology {
	t.Helper()
	topo := defaults.Example()
	gw, err := remoteaccess.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := remoteaccess.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	topo.RemoteAccess = &model.RemoteAccess{Enabled: true, Endpoint: "home.example.net", ListenPort: 51999, PublicKey: gw.Public, KeyID: "ra-key-test",
		Devices: []model.RemoteDevice{{ID: "dev-aaaa", Name: "phone", Mode: model.RemoteModeFull, Enabled: true, PublicKey: dev.Public, IPv4: "10.67.0.2", IPv6: "fd67::2"}}}
	return topo
}

// Region groups, the boot guard, the chnroute re-add, key placeholders
// and remote access are automated checks of the generated text; remote
// access adds human items (phone, router, IPv6) that are never pass, and a
// limitation for home-only mode. With the feature off nothing about it is
// claimed beyond "not enabled".
func TestNewWorkItemsAndScopes(t *testing.T) {
	off := defaults.Example()
	b, err := compile.Compile(off)
	if err != nil {
		t.Fatal(err)
	}
	got := itemsByID(CheckBundle(off, b.Files))
	for _, id := range []string{"group_marks_routed", "boot_guard_matches", "chnroute_readd", "bundle_keys_placeholder"} {
		if it := got[id]; it.Status != Pass || it.Scope != ScopeAutomated {
			t.Errorf("%s: %+v", id, it)
		}
	}
	if it := got["remote_access_config"]; it.Status != Skip || it.Scope != ScopeAutomated {
		t.Errorf("remote off: %+v", got["remote_access_config"])
	}
	for _, id := range []string{"remote_phone_full", "remote_router_forward", "remote_home_mode"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s listed without remote access", id)
		}
	}
	for id, scope := range map[string]string{"real_exit_switch": ScopeHuman, "unlock_platform_verdicts": ScopeHuman, "lists_update_runtime": ScopeIntegration, "secrets_at_rest": ScopeLimitation} {
		if it, ok := got[id]; !ok || it.Scope != scope {
			t.Errorf("%s: %+v", id, it)
		}
	}

	on := raTopology(t)
	b, err = compile.Compile(on)
	if err != nil {
		t.Fatal(err)
	}
	items := CheckBundle(on, b.Files)
	got = itemsByID(items)
	if it := got["remote_access_config"]; it.Status != Pass {
		t.Fatalf("remote on: %+v", it)
	}
	for _, id := range []string{"remote_phone_full", "remote_phone_home", "remote_router_forward", "remote_ipv6"} {
		if it := got[id]; it.Status != PendingSignoff || it.Scope != ScopeHuman {
			t.Errorf("%s: %+v", id, it)
		}
	}
	if it := got["remote_home_mode"]; it.Status != KnownLimitation {
		t.Errorf("remote_home_mode: %+v", it)
	}
	for _, it := range items {
		if it.Status == Fail {
			t.Errorf("%s fails on a valid topology: %s", it.ID, it.Detail)
		}
		if (it.Scope == ScopeIntegration || it.Scope == ScopeHuman) && it.Status == Pass {
			t.Errorf("%s claims an unexecuted check passed", it.ID)
		}
	}

	// Broken generated text is caught.
	mut := func(path, old, new string) map[string]string {
		files := map[string]string{}
		for k, v := range b.Files {
			files[k] = v
		}
		files[path] = strings.Replace(files[path], old, new, 1)
		return files
	}
	for name, c := range map[string]struct {
		files map[string]string
		id    string
	}{
		"group rule dropped": {mut("nodes/gw/usr/local/sbin/meridian-routes.sh", "ip -6 rule add fwmark 0x10f unreachable", "true"), "group_marks_routed"},
		"guard range short":  {mut("nodes/gw/etc/nftables.d/meridian.nft", "0x101-0x140", "0x101-0x110"), "group_marks_routed"},
		"boot guard differs": {mut("nodes/gw/etc/nftables.d/meridian-guard.nft", `"mra"`, `"mrb"`), "boot_guard_matches"},
		"no chnroute readd":  {mut("nodes/gw/usr/local/sbin/meridian-up.sh", "MERIDIAN_CHNROUTE_SAVED=", "X="), "chnroute_readd"},
		"key in bundle":      {mut("nodes/gw/etc/wireguard/mra.conf", "PrivateKey = __MERIDIAN_SECRET_ra-key-test__", "PrivateKey = "+on.RemoteAccess.PublicKey), "bundle_keys_placeholder"},
		"mra not in guard":   {mut("nodes/gw/etc/nftables.d/meridian.nft", `iifname { "eth0", "mra" } counter drop`, `iifname "eth0" counter drop`), "remote_access_config"},
	} {
		if it := itemsByID(CheckBundle(on, c.files))[c.id]; it.Status != Fail {
			t.Errorf("%s: %s not flagged: %+v", name, c.id, it)
		}
	}
	stale := mut("nodes/gw/usr/local/sbin/meridian-routes.sh", "# failover companions", "ip link set 'mra' up\n# failover companions")
	if it := itemsByID(CheckBundle(off, stale))["remote_access_config"]; it.Status != Fail {
		t.Errorf("mra in the files of a topology without remote access not flagged: %+v", it)
	}
}

// Static routing rejects ingress-interface rules and keeps the legacy IPv4
// cleanup and forward guard, regardless of remote access.
func TestNoIIFUnreachableRule(t *testing.T) {
	for name, topo := range map[string]model.Topology{"off": defaults.Example(), "on": raTopology(t)} {
		b, err := compile.Compile(topo)
		if err != nil {
			t.Fatal(err)
		}
		got := itemsByID(CheckBundle(topo, b.Files))
		if it := got["no_iif_unreachable"]; it.Status != Pass || it.Scope != ScopeAutomated {
			t.Errorf("%s: %+v", name, it)
		}
		if it := got["group_marks_routed"]; it.Status != Pass {
			t.Errorf("%s: per-mark unreachable rules: %+v", name, it)
		}
		files := maps.Clone(b.Files)
		const routes = "nodes/gw/usr/local/sbin/meridian-routes.sh"
		for _, command := range []string{
			"ip rule add iif 'eth0' unreachable priority 17850",
			"ip -family inet rule add priority 17850 iif eth0 unreachable",
			"ip -o -f\tinet rule add priority 17851 iif mra unreachable",
			"ip -netns test -family inet6 rule add iif eth0 to 2000::/3 unreachable",
		} {
			files[routes] = b.Files[routes] + command + "\n"
			if it := itemsByID(CheckBundle(topo, files))["no_iif_unreachable"]; it.Status != Fail || !strings.Contains(it.Detail, command) {
				t.Errorf("%s: an iif rule must fail (%q): %+v", name, command, it)
			}
		}
		files[routes] = b.Files[routes] + "ip -family inet rule del priority 17850 iif eth0 unreachable\n" +
			"ip -f inet rule show iif eth0\n" +
			"ip -family inet rule add fwmark 0x64 lookup 100 priority 17100 # no iif selector\n"
		if it := itemsByID(CheckBundle(topo, files))["no_iif_unreachable"]; it.Status != Pass {
			t.Errorf("%s: cleanup, inspection and mark-only rules must pass: %+v", name, it)
		}
		files[routes] = strings.ReplaceAll(b.Files[routes], "rule del priority 17851 iif", "rule del iif")
		if it := itemsByID(CheckBundle(topo, files))["no_iif_unreachable"]; it.Status != Fail {
			t.Errorf("%s: without the stale-rule cleanup it must fail: %+v", name, it)
		}
		files[routes] = b.Files[routes] + `ip -6 rule add priority 17102 iif "m00" to 2000::/3 unreachable` + "\n"
		if it := itemsByID(CheckBundle(topo, files))["no_iif_unreachable"]; it.Status != Fail {
			t.Errorf("%s: static mode accepted a dynamic IPv6 rule: %+v", name, it)
		}
	}
}

func TestDynamicLANIPv6Checklist(t *testing.T) {
	topo := raTopology(t)
	topo.Settings.DynamicLANIPv6 = true
	topo.Settings.LANIPv6Prefix = ""
	topo.Settings.ROSv6LLA = "fe80::42"
	topo.Settings.LANInterface = "lan0.20"
	for i := range topo.Nodes {
		if topo.Nodes[i].Role == model.RoleGateway {
			topo.Nodes[i].LANInterface = topo.Settings.LANInterface
		}
	}
	b, err := compile.Compile(topo)
	if err != nil {
		t.Fatal(err)
	}
	items := itemsByID(CheckBundle(topo, b.Files))
	for _, id := range []string{"no_iif_unreachable", "no_radvd"} {
		if it := items[id]; it.Status != Pass || it.Scope != ScopeAutomated {
			t.Errorf("%s: %+v", id, it)
		}
	}
	if it := items["no_radvd"]; !strings.Contains(it.Detail, "只通告默认路由") || !strings.Contains(it.Detail, "实际发送的内容需现场核对") {
		t.Errorf("dynamic RA responsibilities and evidence scope: %+v", it)
	}
	if it := items["webrtc_srflx"]; it.Status != PendingSignoff || it.Scope != ScopeHuman {
		t.Errorf("WebRTC still needs a real client: %+v", it)
	}
	if it := items["webrtc_host_gua"]; it.Status != KnownLimitation || it.Scope != ScopeLimitation {
		t.Errorf("host candidate limitation: %+v", it)
	}

	const routes = "nodes/gw/usr/local/sbin/meridian-routes.sh"
	const nft = "nodes/gw/etc/nftables.d/meridian.nft"
	const domestic = "ip -6 rule add priority 17099 iif 'lan0.20' to 2000::/3 fwmark 0x64 lookup 103"
	var tunnelLookup, tunnelDrop string
	for _, line := range strings.Split(b.Files[routes], "\n") {
		if tunnelLookup == "" && strings.HasPrefix(line, "ip -6 rule add priority 17101 iif ") {
			tunnelLookup = line
		}
		if tunnelDrop == "" && strings.HasPrefix(line, "ip -6 rule add priority 17102 iif ") {
			tunnelDrop = line
		}
	}
	if tunnelLookup == "" || tunnelDrop == "" {
		t.Fatal("compiled example did not generate the IPv6 tunnel return rules")
	}
	for _, test := range []struct {
		name, path, before, after, detail string
	}{
		{"IPv4 LAN rule", routes, domestic, domestic + "\nip rule add iif 'lan0.20' unreachable priority 17850", "ip rule add"},
		{"IPv4 remote rule", routes, domestic, domestic + "\nip\t-4 rule add iif mra unreachable priority 17851", "iif mra"},
		{"noncanonical family option", routes, domestic, strings.Replace(domestic, "-6", "-family inet6", 1), "-family inet6"},
		{"wrong LAN", routes, domestic, strings.Replace(domestic, "lan0.20", "eth0", 1), "iif 'eth0'"},
		{"wrong domestic mark", routes, domestic, strings.Replace(domestic, "0x64", "0x65", 1), "0x65"},
		{"wrong domestic table", routes, domestic, strings.Replace(domestic, "lookup 103", "lookup main", 1), "lookup main"},
		{"duplicate domestic rule", routes, domestic, domestic + "\n" + domestic, "多余"},
		{"missing domestic rule", routes, domestic, "", "缺少动态 IPv6"},
		{"unexpected tunnel interface", routes, tunnelDrop, tunnelDrop + "\n" + `ip -6 rule add priority 17102 iif "mra" to 2000::/3 unreachable`, `iif "mra"`},
		{"wrong lookup priority", routes, tunnelLookup, strings.Replace(tunnelLookup, "17101", "17103", 1), "17103"},
		{"lookup uses default", routes, tunnelLookup, strings.TrimSuffix(tunnelLookup, " suppress_prefixlength 0"), "lookup main"},
		{"drop includes all destinations", routes, tunnelDrop, strings.Replace(tunnelDrop, "2000::/3", "::/0", 1), "::/0"},
		{"missing drop", routes, tunnelDrop, "", "缺少动态 IPv6"},
		{"cleanup for wrong interface", routes, "del_rule ip -4 rule del priority 17850 iif 'lan0.20' unreachable", "del_rule ip -4 rule del priority 17850 iif 'eth0' unreachable", "清理命令"},
		{"missing guard", nft, guardBlock(b.Files[nft]), "", "缺少兜底表"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := maps.Clone(b.Files)
			if test.before == "" || !strings.Contains(files[test.path], test.before) {
				t.Fatalf("mutation target is absent: %q", test.before)
			}
			files[test.path] = strings.Replace(files[test.path], test.before, test.after, 1)
			if it := itemsByID(CheckBundle(topo, files))["no_iif_unreachable"]; it.Status != Fail || !strings.Contains(it.Detail, test.detail) {
				t.Errorf("unsafe bundle was not flagged as expected: %+v", it)
			}
		})
	}
}

func TestRadvdChecklistChecksGeneratedFiles(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		topo := defaults.Example()
		topo.Settings.DynamicLANIPv6 = dynamic
		if dynamic {
			topo.Settings.LANIPv6Prefix = ""
			topo.Settings.ROSv6LLA = "fe80::42"
		}
		b, err := compile.Compile(topo)
		if err != nil {
			t.Fatal(err)
		}
		const script = "nodes/gw/usr/local/sbin/meridian-up.sh"
		files := maps.Clone(b.Files)
		files[script] += "# On compatible hosts an operator may manually enable radvd\n"
		if it := itemsByID(CheckBundle(topo, files))["no_radvd"]; it.Status != Pass || strings.Contains(it.Detail, "只通告默认路由") != dynamic {
			t.Errorf("dynamic=%t: comment or mode handling: %+v", dynamic, it)
		}
		files[script] += "systemctl enable --now radvd.service\n"
		if it := itemsByID(CheckBundle(topo, files))["no_radvd"]; it.Status != Fail {
			t.Errorf("dynamic=%t: unexpected generated service activation: %+v", dynamic, it)
		}
		files[script] = b.Files[script]
		files["nodes/gw/etc/radvd.conf"] = "interface eth0 { AdvSendAdvert on; };\n"
		if it := itemsByID(CheckBundle(topo, files))["no_radvd"]; it.Status != Fail {
			t.Errorf("dynamic=%t: unexpected generated radvd.conf: %+v", dynamic, it)
		}
	}
}

// The leak page must not list a protection that does not exist on Linux.
func TestNoIPv6SendRedirectsClaim(t *testing.T) {
	b, err := compile.Compile(defaults.Example())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range CheckBundle(defaults.Example(), b.Files) {
		if it.ID == "send_redirects_v6" || strings.Contains(it.Title, "IPv6 发送重定向") {
			t.Fatalf("checklist still claims IPv6 send_redirects: %+v", it)
		}
	}
	for _, it := range CheckSysctl(map[string]string{}) {
		if strings.Contains(it.Detail, "ipv6.conf.all.send_redirects") {
			t.Fatalf("live check asks for a key Linux does not have: %+v", it)
		}
	}
}

// The resolver settings: the generated config is checked against them, and
// the DNS leak sign-off describes the guarantee that actually holds.
func TestResolverItemsFollowSettings(t *testing.T) {
	byID := func(items []Item) map[string]Item {
		m := map[string]Item{}
		for _, it := range items {
			m[it.ID] = it
		}
		return m
	}
	for _, c := range []struct{ v6, split bool }{{false, false}, {true, true}} {
		topo := defaults.Example()
		topo.Settings.ClientsIPv6ViaGateway = c.v6
		topo.Settings.UnlistedDomesticDNS = c.split
		b, err := compile.Compile(topo)
		if err != nil {
			t.Fatal(err)
		}
		m := byID(CheckBundle(topo, b.Files))
		for _, id := range []string{"dns_aaaa_policy", "unlisted_domestic_dns"} {
			if m[id].Status != Pass || m[id].Scope != ScopeAutomated {
				t.Fatalf("%v: %s = %+v", c, id, m[id])
			}
		}
		leak := m["dnsleak_client"]
		if leak.Status != PendingSignoff {
			t.Fatalf("dnsleak_client %+v", leak)
		}
		if c.split != strings.Contains(leak.Detail, "会同时出现国内解析器") {
			t.Fatalf("split=%v: dnsleak_client does not describe the guarantee: %s", c.split, leak.Detail)
		}
		// A config that contradicts the setting fails.
		files := map[string]string{}
		for k, v := range b.Files {
			files[k] = v
		}
		conf := "nodes/gw/etc/smartdns/smartdns.conf"
		files[conf] = strings.Replace(files[conf], "\nforce-AAAA-SOA yes\n", "\n", 1)
		if !c.v6 && byID(CheckBundle(topo, files))["dns_aaaa_policy"].Status != Fail {
			t.Fatal("a config without force-AAAA-SOA passed while clients' IPv6 is not through the gateway")
		}
	}
}

// The reject mark and "unclassified" are not exit marks: they need no route.
func TestGroupMarksIgnoresRejectAndZero(t *testing.T) {
	nft := "meta mark set 0x65 return\nmeta mark set 0x00000000\nmeta mark set 0x64 return\n"
	if it := groupMarksItem(map[string]string{"nodes/gw/etc/nftables.d/meridian.nft": nft}, "nodes/gw/"); it.Status != Skip {
		t.Fatalf("%+v", it)
	}
}
