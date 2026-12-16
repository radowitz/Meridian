package validate

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
)

func TestExampleTopologyHasNoErrors(t *testing.T) {
	res := Run(defaults.Example())
	var errs []Issue
	for _, iss := range res.Issues {
		if iss.Severity == SeverityError {
			errs = append(errs, iss)
		}
	}
	if len(errs) > 0 {
		t.Fatalf("example topology has errors: %+v", errs)
	}
	exits := 0
	for _, n := range defaults.Example().Nodes {
		if n.Role == model.RoleExit {
			exits++
		}
	}
	if len(res.Paths) != exits {
		t.Fatalf("paths = %d, want %d (one per exit)", len(res.Paths), exits)
	}
	for _, p := range res.Paths {
		joined := strings.Join(p.Nodes, ",")
		for _, id := range []string{"gw", "access", "ix", "hk-hub", p.ExitID} {
			if !strings.Contains(joined, id) {
				t.Fatalf("path to %s = %s, missing %s", p.ExitID, joined, id)
			}
		}
		// An exit with a Mesh leg counts the leg: the Mesh path's 1280 less
		// WireGuard's overhead, on WireGuard's 16-byte boundary.
		want, mesh := 1360, 0
		switch p.ExitID {
		case "v6-v4out", "hk-ix", "hk-2", "us":
			want, mesh = 1216, 1
		}
		if p.MTU != want || p.MSS4 != want-40 || p.MSS6 != want-60 {
			t.Fatalf("path %s mtu = %d (%d/%d), want %d", p.ExitID, p.MTU, p.MSS4, p.MSS6, want)
		}
		if p.ExitID == "v6-v4out" {
			// Its Mesh leg is its path: the last link of the report.
			if len(p.Links) == 0 || p.Links[len(p.Links)-1] != "hub-v6v4-mesh" || len(p.MeshLinks) != 0 {
				t.Fatalf("pure-IPv6 Mesh exit path %v / %v", p.Links, p.MeshLinks)
			}
		} else if len(p.MeshLinks) != mesh {
			t.Fatalf("path %s Mesh links %v, want %d", p.ExitID, p.MeshLinks, mesh)
		}
	}
	hk, ok := GroupTarget(defaults.Example(), "hk")
	if !ok || hk.ID != "hk-ix" {
		t.Fatalf("default hk exit = %+v", hk)
	}
}

func TestRejectsPathThatSkipsIX(t *testing.T) {
	topo := defaults.Example()
	var links []model.Link
	for _, l := range topo.Links {
		if l.ID == "access-ix" || l.ID == "ix-hub" {
			continue
		}
		links = append(links, l)
	}
	// A direct public WG from the relay to the hub would skip the IX.
	links = append(links, model.Link{
		ID: "access-hub-direct", From: "access", To: "hk-hub",
		Transport: model.TransportDirectWG, Enabled: true, MTU: 1420, WGPort: 51999,
	})
	topo.Links = links
	assertError(t, Run(topo), "path_missing_ix")
}

func TestRejectsMeshFromHomeOrAsIXBackup(t *testing.T) {
	topo := defaults.Example()
	topo.Links = append(topo.Links, model.Link{
		ID: "gw-us-mesh", From: "gw", To: "us",
		Transport: model.TransportCFMesh, Enabled: true, Standby: true, MTU: 1280,
	})
	assertError(t, Run(topo), "mesh_bypasses_ix")

	topo = defaults.Example()
	topo.Links = append(topo.Links, model.Link{
		ID: "access-hub-mesh", From: "access", To: "hk-hub",
		Transport: model.TransportCFMesh, Enabled: true, MTU: 1280,
	})
	res := Run(topo)
	assertError(t, res, "mesh_bypasses_ix")
	assertError(t, res, "mesh_not_standby")
}

func TestIXReplacementMustBeProvisionedBeforeModeOn(t *testing.T) {
	topo := defaults.Example()
	var links []model.Link
	for _, l := range topo.Links {
		if l.Transport == model.TransportIXReplacementWSS {
			continue
		}
		links = append(links, l)
	}
	topo.Links = links
	res := Run(topo)
	assertSeverity(t, res, "ix_replacement_not_provisioned", SeverityWarning)

	topo.Settings.IXReplacementMode = true
	assertError(t, Run(topo), "ix_replacement_not_provisioned")
}

func TestReplacementWSSCannotBeActiveByDefault(t *testing.T) {
	topo := defaults.Example()
	for i := range topo.Links {
		if topo.Links[i].ID == "access-hub-wss" {
			topo.Links[i].Standby = false
		}
	}
	assertError(t, Run(topo), "ix_replacement_not_standby")
}

func TestNATDialOutRules(t *testing.T) {
	topo := defaults.Example()
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "tw" {
			topo.Nodes[i].EndpointV4 = "198.51.100.50"
		}
	}
	assertError(t, Run(topo), "nat_endpoint_forbidden")

	topo = defaults.Example()
	for i := range topo.Links {
		if topo.Links[i].ID == "tw-hub" {
			topo.Links[i].From = "hk-hub"
			topo.Links[i].To = "tw"
			zero := 0
			topo.Links[i].Keepalive = &zero
		}
	}
	res := Run(topo)
	assertError(t, res, "nat_dial_direction")
	assertError(t, res, "nat_keepalive_required")
}

// A dial-out (NAT) exit can still get a Mesh backup edge from the primary
// hub: nothing dials over a Mesh edge, so the dial-direction rule does not
// apply to it.
func TestNATDialOutExitMeshEdge(t *testing.T) {
	topo := defaults.Example()
	topo.Links = append(topo.Links, model.Link{ID: "hub-tw-mesh", Name: "mesh", From: "hk-hub", To: "tw",
		Transport: model.TransportCFMesh, Enabled: true, Standby: true, MTU: 1280})
	res := Run(topo)
	for _, c := range []string{"nat_dial_direction", "nat_keepalive_required", "nat_endpoint_forbidden"} {
		if hasCode(res, c) {
			t.Fatalf("Mesh edge to a dial-out exit reported %s: %+v", c, res)
		}
	}
}

func TestNetflixRequiresResidential(t *testing.T) {
	topo := defaults.Example()
	for i := range topo.Rules {
		if topo.Rules[i].ID == "auto-netflix" {
			topo.Rules[i].TargetGroup = ""
			topo.Rules[i].TargetExit = "hk-ix"
		}
	}
	assertError(t, Run(topo), "residential_required")
	// Aimed at a group without require_residential: same refusal.
	topo = defaults.Example()
	for i := range topo.Rules {
		if topo.Rules[i].ID == "auto-netflix" {
			topo.Rules[i].TargetGroup = "hk"
		}
	}
	assertError(t, Run(topo), "residential_required")
}

func TestPureV6ExitNeedsWorkaround(t *testing.T) {
	topo := defaults.Example()
	topo.Nodes = append(topo.Nodes, model.Node{
		ID: "v6only", Name: "纯 v6 出口", Role: model.RoleExit, Region: "us",
		Managed: true, PathV4: false, PathV6: true, EgressV4: false, EgressV6: true,
	})
	topo.Links = append(topo.Links, model.Link{
		ID: "hub-v6", From: "hk-hub", To: "v6only",
		Transport: model.TransportDirectWG, Enabled: true, MTU: 1420, WGPort: 51910,
	})
	assertError(t, Run(topo), "pure_v6_unreachable")

	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "v6only" {
			topo.Nodes[i].V6Workaround = model.WorkaroundDualstackRelay
		}
	}
	res := Run(topo)
	if hasCode(res, "pure_v6_unreachable") {
		t.Fatal("selecting a workaround should clear pure_v6_unreachable")
	}
	if !hasCode(res, "workaround_not_wired") {
		t.Fatal("an unwired dual-stack relay must still be rejected")
	}
}

func TestMTUBelow1280Rejected(t *testing.T) {
	topo := defaults.Example()
	for i := range topo.Links {
		if topo.Links[i].ID == "gw-access" {
			topo.Links[i].WSSMTU = 1200
		}
	}
	assertError(t, Run(topo), "mtu_too_low")
}

func TestULAMustNotCollideWithLAN(t *testing.T) {
	topo := defaults.Example()
	topo.Settings.LANIPv6Prefix = "fd66:0:0:1::/64"
	assertError(t, Run(topo), "prefix_conflict")

	topo = defaults.Example()
	for i := range topo.Links {
		if topo.Links[i].ID == "gw-access" {
			topo.Links[i].FromV4 = "192.0.2.20"
		}
	}
	assertError(t, Run(topo), "prefix_conflict")
}

// A ULA LAN prefix is classified domestic ahead of the gateway's ULA drop,
// so it must be one exact network clear of tunnel and transit space; a
// global prefix is not touched, and nothing may contain all of fc00::/7.
func TestLANIPv6PrefixLimits(t *testing.T) {
	errs := func(lan string, mut func(*model.Topology)) []Issue {
		topo := raTopo()
		topo.Settings.LANIPv6Prefix = lan
		if mut != nil {
			mut(&topo)
		}
		var out []Issue
		for _, i := range Run(topo).Issues {
			if i.Severity == SeverityError {
				out = append(out, i)
			}
		}
		return out
	}
	for _, ok := range []string{"2001:db8:100::/64", "2001:db8:100::/56", "fd12:3456:789a:1::/64", "fd12:3456:789a::/48", "fc00:1:2:3::/64"} {
		if e := errs(ok, nil); len(e) != 0 {
			t.Errorf("%s: unexpected errors %+v", ok, e)
		}
	}
	for _, c := range []struct {
		lan, code, why string
		mut            func(*model.Topology)
	}{
		{"::/0", "prefix_conflict", "contains fc00::/7 (and fd66::/48)", nil},
		{"fc00::/6", "prefix_conflict", "contains fc00::/7", nil},
		{"8000::/1", "prefix_conflict", "contains fc00::/7", nil},
		{"fd00::/8", "prefix_conflict", "covers fd66::/48", nil},
		{"fc00::/8", "prefix_conflict", "a ULA LAN wider than /48", nil},
		{"fd12:3456:789a:1::1/64", "prefix_conflict", "host bits set", nil},
		{"192.168.0.0/16", "prefix_conflict", "not IPv6", nil},
		{"fd66:0:0:ff::/64", "prefix_conflict", "the transit /64", func(tp *model.Topology) { tp.Settings.ULAPrefix = "fd66:1::/48" }},
		{"fd66::/64", "prefix_conflict", "fd66::/48 although ula_prefix is elsewhere", func(tp *model.Topology) { tp.Settings.ULAPrefix = "fd66:1::/48" }},
		{"fd12:3456:789a:1::/64", "prefix_conflict", "the configured transit prefix", func(tp *model.Topology) { tp.Settings.TransitV6Prefix = "fd12:3456:789a::/48" }},
		{"fd67::/64", "remote_prefix_conflict", "the device pool", nil},
	} {
		found := false
		for _, i := range errs(c.lan, c.mut) {
			found = found || (i.Code == c.code && strings.Contains(i.Message, "局域网 IPv6"))
		}
		if !found {
			t.Errorf("%s (%s): no %s error", c.lan, c.why, c.code)
		}
	}
}

func TestAAAAFilterIsWarningNotACountryChange(t *testing.T) {
	res := Run(defaults.Example())
	found := false
	for _, iss := range res.Issues {
		if iss.Code == "aaaa_filtered" {
			found = true
			if iss.Severity != SeverityWarning {
				t.Fatalf("severity %s", iss.Severity)
			}
			if strings.Contains(iss.Message, "别的国家") == false && strings.Contains(iss.Message, "同一出口") == false {
				t.Fatal(iss.Message)
			}
		}
	}
	if !found {
		t.Fatal("expected aaaa_filtered warning for the v4-only TW/SG exits")
	}
}

func TestImageAndNAT64Prefix(t *testing.T) {
	topo := defaults.Example()
	topo.Settings.MeshImage = "cloudflare/mesh:latest"
	topo.Settings.RegioncheckImage = "lmc999/regioncheck:2024.1"
	if Run(topo).HasErrors() {
		t.Fatal(Run(topo).Issues)
	}
	topo.Settings.MeshImage = "cloudflare/mesh:latest;rm"
	assertError(t, Run(topo), "bad_image")
	topo = defaults.Example()
	topo.Settings.NAT64.Prefix = "64:ff9b::/96\nip route replace default via 192.0.2.1"
	assertError(t, Run(topo), "nat64_prefix")
}

func assertError(t *testing.T, res Result, code string) {
	t.Helper()
	for _, iss := range res.Issues {
		if iss.Code == code && iss.Severity == SeverityError {
			return
		}
	}
	t.Fatalf("missing error %s in %+v", code, res.Issues)
}

func assertSeverity(t *testing.T, res Result, code, sev string) {
	t.Helper()
	for _, iss := range res.Issues {
		if iss.Code == code && iss.Severity == sev {
			return
		}
	}
	t.Fatalf("missing %s/%s in %+v", code, sev, res.Issues)
}

func hasCode(res Result, code string) bool {
	for _, iss := range res.Issues {
		if iss.Code == code && iss.Severity == SeverityError {
			return true
		}
	}
	return false
}

func setGroup(topo *model.Topology, id string, fn func(g *model.RegionGroup)) {
	for i := range topo.Groups {
		if topo.Groups[i].ID == id {
			fn(&topo.Groups[i])
		}
	}
}

func setRule(topo *model.Topology, id string, fn func(r *model.Rule)) {
	for i := range topo.Rules {
		if topo.Rules[i].ID == id {
			fn(&topo.Rules[i])
		}
	}
}

func TestExampleGroupsValidate(t *testing.T) {
	res := Run(defaults.Example())
	for _, iss := range res.Issues {
		if iss.GroupID != "" && iss.Severity == SeverityError {
			t.Errorf("example group issue: %+v", iss)
		}
	}
}

// Group modes, choices and constraints that contradict each other, and
// rules that would configure a second place, are refused.
func TestRegionGroupConflicts(t *testing.T) {
	cases := []struct {
		name string
		code string
		edit func(topo *model.Topology)
	}{
		{"chosen in auto", "chosen_in_auto", func(topo *model.Topology) {
			setGroup(topo, "us", func(g *model.RegionGroup) { g.Chosen = "us-2" })
		}},
		{"on_failure in auto", "on_failure_in_auto", func(topo *model.Topology) {
			setGroup(topo, "us", func(g *model.RegionGroup) { g.OnFailure = model.OnFailureHold })
		}},
		{"manual without choice", "chosen_not_eligible", func(topo *model.Topology) {
			setGroup(topo, "us-pin", func(g *model.RegionGroup) { g.Chosen = "" })
		}},
		{"manual choice outside the group", "chosen_not_eligible", func(topo *model.Topology) {
			setGroup(topo, "us-pin", func(g *model.RegionGroup) { g.Chosen = "jp" })
		}},
		{"manual choice excluded by a constraint", "chosen_not_eligible", func(topo *model.Topology) {
			setGroup(topo, "hk", func(g *model.RegionGroup) {
				g.Mode, g.Chosen, g.Members = model.GroupManual, "hk-resi", append(g.Members, "hk-resi")
			})
		}},
		{"require and exclude residential", "constraint_conflict", func(topo *model.Topology) {
			setGroup(topo, "hk", func(g *model.RegionGroup) { g.RequireResidential = true })
		}},
		{"rule needs v6, group does not require it", "constraint_conflict", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.RequireV6 = true })
		}},
		{"rule pinned to an exit without v6", "constraint_conflict", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.RequireV6, r.TargetGroup, r.TargetExit = true, "", "sg" })
		}},
		{"rule still carries a mode", "rule_mode_removed", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.Mode = model.ModePin })
		}},
		{"rule not migrated", "legacy_pool_target", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.TargetPool, r.TargetGroup = "us", "" })
		}},
		{"rule aims at a group and an exit", "rule_target_conflict", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.TargetExit = "us" })
		}},
		{"unknown group", "group_not_found", func(topo *model.Topology) {
			setRule(topo, "auto-openai", func(r *model.Rule) { r.TargetGroup = "nope" })
		}},
		{"unknown member", "group_member_invalid", func(topo *model.Topology) {
			setGroup(topo, "us", func(g *model.RegionGroup) { g.Members = append(g.Members, "ghost") })
		}},
		{"no default group", "no_default_exit", func(topo *model.Topology) { topo.Settings.DefaultGroup = "" }},
		{"default group without eligible member", "no_default_exit", func(topo *model.Topology) {
			setGroup(topo, "hk", func(g *model.RegionGroup) { g.RequireV6, g.Members = false, []string{"hk-resi"} })
		}},
		{"bad group id", "bad_id", func(topo *model.Topology) {
			topo.Groups = append(topo.Groups, model.RegionGroup{ID: "Bad ID", Mode: model.GroupAuto})
		}},
		{"bad mode", "invalid_field", func(topo *model.Topology) {
			setGroup(topo, "jp", func(g *model.RegionGroup) { g.Mode = "sometimes" })
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			topo := defaults.Example()
			c.edit(&topo)
			assertError(t, Run(topo), c.code)
		})
	}
}

// Several groups per region are fine, and an exit may be in several groups.
func TestSeveralGroupsPerRegion(t *testing.T) {
	topo := defaults.Example()
	topo.Groups = append(topo.Groups, model.RegionGroup{
		ID: "hk-all", Name: "香港全部", Region: "hk", Mode: model.GroupManual, Chosen: "hk-resi",
		Members: []string{"hk-2", "hk-resi", "hk-ix"},
	})
	for _, iss := range Run(topo).Issues {
		if iss.GroupID == "hk-all" && iss.Severity == SeverityError {
			t.Fatalf("unexpected: %+v", iss)
		}
	}
	n, ok := GroupTarget(topo, "hk-all")
	if !ok || n.ID != "hk-resi" {
		t.Fatalf("manual target = %+v", n)
	}
}

func TestTooManyMarks(t *testing.T) {
	topo := defaults.Example()
	for i := 0; i < 240; i++ {
		topo.Groups = append(topo.Groups, model.RegionGroup{ID: "g" + strconv.Itoa(i), Name: "g", Mode: model.GroupAuto, Members: []string{"jp"}})
	}
	assertError(t, Run(topo), "too_many_marks")
}

func TestListSourceAndGeositeFiles(t *testing.T) {
	has := func(r Result, code string) bool {
		for _, i := range r.Issues {
			if i.Code == code {
				return true
			}
		}
		return false
	}
	topo := defaults.Example()
	for _, ok := range []string{"", "domestic", "overseas", "automatic"} {
		topo.Settings.ListSource = ok
		if has(Run(topo), "bad_list_source") {
			t.Fatalf("%q refused", ok)
		}
	}
	topo.Settings.ListSource = "https://mirror.example"
	if !has(Run(topo), "bad_list_source") {
		t.Fatal("bad list source accepted")
	}
	topo = defaults.Example()
	base := topo.Rules[0]
	a, b := base, base
	a.ID, a.MatchType, a.Geosite = "ga", model.MatchGeosite, "foo-bar"
	b.ID, b.MatchType, b.Geosite = "gb", model.MatchGeosite, "foo_bar"
	topo.Rules = append(topo.Rules, a, b)
	if !has(Run(topo), "geosite_name_collision") {
		t.Fatal("two geosite names on one file accepted")
	}
}

func raKey(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return base64.StdEncoding.EncodeToString(k)
}

// raTopo is the example with a valid, enabled remote-access block. The keys
// are public keys (not secrets) made of fixed bytes.
func raTopo() model.Topology {
	t := defaults.Example()
	t.RemoteAccess = &model.RemoteAccess{Enabled: true, Endpoint: "home.example.net", ListenPort: 51999,
		PublicKey: raKey(1), KeyID: "ra-key-test",
		Devices: []model.RemoteDevice{
			{ID: "dev-a", Name: "phone", Mode: model.RemoteModeFull, Enabled: true, PublicKey: raKey(2), IPv4: "10.67.0.2", IPv6: "fd67::2"},
			{ID: "dev-b", Name: "laptop", Mode: model.RemoteModeHome, Enabled: true, PublicKey: raKey(3), IPv4: "10.67.0.3", IPv6: "fd67::3"},
		}}
	return t
}

func remoteErrs(t model.Topology) []Issue {
	var out []Issue
	for _, i := range Run(t).Issues {
		if i.Severity == SeverityError && strings.HasPrefix(i.Code, "remote_") {
			out = append(out, i)
		}
	}
	return out
}

func TestRemoteAccessValid(t *testing.T) {
	if errs := remoteErrs(raTopo()); len(errs) != 0 {
		t.Fatalf("%+v", errs)
	}
	for _, i := range Run(raTopo()).Issues {
		if i.Severity == SeverityError {
			t.Fatalf("unexpected error %+v", i)
		}
	}
	off := raTopo()
	off.RemoteAccess.Enabled = false
	off.RemoteAccess.ListenPort = 53
	if errs := remoteErrs(off); len(errs) != 0 {
		t.Fatalf("a disabled block is not compiled and must not block the topology: %+v", errs)
	}
	if len(CheckRemoteAccessConfig(off)) == 0 {
		t.Fatal("the API check must still see the conflict")
	}
}

func TestRemoteAccessConflicts(t *testing.T) {
	ports := GatewayPorts(raTopo())
	var tunnelPort, localPort int
	for p, why := range ports {
		if strings.Contains(why, "WireGuard 端口") && tunnelPort == 0 {
			tunnelPort = p
		}
		if strings.Contains(why, "wstunnel") && localPort == 0 {
			localPort = p
		}
	}
	if tunnelPort == 0 || localPort == 0 {
		t.Fatalf("example gateway ports not found: %v", ports)
	}
	cases := []struct {
		name  string
		edit  func(t *model.Topology)
		code  string
		field string
	}{
		{"no endpoint", func(t *model.Topology) { t.RemoteAccess.Endpoint = "" }, "remote_endpoint", "endpoint"},
		{"endpoint with port", func(t *model.Topology) { t.RemoteAccess.Endpoint = "home.example.net:51999" }, "remote_endpoint", "endpoint"},
		{"endpoint with space", func(t *model.Topology) { t.RemoteAccess.Endpoint = "home example" }, "remote_endpoint", "endpoint"},
		{"no port", func(t *model.Topology) { t.RemoteAccess.ListenPort = 0 }, "remote_port", "listen_port"},
		{"port range", func(t *model.Topology) { t.RemoteAccess.ListenPort = 70000 }, "remote_port", "listen_port"},
		{"dns port", func(t *model.Topology) { t.RemoteAccess.ListenPort = 53 }, "remote_port_conflict", "listen_port"},
		{"dot port", func(t *model.Topology) { t.RemoteAccess.ListenPort = 853 }, "remote_port_conflict", "listen_port"},
		{"panel port", func(t *model.Topology) { t.RemoteAccess.ListenPort = 8787 }, "remote_port_conflict", "listen_port"},
		{"tunnel port", func(t *model.Topology) { t.RemoteAccess.ListenPort = tunnelPort }, "remote_port_conflict", "listen_port"},
		{"wstunnel port", func(t *model.Topology) { t.RemoteAccess.ListenPort = localPort }, "remote_port_conflict", "listen_port"},
		{"wss listen", func(t *model.Topology) {
			for i := range t.Nodes {
				if t.Nodes[i].ID == "gw" {
					t.Nodes[i].WSSListenPort = 51999
				}
			}
		}, "remote_port_conflict", "listen_port"},
		{"v4 in LAN", func(t *model.Topology) { *t = privateLAN(*t); t.RemoteAccess.IPv4Prefix = "10.77.0.128/25" }, "remote_prefix_conflict", "ipv4_prefix"},
		{"v4 covers LAN", func(t *model.Topology) { *t = privateLAN(*t); t.RemoteAccess.IPv4Prefix = "10.77.0.0/16" }, "remote_prefix_conflict", "ipv4_prefix"},
		{"v4 in tunnel plan", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "10.66.5.0/24" }, "remote_prefix_conflict", "ipv4_prefix"},
		{"v4 covers tunnel plan", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "10.0.0.0/16" }, "", ""},
		{"v4 transit", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "10.66.200.0/24" }, "remote_prefix_conflict", "ipv4_prefix"},
		{"v4 mesh", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "169.254.66.0/29" }, "remote_prefix", "ipv4_prefix"},
		{"v4 cloudflare", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "100.96.0.0/24" }, "remote_prefix", "ipv4_prefix"},
		{"v4 public", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "198.51.100.0/24" }, "remote_prefix", "ipv4_prefix"},
		{"v4 not masked", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "10.67.0.1/24" }, "remote_prefix", "ipv4_prefix"},
		{"v4 too small", func(t *model.Topology) { t.RemoteAccess.IPv4Prefix = "10.67.0.0/30" }, "remote_prefix", "ipv4_prefix"},
		{"v4 rule cidr", func(t *model.Topology) {
			t.Rules = append(t.Rules, model.Rule{ID: "c1", Name: "c", Manual: true, Enabled: true, MatchType: model.MatchCIDR, MatchValue: "10.67.0.128/25", TargetGroup: t.Settings.DefaultGroup})
		}, "remote_prefix_conflict", "ipv4_prefix"},
		{"v4 link address", func(t *model.Topology) {
			t.Links[0].FromV4, t.Links[0].ToV4 = "10.67.0.250", "10.67.0.249"
		}, "remote_prefix_conflict", "ipv4_prefix"},
		{"v6 in fd66", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "fd66:0:0:5::/64" }, "remote_prefix_conflict", "ipv6_prefix"},
		{"v6 covers fd66", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "fd00::/48" }, "", ""},
		{"v6 transit", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "fd66:0:0:ff::/64" }, "remote_prefix_conflict", "ipv6_prefix"},
		{"v6 LAN", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "2001:db8:100::/64" }, "remote_prefix_conflict", "ipv6_prefix"},
		{"v6 self-check probe", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "2001:db8:ffff::/64" }, "remote_prefix_conflict", "ipv6_prefix"},
		{"v6 public", func(t *model.Topology) { t.RemoteAccess.IPv6Prefix = "240e:391:e2d:1::/64" }, "remote_prefix", "ipv6_prefix"},
		{"v6 NAT64", func(t *model.Topology) {
			t.Settings.NAT64.Prefix = "fd67::/96"
		}, "remote_prefix_conflict", "ipv6_prefix"},
		{"v6 mesh route", func(t *model.Topology) {
			t.Links[0].MeshRoutes = []string{"fd67::/80"}
		}, "remote_prefix_conflict", "ipv6_prefix"},
		{"lan iface", func(t *model.Topology) {
			t.Settings.LANInterface = "mra"
			for i := range t.Nodes {
				if t.Nodes[i].Role == model.RoleGateway {
					t.Nodes[i].LANInterface = ""
				}
			}
		}, "remote_lan_interface", "lan_interface"},
		{"no key", func(t *model.Topology) { t.RemoteAccess.PublicKey = "" }, "remote_key", "public_key"},
		{"dup address", func(t *model.Topology) { t.RemoteAccess.Devices[1].IPv4 = "10.67.0.2" }, "remote_device", "ipv4"},
		{"gateway address", func(t *model.Topology) { t.RemoteAccess.Devices[1].IPv4 = "10.67.0.1" }, "remote_device", "ipv4"},
		{"broadcast", func(t *model.Topology) { t.RemoteAccess.Devices[1].IPv4 = "10.67.0.255" }, "remote_device", "ipv4"},
		{"outside pool", func(t *model.Topology) { t.RemoteAccess.Devices[1].IPv6 = "fd68::3" }, "remote_device", "ipv6"},
		{"dup key", func(t *model.Topology) { t.RemoteAccess.Devices[1].PublicKey = raKey(2) }, "remote_device", "public_key"},
		{"gateway key", func(t *model.Topology) { t.RemoteAccess.Devices[1].PublicKey = raKey(1) }, "remote_device", "public_key"},
		{"bad mode", func(t *model.Topology) { t.RemoteAccess.Devices[1].Mode = "split" }, "remote_device", "mode"},
		{"dup id", func(t *model.Topology) { t.RemoteAccess.Devices[1].ID = "dev-a" }, "remote_device", "id"},
		{"too many", func(t *model.Topology) {
			for i := 0; i < model.MaxRemoteDevices; i++ {
				t.RemoteAccess.Devices = append(t.RemoteAccess.Devices, model.RemoteDevice{ID: "dev-x" + strconv.Itoa(i), Name: "x", Mode: model.RemoteModeFull,
					PublicKey: raKey(byte(10 + i)), IPv4: "10.67.0." + strconv.Itoa(10+i), IPv6: "fd67::" + strconv.FormatInt(int64(10+i), 16)})
			}
		}, "remote_device_limit", "devices"},
	}
	for _, c := range cases {
		topo := raTopo()
		c.edit(&topo)
		errs := remoteErrs(topo)
		if c.code == "" {
			// Overlap rules are symmetric: a pool containing a planned
			// block is refused as well.
			if len(errs) == 0 {
				t.Errorf("%s: no error", c.name)
			}
			continue
		}
		found := false
		for _, e := range errs {
			found = found || (e.Code == c.code && e.Field == c.field)
		}
		if !found {
			t.Errorf("%s: want %s/%s, got %+v", c.name, c.code, c.field, errs)
		}
	}
}

// The recommended IPv6 pool is accepted although it is not a ULA.
func TestRemoteAccessRecommendedV6Pool(t *testing.T) {
	topo := raTopo()
	topo.RemoteAccess.IPv6Prefix = model.RecommendedRemoteV6Prefix
	for i, a := range []string{"2001:db8:67::2", "2001:db8:67::3"} {
		topo.RemoteAccess.Devices[i].IPv6 = a
	}
	if errs := remoteErrs(topo); len(errs) != 0 {
		t.Fatalf("%+v", errs)
	}
}

// A gateway LAN inside 10.66.0.0/16 is dropped by the classify chain
// before the private-range rule; it must be refused even when no tunnel
// address happens to fall inside it.
func TestGatewayLANIPv4OutsideTunnelSpace(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*model.Topology)
		want bool
	}{
		{"default", func(*model.Topology) {}, false},
		{"lan in 10.66", func(t *model.Topology) { t.Settings.GatewayLANIP = "10.66.5.2/24" }, true},
		{"lan covers 10.66", func(t *model.Topology) { t.Settings.GatewayLANIP = "10.0.0.2/8" }, true},
		{"lan in custom transit", func(t *model.Topology) {
			t.Settings.TransitV4Prefix = "10.70.0.0/24"
			t.Settings.GatewayLANIP = "10.70.0.5/16"
		}, true},
		{"other 10/8 lan", func(t *model.Topology) { t.Settings.GatewayLANIP = "10.67.5.2/24" }, false},
		{"gateway node lan", func(t *model.Topology) {
			for i := range t.Nodes {
				if t.Nodes[i].Role == model.RoleGateway {
					t.Nodes[i].LANIPv4 = "10.66.5.2/24"
				}
			}
		}, true},
	} {
		topo := defaults.Example()
		tc.mut(&topo)
		res := Run(topo)
		got := false
		for _, i := range res.Issues {
			if i.Code == "prefix_conflict" && strings.Contains(i.Message, "10.66.0.0/16") && i.Severity == SeverityError {
				got = true
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %v want %v: %+v", tc.name, got, tc.want, res.Issues)
		}
	}
}

// CIDR rules whose whole destination the classify chain settles before the
// rule sets never apply: they are errors naming the rule and the reason.
func TestRuleShadowedByClassifyChain(t *testing.T) {
	for _, tc := range []struct {
		name, dst, lan6, reason string
	}{
		{"tunnel space", "10.66.3.0/24", "", "10.66.0.0/16"},
		{"tunnel host", "10.66.1.1", "", "10.66.0.0/16"},
		{"ula outside lan", "fd12:3456::/64", "", "fc00::/7"},
		{"ula outside ula lan", "fd12:3456::/64", "fd00:1:2:3::/64", "fc00::/7"},
		{"inside ula lan", "fd00:1:2:3::/80", "fd00:1:2:3::/64", "局域网 ULA 前缀"},
		{"underlay endpoint", "203.0.113.10/32", "", "隧道端点"},
		{"link-local", "fe80::/64", "", "链路本地"},
		{"multicast", "239.1.0.0/16", "", "组播"},
		{"public ok", "198.51.100.0/24", "", ""},
		{"covers tunnel ok", "10.0.0.0/8", "", ""},
		{"covers ula ok", "fc00::/6", "", ""},
		{"global v6 ok", "2001:db8:1::/48", "", ""},
	} {
		topo := defaults.Example()
		if tc.lan6 != "" {
			topo.Settings.LANIPv6Prefix = tc.lan6
		}
		topo.Rules = append(topo.Rules, model.Rule{ID: "shadow", Name: "被遮住的规则", Manual: true, Enabled: true,
			MatchType: model.MatchCIDR, MatchValue: tc.dst, TargetGroup: topo.Settings.DefaultGroup})
		var got *Issue
		for _, i := range Run(topo).Issues {
			if i.Code == "rule_unreachable" && i.RuleID == "shadow" {
				i := i
				got = &i
			}
		}
		switch {
		case tc.reason == "" && got != nil:
			t.Errorf("%s: unexpected %+v", tc.name, *got)
		case tc.reason != "" && got == nil:
			t.Errorf("%s: no rule_unreachable", tc.name)
		case got != nil && (got.Severity != SeverityError || !strings.Contains(got.Message, "被遮住的规则") || !strings.Contains(got.Message, tc.reason)):
			t.Errorf("%s: message %+v lacks %q", tc.name, *got, tc.reason)
		}
	}
	// A disabled rule is not reported.
	topo := defaults.Example()
	topo.Rules = append(topo.Rules, model.Rule{ID: "off", Name: "off", Manual: true, Enabled: false, MatchType: model.MatchCIDR, MatchValue: "10.66.3.0/24", TargetGroup: topo.Settings.DefaultGroup})
	if hasCode(Run(topo), "rule_unreachable") {
		t.Fatal("disabled rule reported")
	}
}

// fd66::/64 holds the region-group resolver addresses (fd66::53:0/112):
// no tunnel address and no configured transit or NAT64 prefix may use it.
func TestGroupResolverReserved(t *testing.T) {
	if GroupResolverAddr(0).String() != "fd66::53:1" || GroupResolverAddr(19).String() != "fd66::53:14" {
		t.Fatalf("resolver addresses moved: %s %s", GroupResolverAddr(0), GroupResolverAddr(19))
	}
	if !GroupResolverNet.Contains(GroupResolverAddr(239)) {
		t.Fatal("the last mark index is outside the resolver range")
	}
	for _, iss := range Run(defaults.Example()).Issues {
		if iss.Code == "group_resolver_conflict" {
			t.Fatalf("example: %+v", iss)
		}
	}
	for _, c := range []struct {
		name string
		mut  func(*model.Topology)
		bad  bool
	}{
		{"link address on a resolver address", func(tp *model.Topology) { tp.Links[0].FromULA = "fd66::53:1" }, true},
		{"link address elsewhere in fd66::/64", func(tp *model.Topology) { tp.Links[0].ToULA = "fd66::2" }, true},
		{"link address in fd66:0:0:1::/64", func(tp *model.Topology) { tp.Links[0].ToULA = "fd66:0:0:1::9" }, false},
		{"transit prefix over fd66::/64", func(tp *model.Topology) { tp.Settings.TransitV6Prefix = "fd66::/64" }, true},
		{"transit prefix covering fd66::/48", func(tp *model.Topology) { tp.Settings.TransitV6Prefix = "fd66::/48" }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			topo := defaults.Example()
			c.mut(&topo)
			got := false
			for _, iss := range Run(topo).Issues {
				if iss.Code == "group_resolver_conflict" && iss.Severity == SeverityError {
					got = true
				}
			}
			if got != c.bad {
				t.Fatalf("group_resolver_conflict = %v, want %v", got, c.bad)
			}
		})
	}
}

// ---- stable allocation and the unified address checks ----

func migratedDual() model.Topology {
	t := defaults.DualHubExample()
	model.MigrateAllocations(&t)
	return t
}

func issueFor(res Result, code, linkOrNode, field string) *Issue {
	for i, is := range res.Issues {
		if is.Code == code && (is.LinkID == linkOrNode || is.NodeID == linkOrNode || is.GroupID == linkOrNode) && is.Field == field {
			return &res.Issues[i]
		}
	}
	return nil
}

func setLink(t *model.Topology, id string, f func(*model.Link)) {
	for i := range t.Links {
		if t.Links[i].ID == id {
			f(&t.Links[i])
			return
		}
	}
	panic("no link " + id)
}

func TestMigratedDualHubHasNoErrors(t *testing.T) {
	for _, iss := range Run(migratedDual()).Issues {
		if iss.Severity == SeverityError {
			t.Fatalf("migrated dual-hub example: %+v", iss)
		}
	}
}

// The case real deployment missed: a typed-in address in another link's
// automatic subnet. The issue names the manual link and its field.
func TestManualAddressInAutomaticSubnetRefused(t *testing.T) {
	topo := migratedDual()
	slot, _ := topo.Allocations.LinkSlot("ix-dc2")
	w4, e4, w6, _ := model.LinkAutoAddrs(slot)
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.FromV4, l.ToV4 = w4, e4 })
	is := issueFor(Run(topo), "subnet_overlap", "ix-dc1", "from_v4")
	if is == nil || !strings.Contains(is.Message, "ix-dc2") || !strings.Contains(is.Message, "自动分配") {
		t.Fatalf("issue = %+v; all: %+v", is, Run(topo).Issues)
	}
	// Only one side typed in (the other keeps the slot's default): still
	// refused, on that field.
	topo = migratedDual()
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.ToV4 = e4 })
	if is := issueFor(Run(topo), "subnet_overlap", "ix-dc1", "to_v4"); is == nil {
		t.Fatalf("to_v4 overlap not refused: %+v", Run(topo).Issues)
	}
	// IPv6 too.
	topo = migratedDual()
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.FromULA = w6 })
	if is := issueFor(Run(topo), "subnet_overlap", "ix-dc1", "from_ula"); is == nil {
		t.Fatalf("from_ula overlap not refused: %+v", Run(topo).Issues)
	}
	// The WSS leg of udp_wss_failover has its own subnet.
	topo = migratedDual()
	gs, _ := topo.Allocations.LinkSlot("gw-access")
	c4, c42, _, _ := model.LinkCompanionAddrs(gs)
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.FromV4, l.ToV4 = c4, c42 })
	if is := issueFor(Run(topo), "subnet_overlap", "ix-dc1", "from_v4"); is == nil || !strings.Contains(is.Message, "WSS 腿") {
		t.Fatalf("WSS-leg overlap not refused: %+v", is)
	}
	// Two manual links in one /30 (identical subnets were not refused before).
	topo = migratedDual()
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.FromV4, l.ToV4 = "10.66.90.1", "10.66.90.2" })
	setLink(&topo, "ix-dc2", func(l *model.Link) { l.FromV4, l.ToV4 = "10.66.90.1", "10.66.90.2" })
	assertError(t, Run(topo), "subnet_overlap")
	// A free manual subnet is fine.
	topo = migratedDual()
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.FromV4, l.ToV4 = "10.66.90.1", "10.66.90.2" })
	if hasCode(Run(topo), "subnet_overlap") {
		t.Fatalf("free manual subnet refused: %+v", Run(topo).Issues)
	}
	// The same holds for a document without the table (its positions).
	legacy := defaults.DualHubExample()
	setLink(&legacy, "ix-dc1", func(l *model.Link) { l.FromV4, l.ToV4 = w4, e4 })
	if is := issueFor(Run(legacy), "subnet_overlap", "ix-dc1", "from_v4"); is == nil {
		t.Fatal("overlap with a position-derived subnet not refused")
	}
}

func TestManualAddressInReservedRangeRefused(t *testing.T) {
	cases := []struct {
		field, addr, want string
		ra                bool
	}{
		{"from_v4", "10.66.200.2", "中转前缀", false},
		{"to_v4", "169.254.66.1", "链路本地", false},
		{"from_v4", "10.67.0.5", "远程接入", true},
		{"from_ula", "fd67::5", "远程接入", true},
		{"to_ula", "fd66:0:0:ff::20", "中转", false},
	}
	for _, c := range cases {
		topo := migratedDual()
		if c.ra {
			topo.RemoteAccess = &model.RemoteAccess{}
			topo.Settings.ULAPrefix = "fc00::/7"
		}
		setLink(&topo, "ix-dc1", func(l *model.Link) {
			switch c.field {
			case "from_v4":
				l.FromV4 = c.addr
			case "to_v4":
				l.ToV4 = c.addr
			case "from_ula":
				l.FromULA = c.addr
			case "to_ula":
				l.ToULA = c.addr
			}
		})
		is := issueFor(Run(topo), "link_addr_reserved", "ix-dc1", c.field)
		if is == nil || !strings.Contains(is.Message, c.want) {
			t.Errorf("%s=%s: issue %+v; all %+v", c.field, c.addr, is, Run(topo).Issues)
		}
	}
	// Existing checks now name the field.
	topo := migratedDual()
	setLink(&topo, "ix-dc1", func(l *model.Link) { l.ToV4 = "192.0.2.7" })
	if issueFor(Run(topo), "prefix_conflict", "ix-dc1", "to_v4") == nil {
		t.Fatal("LAN overlap without field")
	}
}

func TestInterfaceNameConflicts(t *testing.T) {
	topo := migratedDual()
	slot, _ := topo.Allocations.LinkSlot("ix-dc1")
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "dc1" {
			topo.Nodes[i].WANInterface = model.LinkIface(slot)
		}
		if topo.Nodes[i].ID == "dc2" {
			topo.Nodes[i].WANInterface = "mmesh"
		}
	}
	res := Run(topo)
	if issueFor(res, "iface_name_conflict", "dc1", "wan_interface") == nil || issueFor(res, "iface_name_conflict", "dc2", "wan_interface") == nil {
		t.Fatalf("iface conflicts: %+v", res.Issues)
	}
}

func TestAllocationTableChecked(t *testing.T) {
	topo := migratedDual()
	a := topo.Allocations.Clone()
	s, _ := a.LinkSlot("ix-dc1")
	a.Links["ix-dc2"] = model.Slot{Slot: s}
	a.Links["hkb-dc1"] = model.Slot{Slot: model.MaxLinkSlots}
	a.Groups["hk"] = a.Exits["dc1"]
	topo.Allocations = a
	res := Run(topo)
	if issueFor(res, "link_alloc_invalid", "ix-dc2", "allocation") == nil || issueFor(res, "link_alloc_invalid", "hkb-dc1", "allocation") == nil {
		t.Fatalf("duplicate/out-of-range link slots not refused: %+v", res.Issues)
	}
	if issueFor(res, "mark_alloc_invalid", "hk", "allocation") == nil {
		t.Fatalf("duplicate mark slot not refused: %+v", res.Issues)
	}
}

// Ports follow the slot: a udp_wss_failover link at slot s binds s's port
// and the next one, which a link at slot s+1 on the same listener would
// also take by default; checkPorts refuses it with the link and field.
func TestPortsFollowSlots(t *testing.T) {
	topo := migratedDual()
	a := topo.Allocations.Clone()
	gs, _ := a.LinkSlot("gw-access") // udp_wss_failover, listener access
	topo.Links = append(topo.Links, model.Link{ID: "zz-access", From: "gw", To: "access", Transport: model.TransportDirectWG, Enabled: true, Standby: true})
	for id, v := range a.Links {
		if v.Slot == gs+1 {
			a.Links[id] = model.Slot{Slot: 90}
		}
	}
	a.Links["zz-access"] = model.Slot{Slot: gs + 1}
	topo.Allocations = a
	res := Run(topo)
	found := false
	for _, is := range res.Issues {
		if is.Code == "port_conflict" && is.Field == "wg_port" && (is.LinkID == "zz-access" || is.LinkID == "gw-access") {
			found = true
		}
	}
	if !found {
		t.Fatalf("port conflict from slots not refused: %+v", res.Issues)
	}
	// Without the hand-made table, a new link never gets such a slot.
	topo = migratedDual()
	topo.Links = append(topo.Links, model.Link{ID: "zz-access", From: "gw", To: "access", Transport: model.TransportDirectWG, Enabled: true, Standby: true})
	if hasCode(Run(topo), "port_conflict") {
		t.Fatalf("allocator gave a conflicting slot: %+v", Run(topo).Issues)
	}
}

// The resolver settings are described accurately: with clients'
// IPv6 outside the gateway (the default) one topology-level warning says
// every non-domestic name is IPv4-only, and no rule is singled out; with it
// on, rules (and the default group) on exits without egress_v6 are.
func TestClientDNSSettingsIssues(t *testing.T) {
	count := func(res Result, code string) (topo, rules int, msg string) {
		for _, iss := range res.Issues {
			if iss.Code != code {
				continue
			}
			if iss.Severity != SeverityWarning {
				t.Fatalf("%s is not a warning: %+v", code, iss)
			}
			if iss.RuleID == "" {
				topo++
				msg = iss.Message
			} else {
				rules++
			}
		}
		return
	}
	off := defaults.Example()
	tp, rl, msg := count(Run(off), "aaaa_filtered")
	if tp != 1 || rl != 0 {
		t.Fatalf("default: %d topology-level and %d rule aaaa_filtered, want 1 and 0", tp, rl)
	}
	for _, w := range []string{"客户端 IPv6 经本网关", "不返回 AAAA", "国内域名照常返回 AAAA", "docs/test-device.md", "不会改送到别的国家"} {
		if !strings.Contains(msg, w) {
			t.Fatalf("message lacks %q: %s", w, msg)
		}
	}
	if n, _, _ := count(Run(off), "unlisted_domestic_dns"); n != 0 {
		t.Fatal("unlisted_domestic_dns warning while the setting is off")
	}

	on := defaults.Example()
	on.Settings.ClientsIPv6ViaGateway = true
	on.Settings.UnlistedDomesticDNS = true
	res := Run(on)
	if res.HasErrors() {
		t.Fatalf("settings on made the example invalid: %+v", res.Issues)
	}
	tp, rl, _ = count(res, "aaaa_filtered")
	if rl == 0 {
		t.Fatal("no aaaa_filtered for the v4-only TW/SG rules with clients' IPv6 through the gateway")
	}
	for _, iss := range res.Issues {
		if iss.Code == "aaaa_filtered" && iss.Field == "clients_ipv6_via_gateway" {
			t.Fatalf("setting-off warning while it is on: %+v", iss)
		}
	}
	n, _, msg := count(res, "unlisted_domestic_dns")
	if n != 1 || !strings.Contains(msg, "国内解析器") || !strings.Contains(msg, "中国地址") {
		t.Fatalf("unlisted_domestic_dns warning %d: %s", n, msg)
	}
	on.Settings.LANIPv6Prefix = ""
	if n, _, _ := count(Run(on), "clients_ipv6_no_prefix"); n != 1 {
		t.Fatal("no warning for clients' IPv6 through the gateway without a LAN IPv6 prefix")
	}
}
