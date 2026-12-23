package compile

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/validate"
)

func TestWebRTCGroupValidation(t *testing.T) {
	for name, members := range map[string][]string{
		"missing": nil, "empty": {}, "ipv4-only": {"sg"}, "ipv6-only": {"v6-exit"},
		"single-stack-backup": {"us", "sg"}, "excluded": {"hk-resi"},
	} {
		t.Run(name, func(t *testing.T) {
			topo := defaults.Example()
			topo.Settings.WebRTCGroup = "rtc"
			if members != nil {
				topo.Groups = append(topo.Groups, model.RegionGroup{ID: "rtc", Mode: model.GroupAuto, Members: members, ExcludeResidential: true})
			}
			b, err := Compile(topo)
			if err == nil || len(b.Files) != 0 {
				t.Fatal("invalid WebRTC group compiled")
			}
			for _, i := range b.Issues {
				if i.GroupID == "rtc" && i.Field == "webrtc_group" && i.Severity == validate.SeverityError {
					return
				}
			}
			t.Fatalf("missing WebRTC group error: %+v", b.Issues)
		})
	}
}

func TestWebRTCOnlyChangesGatewayNFT(t *testing.T) {
	const path = "nodes/gw/etc/nftables.d/meridian.nft"
	remote, _ := raExample(t)
	remote.Settings.Sniff = &model.SniffSettings{Enabled: true}
	shared := sharedTopo(t)
	for i := range shared.Nodes {
		if shared.Nodes[i].ID == "dc2" {
			shared.Nodes[i].EgressV6 = true
		}
	}
	shared.Groups = append(shared.Groups, model.RegionGroup{ID: "custom", Mode: model.GroupAuto, Members: []string{"dc2"}})
	for _, tc := range []struct {
		topo      model.Topology
		group, in string
	}{
		{remote, "us", `{ "eth0", "mra" }`},
		{shared, "custom", `"eth0"`},
	} {
		t.Run(tc.group, func(t *testing.T) {
			topo := tc.topo
			topo.Rules = []model.Rule{
				{ID: "quic", Name: "QUIC", Enabled: true, MatchType: model.MatchQUICReject},
				{ID: "deny", Name: "拒绝", Enabled: true, MatchType: model.MatchCIDR, MatchValue: "8.8.8.8", TargetAction: model.ActionReject},
			}
			off := mustCompile(t, topo)
			if b, err := json.Marshal(topo.Settings); err != nil || strings.Contains(string(b), "webrtc_group") || strings.Contains(off.File(path), "webrtc") {
				t.Fatal("empty option must be omitted")
			}
			topo.Settings.WebRTCGroup = tc.group
			on := mustCompile(t, topo)
			nft := on.File(path)
			exits, groups := plans(t, topo)
			g := mustGroup(t, groups, tc.group)
			chain := nftChain(t, nft, "webrtc")
			jump := fmt.Sprintf("    iifname %s meta mark %#x-%#x meta l4proto udp ct direction original jump webrtc\n", tc.in, markExitBase, guardLastExitMark(exits, groups...))
			pre := nftChain(t, nft, "prerouting")
			if !strings.Contains(pre+"\n", "iifname "+tc.in+" jump classify\n"+jump) ||
				(tc.group == "custom" && strings.Index(pre, "jump relay_share") < strings.Index(pre, "jump webrtc")) {
				t.Fatal(pre)
			}
			// Removing just the new chain and the jump must recover every byte,
			// including the original classifier, guard, QUIC, DNS and relay rules.
			on.Files[path] = strings.Replace(strings.Replace(nft, "  "+chain+"\n  }\n\n", "", 1), jump, "", 1)
			if on.Canonical() != off.Canonical() {
				t.Fatal("unrelated compiled output changed")
			}
			for _, want := range []string{
				"udp dport { 53, 853 } return", "fib daddr type local return", "192.0.2.0/24", "192.168.0.0/16",
				"2001:db8:100::/64", "fc00::/7", "100.64.0.0/10", "@endpoint_tunnel4 return", "@endpoint_tunnel6 return",
			} {
				if !strings.Contains(chain, want) {
					t.Errorf("missing exclusion %q", want)
				}
			}
			// No port whitelist. Only an unconfirmed datagram may claim the
			// label, and restoring the mark must not require a STUN payload.
			restore := fmt.Sprintf("ct label & 62 == 62 meta mark set %#x", g.Mark)
			if !strings.HasPrefix(chain, "chain webrtc {\n    ct status confirmed ct label & 62 != 62 return\n") ||
				!strings.HasSuffix(chain, " ct label set ct label | 62\n    "+restore) ||
				strings.Count(chain, "ct label") != 4 {
				t.Fatalf("ct label 必须用位号 62 合并，并将按位与的结果与 62 比较。大掩码会越界，0 表示第 0 位，会误改普通 UDP 的出口。\n%s", chain)
			}
			checkWebRTCHeader(t, chain)
			if !g.Dynamic || strings.Contains(chain, "ct mark") || strings.Count(chain, "dport") != 1 ||
				strings.Count(chain, "meta mark set") != 1 {
				t.Fatal(chain)
			}
		})
	}
}

// Exercise the generated offsets and masks against UDP datagrams. Both
// addresses and port numbers are deliberately absent from the predicate.
func checkWebRTCHeader(t *testing.T, chain string) {
	t.Helper()
	_, rule, ok := strings.Cut(chain, "\n    ct state new ct status & confirmed == 0 ")
	var minLen, align, typeAt, lengthAt, cookieAt int
	var typeMask, lengthMask uint16
	var cookie uint32
	format := "udp length >= %d udp length & %d == 0 @th,%d,16 & 0x%x == 0 @th,%d,16 & 0x%x == 0 @th,%d,32 0x%x ct label set"
	if _, err := fmt.Sscanf(rule, format, &minLen, &align, &typeAt, &typeMask, &lengthAt, &lengthMask, &cookieAt, &cookie); !ok || err != nil || typeAt != 64 || lengthAt != 80 || cookieAt != 96 {
		t.Fatalf("unexpected STUN match: %s", chain)
	}
	for _, tc := range []struct {
		name           string
		size           int
		header, cookie uint32
		want           bool
	}{
		{"binding", 28, 0x00010000, 0x2112a442, true},
		{"allocate", 36, 0x00030008, 0x2112a442, true},
		{"short", 24, 0x00010000, 0x2112a442, false},
		{"bad-cookie", 28, 0x00010000, 0x2112a443, false},
		{"channel-data", 28, 0x40010000, 0x2112a442, false},
		{"rtp", 28, 0x80010000, 0x2112a442, false},
		{"bad-length-1", 32, 0x00010001, 0x2112a442, false},
		{"bad-length-2", 32, 0x00010002, 0x2112a442, false},
		{"bad-padding", 31, 0x00010004, 0x2112a442, false},
	} {
		udp := make([]byte, tc.size)
		binary.BigEndian.PutUint32(udp[8:], tc.header)
		binary.BigEndian.PutUint32(udp[12:], tc.cookie)
		got := len(udp) >= minLen && len(udp)&align == 0 &&
			binary.BigEndian.Uint16(udp[typeAt/8:])&typeMask == 0 &&
			binary.BigEndian.Uint16(udp[lengthAt/8:])&lengthMask == 0 &&
			binary.BigEndian.Uint32(udp[cookieAt/8:]) == cookie
		if got != tc.want {
			t.Errorf("%s: STUN match = %v", tc.name, got)
		}
	}
}
