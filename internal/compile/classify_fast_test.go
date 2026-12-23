package compile

import (
	"fmt"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/validate"
)

func TestSniffEstablishedClientFastPath(t *testing.T) {
	for name, topo := range sniffTopologies(t) {
		t.Run(name, func(t *testing.T) {
			_, f := sniffCompile(t, topo)
			fast := fmt.Sprintf("ct mark 0x01000000 ct direction original ct state established ct status dnat tcp flags & syn == 0 ct reply proto-src %d counter name \"sniff_local_data\" meta mark set 0 return", validate.SniffListenPort)
			i := strings.Index(f.nft, fast)
			if i < 0 || strings.Count(f.nft, fast) != 1 || i < strings.Index(f.nft, "ip6 daddr @endpoint_tunnel6") || i > strings.Index(f.nft, "ip daddr @direct4 meta mark set") {
				t.Fatal("missing or misplaced established redirect check")
			}
			input := fmt.Sprintf("tcp dport %d ct direction original ct state new ct status dnat tcp flags & (fin | syn | rst | ack) == syn meta mark & 0x01000000 == 0x01000000 ct mark 0x00000000 ct mark set 0x01000000", validate.SniffListenPort)
			if !strings.Contains(f.nft, input) || strings.Count(f.nft, "ct mark set 0x01000000") != 1 {
				t.Fatal("only our redirected SYN with an unused connection mark may tag the flow")
			}
			off := mustCompile(t, topo).File("nodes/gw/etc/nftables.d/meridian.nft")
			if strings.Contains(off, "sniff_local_data") || strings.Contains(off, "ct mark set 0x01000000") {
				t.Fatal("sniff disabled but shortcut present")
			}
			if !strings.Contains(f.nft, "set direct4 {\n    type ipv4_addr\n    flags timeout\n") || !strings.Contains(f.nft, "set chnroute6 {\n    type ipv6_addr\n    flags interval\n") {
				t.Fatal("host and prefix sets need different flags")
			}
		})
	}
}
