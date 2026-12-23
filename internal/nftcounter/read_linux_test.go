package nftcounter

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The table lives only inside an ephemeral network namespace. Check both
// fields (a missing byte count must not be read as a real zero).
func TestReadIsolatedCounters(t *testing.T) {
	if os.Getenv("MERIDIAN_NETNS_TEST") != "1" {
		t.Skip("requires unshare and nft")
	}
	if os.Getenv("MERIDIAN_COUNTER_CHILD") != "1" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "-n", self, "-test.run", "^TestReadIsolatedCounters$")
		cmd.Env = append(os.Environ(), "MERIDIAN_COUNTER_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`add table inet meridian
add counter inet meridian share_r1_tcp_in { packets 21 bytes 23456; }
add counter inet meridian share_r2_new { packets 17 bytes 7890; }
add counter inet meridian unrelated
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ctx := context.Background()
	got := Read(ctx, []string{"share_r2_new", "share_r1_tcp_in"})
	if len(got) != 2 || got[0].Packets != 17 || got[0].Bytes != 7890 || got[1].Packets != 21 || got[1].Bytes != 23456 || got[0].Handle == 0 {
		t.Fatal(got)
	}
	if names := Read(ctx, []string{"share_r2_new", "absent"}); names != nil {
		t.Fatal(names)
	}
}
