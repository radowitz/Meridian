package journalread

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWalkSnapshot(t *testing.T) {
	dir := t.TempDir()
	var segs []Segment
	var want []string
	for i, size := range []int{1, 65535, 65536, 65537, 200000} {
		path := filepath.Join(dir, string(rune('a'+i)))
		body := "start\n\n" + strings.Repeat("a", size) + "\n" + strings.Repeat("x\nyz\n", 17000) + "end"
		for _, line := range strings.Split(body, "\n") {
			if line != "" {
				want = append(want, line)
			}
		}
		if err := os.WriteFile(path, []byte(body+"\nlater\n"), 0600); err != nil {
			t.Fatal(err)
		}
		segs = append(segs, Segment{Path: path, Size: int64(len(body))})
	}
	slices.Reverse(want)
	for _, limit := range []int{1, 51, len(want) + 1} {
		var got []string
		Walk(segs, 50000, netip.Addr{}, nil, func(b []byte) bool { got = append(got, string(b)); return len(got) < limit })
		if !slices.Equal(got, want[:min(limit, len(want))]) {
			t.Fatalf("changed record order or length at limit %d, got %d", limit, len(got))
		}
	}
}
func TestWalkAddress(t *testing.T) {
	for _, s := range []string{"::ffff:192.0.2.10", "2001:0DB8::1", "fe80::1%eth0", "bad"} {
		if PlainAddress(s, nil) {
			t.Errorf("unsafe filter %s", s)
		}
	}
	if PlainAddress("192.0.2.1", []byte(`{"source":"192.0.2.\u0031"}`)) {
		t.Error("escaped value")
	}
	if !PlainAddress("2001:db8::1", []byte(`{"client":"2001:db8::1"}`)) {
		t.Error("canonical IPv6")
	}
	path := filepath.Join(t.TempDir(), "segment")
	b := bytes.Repeat([]byte("\"192.0.2.1\"\n\"192.0.2.10\"\n"), 7000)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		slow      bool
		max, want int
	}{{false, 14000, 7000}, {true, 14000, 14000}, {false, 13999, 14000}} {
		n := 0
		Walk([]Segment{{path, int64(len(b)), 14000, tc.slow}}, tc.max, netip.MustParseAddr("192.0.2.1"), nil, func(line []byte) bool { n++; return true })
		if n != tc.want {
			t.Fatalf("%+v visited %d", tc, n)
		}
	}
}
