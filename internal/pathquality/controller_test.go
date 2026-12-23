package pathquality

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestControllerProtocol(t *testing.T) {
	root := t.TempDir()
	var replies bytes.Buffer
	// Missing config and missing candidate must not send a partial frame or
	// consume the following command. Reject traversal and stop on bad framing.
	dir := filepath.Join(root, "switch", "snapshot-good")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	rc := ServeSteps(filepath.Join(root, "missing"), filepath.Join(root, "state"), filepath.Join(root, "status"),
		strings.NewReader("snapshot-none\nsnapshot-good\nspeed\nsnapshot-x/../escape\n"), &replies, io.Discard)
	if rc != 2 || replies.String() != "failed\x00failed\x00check\x00" {
		t.Fatalf("exit=%d, frames %q", rc, replies.String())
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	if ServeSteps("", "", "", strings.NewReader(""), io.Discard, io.Discard) != 0 {
		t.Fatal("EOF should stop the controller")
	}
}

type counterSource string

func (s counterSource) Run(_ context.Context, prog string, args ...string) (string, error) {
	if prog == "nft" {
		return string(s), nil
	}
	return "", nil
}

func TestControllerDeliveryBytes(t *testing.T) {
	ms := Measurer{Run: counterSource(`{"nftables":[
 {"counter":{"name":"share_r1_tcp_in","table":"meridian","packets":9,"bytes":123}},
 {"counter":{"name":"share_r2_tcp_in","table":"meridian","packets":8}},
 {"counter":{"name":"share_r1_tcp_in","table":"other","packets":1,"bytes":999}}]}`)}
	m := ms.Measure(context.Background(), testConfig(t, nil), nil, 100)
	a, b := m.Relays["access"], m.Relays["access2"]
	if a.TCPIn != 9 || !a.TCPInBytesOK || a.TCPInBytes != 123 || b.TCPIn != 8 || b.TCPInBytesOK {
		t.Fatal(a, b)
	}
}
