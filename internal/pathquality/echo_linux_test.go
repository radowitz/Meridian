package pathquality

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestControllerLoopbackBurst(t *testing.T) {
	if os.Getenv("MERIDIAN_NETNS_TEST") != "1" {
		t.Skip("opt-in Linux ping sockets")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sample, ok := echoBurst(ctx, "lo", "127.0.0.1")
	if !ok || sample.Recv != PingCount || sample.Sent != PingCount || sample.RTTus <= 0 {
		t.Fatal(sample, ok)
	}
	if _, ok := echoBurst(ctx, "missing-device", "127.0.0.1"); ok {
		t.Fatal("unbound echo")
	}
}
