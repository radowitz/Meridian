package sniff

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestPipeShutdownWithDeadlines(t *testing.T) {
	h := defaultHarness(t, Config{IdleTimeout: DefaultIdleTimeout})
	c := h.connect("192.0.2.151:7443")
	h.roundTrip(c, 0, raw)
	payload := bytes.Repeat([]byte("echo over several buffers"), 3067)
	h.roundTrip(c, 0, payload)
	want := int64(len(raw) + len(payload))
	h.waitFor(func() bool {
		a, n := h.s.Active(nil, 1)
		return n == 1 && a[0].BytesUp == want && a[0].BytesDown == want
	})
	h.s.Close()
	r := h.s.Recent()
	if len(r) != 1 || r[0].End != EndShutdown || r[0].Result != ResultShutdown ||
		r[0].BytesUp != want || r[0].BytesDown != want || h.s.relaying() != 0 {
		t.Fatalf("after shutdown: %+v", r)
	}
}

// Each deadline is set by just one copy direction. Inspect the counters
// only after pipe has joined both directions.
type pipeProbe struct {
	*net.TCPConn
	reads, writes int
}

func (c *pipeProbe) SetReadDeadline(t time.Time) error {
	c.reads++
	return c.TCPConn.SetReadDeadline(t)
}

func (c *pipeProbe) SetWriteDeadline(t time.Time) error {
	c.writes++
	return c.TCPConn.SetWriteDeadline(t)
}

func TestPipeOneWayActivityAndHalfClose(t *testing.T) {
	const idle = 300 * time.Millisecond
	s := New(Config{IdleTimeout: idle})
	client, sender := pipeTCPPair(t)
	up, receiver := pipeTCPPair(t)
	for _, peer := range []*net.TCPConn{sender, receiver} {
		if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	src, dst := &pipeProbe{TCPConn: client}, &pipeProbe{TCPConn: up}
	ac := new(activeConn)
	done := make(chan relayEnd, 1)
	go func() { done <- s.pipe(src, dst, false, ac) }()

	// Wait for each byte to cross before sending the next one. The reverse
	// read must survive more than two deadlines without any data of its own.
	const count = 10
	for i := 0; i < count; i++ {
		if i > 0 {
			time.Sleep(idle / 4)
		}
		if _, err := sender.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if _, err := io.ReadFull(receiver, got[:]); err != nil || got[0] != byte(i) {
			t.Fatalf("step %d: %v, %v", i, got, err)
		}
	}
	if err := sender.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if tail, err := io.ReadAll(receiver); err != nil || len(tail) != 0 {
		t.Fatalf("before FIN: %q, %v", tail, err)
	}
	reply := bytes.Repeat([]byte("after FIN"), 5001)
	if _, err := receiver.Write(reply); err != nil {
		t.Fatal(err)
	}
	if err := receiver.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(sender); err != nil || !bytes.Equal(got, reply) {
		t.Fatalf("reply: %d bytes, %v", len(got), err)
	}
	end := <-done
	if end.End != EndClientClosed || end.Reason != "" || ac.up.Load() != count || ac.down.Load() != int64(len(reply)) {
		t.Fatalf("end %+v up %d down %d", end, ac.up.Load(), ac.down.Load())
	}
	if src.reads >= count || dst.writes >= count {
		t.Fatalf("no deadline reuse: %d reads, %d writes", src.reads, dst.writes)
	}
}

// net.Pipe returns a partial write and a deadline error if its peer
// consumes only a prefix. Observe the rearm before accepting the suffix.
type pipeWriteProbe struct {
	net.Conn
	armed chan time.Time
}

func (c pipeWriteProbe) SetWriteDeadline(d time.Time) error {
	err := c.Conn.SetWriteDeadline(d)
	c.armed <- d
	return err
}

func TestPipePartialWriteDeadline(t *testing.T) {
	const idle = 400 * time.Millisecond
	for _, stall := range []bool{false, true} {
		name := "resume"
		if stall {
			name = "stall"
		}
		t.Run(name, func(t *testing.T) {
			client, receiver := net.Pipe()
			up, sender := net.Pipe()
			for _, c := range []net.Conn{client, receiver, up, sender} {
				defer c.Close()
			}
			limit := time.Now().Add(3 * time.Second)
			receiver.SetDeadline(limit)
			sender.SetDeadline(limit)
			ac := new(activeConn)
			s := New(Config{IdleTimeout: idle})
			done := make(chan relayEnd, 1)
			dst := pipeWriteProbe{client, make(chan time.Time, 4)}
			go func() { done <- s.pipe(dst, up, !stall, ac) }()
			send := func(payload, prefix string) {
				t.Helper()
				if _, err := io.WriteString(sender, payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(prefix))
				if _, err := io.ReadFull(receiver, got); err != nil || string(got) != prefix {
					t.Fatalf("got %q want %q: %v", got, prefix, err)
				}
			}
			send("a", "a")
			var first time.Time
			select {
			case first = <-dst.armed:
			default:
				t.Fatal("first write lacked a deadline")
			}
			time.Sleep(idle / 2)
			before := time.Now()
			send("bcdef", "bc")
			after := time.Now()
			select {
			case next := <-dst.armed:
				if time.Now().Before(first) || next.Before(before.Add(idle)) || next.After(after.Add(idle)) {
					t.Fatalf("wrong rearm: first %v next %v start [%v, %v]", first, next, before, after)
				}
			case <-time.After(2 * idle):
				t.Fatal("missing rearm")
			}
			if ac.down.Load() != 1 {
				t.Fatalf("partial write counted: %d", ac.down.Load())
			}
			want, total := relayEnd{End: EndIdleTimeout, Reason: "write_stalled"}, int64(1)
			if stall {
				// Progress in the other direction must not extend this write.
				if _, err := receiver.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				var got [1]byte
				if _, err := io.ReadFull(sender, got[:]); err != nil || got[0] != 'x' {
					t.Fatalf("reverse traffic: %q, %v", got, err)
				}
			} else {
				sender.Close()
				if got, err := io.ReadAll(receiver); err != nil || string(got) != "def" {
					t.Fatalf("suffix %q: %v", got, err)
				}
				want, total = relayEnd{End: EndClientClosed}, 6
			}
			select {
			case end := <-done:
				if end != want || ac.down.Load() != total {
					t.Fatalf("end %+v down %d", end, ac.down.Load())
				}
			case <-time.After(2 * idle):
				t.Fatal("relay did not stop")
			}
		})
	}
}
