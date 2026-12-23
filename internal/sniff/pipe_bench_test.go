package sniff

import (
	"io"
	"net"
	"testing"
)

func pipeTCPPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	p, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return c, p
}

// Keep the TCP poller's actual deadline machinery, but take data movement
// and network scheduling out of the cost per copy iteration.
type pipeBenchConn struct {
	*net.TCPConn
	left int
}

func (c *pipeBenchConn) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	c.left--
	return len(p), nil
}

func (c *pipeBenchConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *pipeBenchConn) CloseWrite() error           { return nil }

// Include the cost of starting and joining both copy directions, reusing
// the sockets to exclude connection establishment and teardown.
func BenchmarkPipeShort(b *testing.B) {
	s := New(DefaultConfig())
	client, up := pipeTCPPair(b)
	src, dst := &pipeBenchConn{client, 0}, &pipeBenchConn{up, 0}
	ac := new(activeConn)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src.left, dst.left = 1, 1
		s.pipe(src, dst, false, ac)
	}
	b.StopTimer()
	if want := int64(b.N) * (16 << 10); ac.up.Load() != want || ac.down.Load() != want {
		b.Fatalf("up %d down %d, want %d", ac.up.Load(), ac.down.Load(), want)
	}
}

func BenchmarkPipeLoop(b *testing.B) {
	for _, timed := range []bool{true, false} {
		cfg, name := DefaultConfig(), "default"
		if !timed {
			cfg.IdleTimeout, name = 0, "disabled"
		}
		b.Run(name, func(b *testing.B) {
			s := New(cfg)
			client, up := pipeTCPPair(b)
			ac := new(activeConn)
			src, dst := &pipeBenchConn{up, b.N}, &pipeBenchConn{client, 0}
			b.ReportAllocs()
			b.ResetTimer()
			end := s.pipe(dst, src, true, ac)
			b.StopTimer()
			if end.End != EndClientClosed || ac.down.Load() != int64(b.N)*(16<<10) {
				b.Fatalf("end %+v down %d", end, ac.down.Load())
			}
		})
	}
}

// A long-lived relay over two loopback TCP connections. One op sends 16 KiB.
func BenchmarkPipeTCP(b *testing.B) {
	s := New(DefaultConfig())
	client, sender := pipeTCPPair(b)
	up, receiver := pipeTCPPair(b)
	ac := new(activeConn)
	buf := make([]byte, 16<<10)
	want := int64(b.N) * int64(len(buf))
	relayed := make(chan relayEnd, 1)
	written := make(chan error, 1)
	b.ReportAllocs()
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	go func() { relayed <- s.pipe(client, up, false, ac) }()
	go func() {
		for i := 0; i < b.N; i++ {
			if _, err := sender.Write(buf); err != nil {
				written <- err
				return
			}
		}
		written <- sender.CloseWrite()
	}()
	n, err := io.Copy(io.Discard, receiver)
	if err != nil || n != want {
		b.Fatalf("read %d of %d: %v", n, want, err)
	}
	if err := receiver.CloseWrite(); err != nil {
		b.Fatal(err)
	}
	if err := <-written; err != nil {
		b.Fatal(err)
	}
	end := <-relayed
	b.StopTimer()
	if end.End != EndClientClosed || ac.up.Load() != want || ac.down.Load() != 0 {
		b.Fatalf("end %+v up %d down %d", end, ac.up.Load(), ac.down.Load())
	}
}
