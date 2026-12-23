package pathquality

import (
	"testing"

	"github.com/radowitz/meridian/internal/model"
)

func deliverySim(t *testing.T) *sim {
	s := newSim(t, testConfig(t, func(q *model.PathQuality) { q.EvictAfterSec = 10; q.RecoverAfterSec = 20; q.RampStepSec = 10 }))
	s.pass(good(20), good(22), good(19))
	return s
}

func TestDeliveryEvictAndRamp(t *testing.T) {
	s := deliverySim(t)
	h, b := good(20), good(22)
	b.tcpOut, b.tcpIn = 60, 2
	s.passes(4, h, b, h)
	if a, w := weights(s.d); a != 500 || w != 500 {
		t.Fatalf("premature eviction: %d/%d", a, w)
	}
	s.pass(h, b, h)
	r := s.relay("access2")
	if a, w := weights(s.d); a != 1000 || w != 0 || !r.Reachable || r.Reason != ReasonNoDelivery || !r.Drain {
		t.Fatalf("blackhole still in use: %d/%d status=%s reason=%s streak=%d", a, w, r.Status, r.Reason, r.NoDeliveryStreak)
	}
	s.passes(4, h, h, h)
	if _, w := weights(s.d); w != 0 {
		t.Fatal("early readmission")
	}
	s.pass(h, h, h)
	if _, w := weights(s.d); w != 200 {
		t.Fatalf("first ramp weight %d", w)
	}
	s.passes(4, h, h, h)
	if _, w := weights(s.d); w != 200 {
		t.Fatalf("idle trial ramped: %d", w)
	}
	live := h
	live.tcpOut, live.tcpIn = 60, 3
	s.passes(4, h, live, h)
	if _, w := weights(s.d); w != 500 {
		t.Fatalf("final ramp weight %d", w)
	}
}

func TestDeliveryRequiresContinuousEvidence(t *testing.T) {
	for _, kind := range []string{"idle", "low", "five-percent", "gap", "rollback", "reset", "missing", "old-state", "leg-change"} {
		t.Run(kind, func(t *testing.T) {
			s := deliverySim(t)
			h, b := good(20), good(22)
			b.tcpOut = 60
			s.passes(4, h, b, h)
			r := s.relay("access2")
			x := b
			switch kind {
			case "idle":
				x = h
			case "low":
				x.tcpOut = 19
			case "five-percent":
				x.tcpIn = 3
			case "gap":
				s.now += 30
			case "rollback":
				s.now -= 10
			case "reset":
				s.cum["access2"][1] = 0
			case "missing":
				s.now += PassInterval
				s.st, s.d = Step(s.c, s.st, Measurement{Now: s.now, Relays: map[string]PathSample{
					"access":  s.sample("access", s.c.Relays[0].Legs, h),
					"access2": {DeliveryUnavailable: true, Legs: []LegSample{{Sent: 5, Recv: 5}}, TCPOut: r.PrevTCPOut + 60},
				}})
			case "old-state":
				r.DeliveryBaseline = false
			case "leg-change":
				r.Leg = "other"
			}
			if kind != "missing" {
				s.pass(h, x, h)
			}
			if r.NoDeliveryStreak != 0 || r.PoorSince != 0 || r.Status != StatusActive {
				t.Fatalf("stale delivery signal: %d %d %s", r.NoDeliveryStreak, r.PoorSince, r.Status)
			}
			s.passes(4, h, b, h)
			if s.relay("access2").Status != StatusActive {
				t.Fatal("stale evidence caused eviction")
			}
		})
	}
}

func TestDeliveryRetentionAndRelease(t *testing.T) {
	h, b := good(20), good(22)
	b.tcpOut = 37
	g := gsim{newSim(t, groupConfig(t))}
	d := g.passes(30, b, h, h)
	if d.Upstream != UpstreamMain || w3(d) != [3]int{1000, 0, 0} || g.relay("access").Drain || g.st.Alert != AlertAllPoor {
		t.Fatalf("sole main must keep carrying with alert: %+v alert=%s", d, g.st.Alert)
	}
	s := deliverySim(t)
	s.passes(5, b, b, h)
	if !retained(s.relay("access")) || s.relay("access").Drain {
		t.Fatal("no retained carrier")
	}
	s.passes(5, b, h, h)
	if a, w := weights(s.d); a != 0 || w != 1000 || s.relay("access").Reason != ReasonNoDelivery {
		t.Fatalf("bad relay readmitted as peer recovered: %d/%d", a, w)
	}
}

func TestDeliveryMissingPacketCount(t *testing.T) {
	m := ParseNFTCounters(`{"nftables":[{"counter":{"name":"share_r1_tcp_in","table":"meridian"}},{"counter":{"name":"share_r2_tcp_in","table":"meridian","packets":0}}]}`)
	if _, ok := m["share_r1_tcp_in"]; ok || len(m) != 1 {
		t.Fatalf("missing count treated as valid: %v", m)
	}
}

func TestDeliveryPreferThrottledOverFailed(t *testing.T) {
	s := newSim(t, speedConfig(t, func(q *model.PathQuality) { q.EvictAfterSec = 10; q.RecoverAfterSec = 20 }))
	s.throttle("access2")
	h, b := good(20), good(22)
	b.tcpOut = 60
	s.pass(h, h, h)
	s.passes(5, b, h, h)
	for i := 0; i < 4; i++ {
		if a, w := weights(s.d); a != 0 || w != 1000 || !retained(s.relay("access2")) || s.relay("access").Reason != ReasonNoDelivery {
			t.Fatalf("round %d: bad=%d throttled=%d", i, a, w)
		}
		s.pass(h, h, h)
	}
	s.pass(h, h, h)
	for cycle := 0; cycle < 2; cycle++ {
		if a, w := weights(s.d); a != 200 || w != 800 {
			t.Fatalf("trial %d: %d/%d", cycle, a, w)
		}
		for pass := 0; pass < 10; pass++ {
			a, w := weights(s.d)
			if a > 200 || w < 800 {
				t.Fatalf("lost fallback on pass %d: %d/%d", pass, a, w)
			}
			x := h
			if a > 0 {
				x = b
			}
			s.pass(x, h, h)
		}
	}
	live := h
	live.tcpOut, live.tcpIn = 44, 12
	s.pass(live, h, h)
	if a, w := weights(s.d); a != 1000 || w != 0 {
		t.Fatalf("verified delivery failed to release throttled fallback: %d/%d", a, w)
	}
}

func TestDeliveryRetainedRecoveryWait(t *testing.T) {
	s := deliverySim(t)
	h, b := good(20), good(22)
	b.tcpOut = 60
	s.passes(5, b, b, h)
	s.passes(4, b, h, h)
	s.pass(h, h, h)
	if a, w := weights(s.d); a != 0 || w != 1000 || s.relay("access").Reason != ReasonNoDelivery {
		t.Fatalf("one idle pass undid eviction %d/%d", a, w)
	}
	live := h
	live.tcpOut, live.tcpIn = 100, 50
	s.passes(4, h, live, h)
	if a, w := weights(s.d); a != 200 || w != 800 {
		t.Fatalf("did not ramp %d/%d", a, w)
	}
}
