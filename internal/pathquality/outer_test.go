package pathquality

import (
	"testing"
)

// outerSim: the main relay "access" of groupConfig with a dual UDP leg
// (m05), its WSS leg (m05w) dialing IPv6; IPv4 coming back is seen by the
// TCP probe (V4Reach). v4 / v6 say which family gets
// through; the kernel follows each decision, as the shell applies it.
type outerSim struct {
	gsim
	v4, v6 bool
	kernel string
}

func newOuterSim(t *testing.T) *outerSim {
	c := groupConfig(t)
	c.Relays[0].Dual = &DualDial{Iface: "m05", V4Probe: "203.0.113.10:443"}
	return &outerSim{gsim: gsim{newSim(t, c)}, v4: true, v6: true, kernel: "v4"}
}

func (o *outerSim) pass() {
	s := o.sim
	s.now += PassInterval
	udp := (o.kernel == "v4" && o.v4) || (o.kernel == "v6" && o.v6)
	access := s.sample("access", s.c.Relays[0].Legs, path{rttMS: 30, recv: 5})
	if !udp {
		access.Legs[0].Recv, access.Legs[0].RTTus = 0, 0
	}
	if !o.v6 {
		// The WSS leg dials IPv6 (link dial_v6).
		access.Legs[1].Recv, access.Legs[1].RTTus = 0, 0
	}
	access.Outer = o.kernel
	access.V4Reach = o.v4 && o.kernel == "v6"
	m := Measurement{Now: s.now, Relays: map[string]PathSample{
		"access": access,
		"bk1":    s.sample("bk1", s.c.Relays[1].Legs, good(50)),
		"bk2":    s.sample("bk2", s.c.Relays[2].Legs, good(50)),
	}}
	s.st, s.d = Step(s.c, s.st, m)
	if _, err := ParseDecision(s.c, FormatDecision(s.d)); err != nil {
		s.t.Fatalf("decision refused: %v\n%s", err, FormatDecision(s.d))
	}
	if f := s.d.Relays[0].Outer; f != "" {
		o.kernel = f
	}
}

func (o *outerSim) passes(n int) {
	for i := 0; i < n; i++ {
		o.pass()
	}
}

func (o *outerSim) access() *RelayState { return o.relay("access") }

// IPv4 blocked: IPv6 within two passes, before the relay is evicted or the
// leg swapped; the relay keeps carrying.
func TestOuterSwitchesToIPv6BeforeEviction(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(2)
	if o.kernel != "v6" || o.access().OuterReason != OuterV4Down {
		t.Fatalf("not on IPv6 after two passes: kernel %s %+v", o.kernel, o.access())
	}
	o.passes(10)
	r := o.access()
	if r.Status != StatusActive || r.Leg != "m05" || o.st.Upstream != UpstreamMain || w3(o.d)[0] != 1000 {
		t.Fatalf("the relay stopped carrying on IPv6: %+v upstream %s weights %v", r, o.st.Upstream, w3(o.d))
	}
	// IPv4 stays blocked (the WSS leg too): IPv4 is never tried.
	o.passes(200)
	if o.kernel != "v6" || o.access().OuterProbing {
		t.Fatalf("tried IPv4 while it stays blocked: %+v", o.access())
	}
}

// IPv4 back: the WSS leg answering 6 passes after the backoff lets one pass
// try IPv4, which then stays.
func TestOuterBackToIPv4(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	o.v4 = true
	o.passes(outerBackoffs[0]/PassInterval + outerWSSNeed + 2)
	r := o.access()
	if o.kernel != "v4" || r.OuterReason != OuterV4Recovered || r.OuterBackoff != outerBackoffs[0] {
		t.Fatalf("not back on IPv4: kernel %s %+v", o.kernel, r)
	}
	if r.Status != StatusActive || w3(o.d)[0] != 1000 {
		t.Fatalf("carrying changed: %+v", r)
	}
}

// IPv4 over TCP (the WSS leg) but not UDP: each try fails in one pass and
// the wait grows; the relay keeps carrying on IPv6 throughout.
func TestOuterFailedTryBacksOff(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	o.v4 = true // the WSS leg answers again
	udp4 := false
	waits := []int{}
	for i := 0; i < 2000 && len(waits) < 3; i++ {
		before := o.access().OuterBackoff
		// IPv4 UDP still blocked: the kernel on IPv4 gets no answer.
		o.v4 = o.kernel == "v6" || udp4
		o.pass()
		o.v4 = true
		if o.access().OuterReason == OuterV4ProbeFailed && o.access().OuterBackoff != before {
			waits = append(waits, o.access().OuterBackoff)
		}
		if r := o.access(); r.Status != StatusActive || o.st.Upstream != UpstreamMain {
			t.Fatalf("a failed try evicted the relay: %+v", r)
		}
	}
	if len(waits) != 3 || waits[0] != outerBackoffs[1] || waits[1] != outerBackoffs[2] || waits[2] != outerBackoffs[3] {
		t.Fatalf("backoffs %v", waits)
	}
	if o.kernel != "v6" {
		t.Fatalf("left on IPv4 after a failed try")
	}
}

// Neither family: the relay is evicted and the backup group carries, as for
// any relay; IPv4 is tried at most once a minute meanwhile.
func TestOuterBothDown(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4, o.v6 = false, false
	o.passes(20)
	if o.st.Upstream != UpstreamBackup || o.access().Status != StatusEvicted {
		t.Fatalf("not on the backup with both families down: %s %+v", o.st.Upstream, o.access())
	}
	tries := 0
	for i := 0; i < outerBackoffs[0]/PassInterval; i++ {
		before := o.kernel
		o.pass()
		if before == "v6" && o.kernel == "v4" {
			tries++
		}
	}
	if tries > outerBackoffs[0]/outerRetrySec {
		t.Fatalf("IPv4 tried %d times within %d s", tries, outerBackoffs[0])
	}
}

// An install re-applies the file's IPv4 endpoint: the controller puts the
// IPv6 back at once and counts nothing against either family.
func TestOuterKernelDrift(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	o.kernel = "v4" // reset under the controller
	o.pass()
	if o.d.Relays[0].Outer != "v6" || o.access().OuterReason != OuterKernelDrift {
		t.Fatalf("drift not undone: %+v", o.access())
	}
	o.passes(3)
	if o.kernel != "v6" || o.access().Status != StatusActive {
		t.Fatalf("after the drift: %+v", o.access())
	}
}

// Relays without a dual leg decide "-" and the decision refuses a family for them.
func TestOuterDecisionOnlyForDualLegs(t *testing.T) {
	o := newOuterSim(t)
	o.pass()
	if o.d.Relays[0].Outer != "v4" || o.d.Relays[1].Outer != "" {
		t.Fatalf("decision outer %+v", o.d.Relays)
	}
	bad := FormatDecision(o.d)
	d := o.d
	d.Relays[1].Outer = "v6"
	if _, err := ParseDecision(o.c, FormatDecision(d)); err == nil {
		t.Fatalf("a family accepted for a relay without a dual leg:\n%s", bad)
	}
}

// A failed try of IPv4 from a healthy IPv6 never counts against the relay,
// even a retained one alone in its group.
func TestOuterFailedTryDoesNotEvict(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	r := o.access()
	r.Status, r.Reason = StatusReduced, ReasonRetained
	// The WSS leg answers (TCP over IPv4 is back), UDP over IPv4 is not.
	for i := 0; i < 400; i++ {
		o.v4 = o.kernel == "v6"
		before := o.kernel
		o.pass()
		if before == "v4" && (o.access().Status == StatusEvicted || o.st.Upstream != UpstreamMain || o.access().LegFails[0] > 0) {
			t.Fatalf("the try counted against the relay: %+v %s", o.access(), o.st.Upstream)
		}
	}
}

// IPv6 failing tries IPv4 at once (not after the backoff); IPv4 UDP back
// while its WSS service is not: tried after outerBlindSec anyway.
func TestOuterTriesIPv4WhenIPv6Fails(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	o.v4, o.v6 = true, false // IPv4 back (WSS too), IPv6 gone
	o.passes(4)
	if o.kernel != "v4" {
		t.Fatalf("IPv4 not tried with IPv6 down: %+v", o.access())
	}
}

func TestOuterBlindTry(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4 = false
	o.passes(4)
	// IPv4 UDP back, its WSS leg not: the sim's v4 drives both, so emulate
	// the WSS leg staying down by keeping v4 false while on IPv6.
	tried := false
	for i := 0; i < (outerBlindSec+outerBackoffs[0])/PassInterval+4; i++ {
		before := o.kernel
		o.v4 = o.kernel == "v4" // UDP over IPv4 works once tried; WSS stays down on IPv6
		o.pass()
		if before == "v6" && o.kernel == "v4" {
			tried = true
		}
	}
	if !tried || o.kernel != "v4" {
		t.Fatalf("IPv4 never tried without the WSS signal: %+v", o.access())
	}
}

// IPv4 (and its WSS leg) dying under a retained relay alone in its group:
// it is not evicted, the main group keeps carrying, IPv6 takes over.
func TestOuterIPv4DiesUnderRetainedRelay(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	r := o.access()
	r.Status, r.Reason = StatusReduced, ReasonRetained
	o.v4 = false
	for i := 0; i < 10; i++ {
		o.pass()
		if o.access().Status == StatusEvicted || o.st.Upstream != UpstreamMain || o.d.Relays[0].Drain {
			t.Fatalf("pass %d: evicted before IPv6 was tried: %+v %s", i, o.access(), o.st.Upstream)
		}
	}
	if o.kernel != "v6" {
		t.Fatalf("not on IPv6: %+v", o.access())
	}
}

// A leg the shell cannot set (its interface gone): the drift is forgiven
// once, then the leg counts as it measures (evicted, the backup carries).
func TestOuterUnsettableLegCounts(t *testing.T) {
	o := newOuterSim(t)
	o.passes(6)
	o.v4, o.v6 = false, false
	for i := 0; i < 20; i++ {
		o.pass()
		o.kernel = "v4" // every set fails: the kernel stays on IPv4
	}
	if o.st.Upstream != UpstreamBackup || o.access().Status != StatusEvicted {
		t.Fatalf("an unsettable dead leg kept the relay: %s %+v", o.st.Upstream, o.access())
	}
}
