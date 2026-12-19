package pathquality

// The outer address family of a dual leg (RelayConfig.Dual: the UDP leg of
// a link with dial_v6 whose relay has both an IPv4 and an IPv6 endpoint).
// IPv4 is preferred; IPv6 carries while IPv4 does not answer; when neither
// does, the relay's status machine and the backup hub take over as for any
// relay.
//
//   - On IPv4, two passes without an answer on the leg (10 s, before the
//     relay would be evicted at DownAfterSec or the leg swapped at
//     legFailsNeed) switch it to IPv6.
//   - On IPv6, IPv4 is tried again only when the relay's IPv4 has accepted
//     a TCP connection (DualDial.V4Probe, its WSS listener) outerWSSNeed
//     passes in a row and the backoff has passed: nothing is tried, and nothing on IPv6 is
//     interrupted, while IPv4 stays blocked. The try is one pass: an answer
//     keeps IPv4, none goes back to IPv6 and doubles the backoff
//     (outerBackoffs). IPv6 not answering two passes also tries IPv4 once
//     the backoff has passed.
//   - IPv4 failing again soon after it came back counts as a failed try.
//   - The kernel back on IPv6 under an IPv4 choice is IPv4 not answering:
//     the relay still sends to our IPv6 address, and WireGuard follows it.
//     A try undone while IPv6 is silent too is applied once more.
const (
	outerFailsNeed = 2
	outerWSSNeed   = 6
	// outerFlapSec: IPv4 failing this soon after it was confirmed is a
	// failed try (the backoff grows) rather than a fresh failure.
	outerFlapSec = 120
	// outerStableSec: IPv4 answering this long resets the backoff.
	outerStableSec = 600
	// outerBlindSec: on IPv6 this long without the IPv4 TCP signal, IPv4
	// is tried anyway (its UDP may be back while TCP is not).
	outerBlindSec = 6 * 3600
	// outerRetrySec: with IPv6 down too, IPv4 is tried at most this often.
	outerRetrySec = 60
)

// outerBackoffs are the waits (seconds) before IPv4 is tried again.
var outerBackoffs = []int{120, 300, 900, 1800, 3600}

// Reasons of the last change (RelayState.OuterReason).
const (
	OuterV4Down        = "v4_down"
	OuterV4Recovered   = "v4_recovered"
	OuterV4ProbeFailed = "v4_probe_failed"
	OuterV6Down        = "v6_down"
	OuterKernelDrift   = "kernel_drift"
	// OuterV4Trying: this pass tries IPv4 (the next one confirms or not).
	OuterV4Trying = "v4_trying"
)

func nextBackoff(cur int) int {
	for _, b := range outerBackoffs {
		if b > cur {
			return b
		}
	}
	return outerBackoffs[len(outerBackoffs)-1]
}

// outerStep updates the relay's outer family from this pass and leaves the
// family to apply in rs.Outer (the decision carries it to the shell). It
// returns true when this pass's UDP-leg result must not count against the
// relay: the pass that verifies a try of IPv4 (or measured a family the
// kernel was reset to under the controller); the leg is switched back at
// once, so the relay is neither evicted nor its leg swapped for it.
func outerStep(r RelayConfig, rs *RelayState, sample PathSample, ok bool, now int64) bool {
	if r.Dual == nil {
		rs.Outer, rs.OuterSince, rs.OuterReason, rs.OuterProbing = "", 0, "", false
		return false
	}
	udp := -1
	for i, l := range r.Legs {
		if l.Iface == r.Dual.Iface {
			udp = i
		}
	}
	answered := func(i int) bool { return ok && i >= 0 && i < len(sample.Legs) && sample.Legs[i].Recv > 0 }
	set := func(family, reason string) {
		if rs.Outer != family {
			rs.OuterSince = now
		}
		rs.Outer, rs.OuterReason, rs.OuterFails = family, reason, 0
	}
	try := func(reason string) {
		rs.OuterProbing, rs.OuterRetried, rs.OuterLastTry = true, false, now
		set("v4", reason)
	}
	if rs.OuterBackoff == 0 {
		rs.OuterBackoff = outerBackoffs[0]
	}
	if rs.Outer == "" {
		// First pass (or a new state): what the kernel has, IPv4 by default.
		rs.Outer, rs.OuterSince = "v4", now
		if sample.Outer == "v6" {
			rs.Outer = "v6"
			rs.OuterNextTry = now + int64(rs.OuterBackoff)
		}
	}
	if sample.V4Reach {
		rs.OuterWSSOKs++
	} else {
		rs.OuterWSSOKs = 0
	}
	// On IPv6 under an IPv4 choice: WireGuard followed the relay's IPv6
	// packets (it still sends to our IPv6 address), or the shell put the
	// IPv6 endpoint back (a failed set or switch; an install keeping a leg
	// that was on IPv6). IPv4 did not hold this pass: counted as IPv4 not
	// answering (a failed try, or one more IPv4 failure) — re-applying it
	// every pass would only fight the roaming. One exception: a try undone
	// while IPv6 is silent too was never measured on IPv4; it is applied
	// once more and this pass does not count.
	roamed := ok && rs.Outer == "v4" && sample.Outer == "v6"
	if roamed && rs.OuterProbing && !rs.OuterRetried && !answered(udp) {
		rs.OuterRetried = true
		return true
	}
	if ok && !roamed && sample.Outer != "" && sample.Outer != rs.Outer {
		// The kernel was reset under us (an install re-applied the file's
		// IPv4 endpoint): this pass measured the other family. Re-apply
		// ours; the measurement says nothing about it — once: a leg that
		// cannot be set (its interface gone) counts as it measures.
		again := rs.OuterReason == OuterKernelDrift
		rs.OuterReason = OuterKernelDrift
		return !again
	}
	up := answered(udp) && !roamed
	switch {
	case rs.OuterProbing:
		rs.OuterProbing, rs.OuterRetried = false, false
		if up {
			set("v4", OuterV4Recovered)
			return false
		}
		set("v6", OuterV4ProbeFailed)
		rs.OuterBackoff = nextBackoff(rs.OuterBackoff)
		rs.OuterNextTry = now + int64(rs.OuterBackoff)
		return true
	case rs.Outer == "v4":
		if up {
			rs.OuterFails = 0
			if now-rs.OuterSince >= outerStableSec {
				rs.OuterBackoff = outerBackoffs[0]
			}
			return false
		}
		// IPv4 not answering does not count against the relay until IPv6
		// has been tried (the pass after the switch measures it): neither
		// eviction nor the backup hub before that.
		rs.OuterFails++
		if rs.OuterFails < outerFailsNeed {
			return true
		}
		flap := rs.OuterReason == OuterV4Recovered && now-rs.OuterSince < outerFlapSec
		set("v6", OuterV4Down)
		if flap {
			rs.OuterBackoff = nextBackoff(rs.OuterBackoff)
		}
		rs.OuterNextTry = now + int64(rs.OuterBackoff)
		return true
	default: // on IPv6
		if up {
			rs.OuterFails = 0
		} else {
			rs.OuterFails++
		}
		switch {
		case rs.OuterFails >= outerFailsNeed && now-rs.OuterLastTry >= outerRetrySec:
			// IPv6 is not carrying: nothing to lose by trying IPv4 now.
			try(OuterV6Down)
		case now < rs.OuterNextTry:
		case rs.OuterWSSOKs >= outerWSSNeed, now-rs.OuterSince >= outerBlindSec && now-rs.OuterLastTry >= outerBlindSec:
			try(OuterV4Trying)
		}
	}
	return false
}

// outerOf is the address family of the leg the relay uses now: a dual
// leg's current one, else the leg's fixed family (Leg.V6).
func outerOf(r RelayConfig, rs *RelayState) string {
	if r.Dual != nil && rs.Leg == r.Dual.Iface && rs.Outer == "" {
		return "v4"
	}
	if r.Dual != nil && rs.Leg == r.Dual.Iface && rs.Outer != "" {
		return rs.Outer
	}
	for _, l := range r.Legs {
		if l.Iface == rs.Leg && l.V6 {
			return "v6"
		}
	}
	return "v4"
}

// outerChange is the dual leg's last switch, when the relay uses that leg
// (since 0 and reason "" otherwise: the WSS leg or a fixed leg).
func outerChange(r RelayConfig, rs *RelayState) (int64, string) {
	if r.Dual == nil || rs.Leg != r.Dual.Iface {
		return 0, ""
	}
	if rs.OuterProbing {
		return rs.OuterSince, OuterV4Trying
	}
	return rs.OuterSince, rs.OuterReason
}
