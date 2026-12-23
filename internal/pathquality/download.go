package pathquality

// A download is a lower bound on current capacity, never a speed sample.
// At the normal cadence this requires at least 15 s of sustained traffic
// and still forces a real test every two hours, even on a saturated link.
const (
	downloadWindows   = 3
	fullTestIntervals = 4
)

// downloadEvidence is local to one relay. Older state has none and must
// first collect a snapshot, then prove every interval independently.
type downloadEvidence struct {
	At      int64  `json:"at"`
	Leg     string `json:"leg"`
	Outer   string `json:"outer,omitempty"`
	SpeedAt int64  `json:"speed_at"`
	Base    int    `json:"base"`
	In      uint64 `json:"tcp_in"`
	Out     uint64 `json:"tcp_out"`
	Bytes   uint64 `json:"tcp_in_bytes"`
	RX      uint64 `json:"rx"`
	OtherRX uint64 `json:"other_rx,omitempty"`
	Streak  int    `json:"streak"`
}

func downloadHealthy(c Config, r RelayConfig, st *State, rs *RelayState) bool {
	if !c.InGroup(r, st.Upstream) || (!c.Grouped() && st.Upstream != UpstreamMain) {
		return false
	}
	return rs.Status == StatusActive && rs.Weight > 0 && !rs.Drain &&
		rs.Have && rs.Reachable && rs.Grade == GradeGood && rs.Suspicious == "" &&
		!rs.DeliveryTrial && !rs.DeliveryFault && rs.NoDeliveryStreak == 0 &&
		!rs.OuterProbing && rs.OuterFails == 0 &&
		rs.LastLoss == 0 && rs.LossEWMA < float64(c.Settings.MildLossPermille) &&
		rs.LastRTT > 0 && rs.LastRTT < float64(c.Settings.MildRTTMS) &&
		rs.RTTEWMA < float64(c.Settings.MildRTTMS) && rs.BaseRTT > 0 &&
		(rs.LastRTT < rttInflation*rs.BaseRTT || rs.LastRTT-rs.BaseRTT < inflationMinMS) &&
		!rs.Throttled && rs.QoS == QoSOK && rs.BaselineSrc == BaselineP90 &&
		rs.BaselineKbps > 0 && rs.BaselineKbps <= maxPlausibleKbps
}

// Keep clear of the recovery boundary, even for custom thresholds.
func comfortablyFast(c Config, kbps, base int) bool {
	pct := max(60, c.Settings.QoSRecoverPct+10)
	return kbps > 0 && kbps <= maxPlausibleKbps && int64(kbps)*100 >= int64(base)*int64(pct)
}

func recordDownload(c Config, r RelayConfig, st *State, m Measurement) {
	rs := st.Relays[r.ID]
	prev := rs.Download
	rs.Download = nil
	p := m.Relays[r.ID]
	q := m.QoS[r.ID]
	if !p.TCPInBytesOK || p.DeliveryUnavailable || p.Probe != nil ||
		rs.MeasuredAt != m.Now || !downloadHealthy(c, r, st, rs) ||
		q.State != QoSOK || q.LastAt <= 0 || q.LastAt >= m.Now ||
		!comfortablyFast(c, q.LastKbps, q.BaselineKbps) || len(p.Legs) != len(r.Legs) {
		return
	}
	if r.Dual != nil && (p.Outer == "" || p.Outer != rs.Outer || rs.OuterSince > q.LastAt) {
		return
	}
	d := downloadEvidence{At: m.Now, Leg: rs.Leg, Outer: rs.Outer, SpeedAt: q.LastAt, Base: q.BaselineKbps,
		In: p.TCPIn, Out: p.TCPOut, Bytes: p.TCPInBytes}
	for i, leg := range p.Legs {
		if leg.Iface != r.Legs[i].Iface || leg.RxBytes == 0 {
			return
		}
		if leg.Iface == rs.Leg {
			if leg.Sent != PingCount || leg.Recv != PingCount {
				return
			}
			d.RX = leg.RxBytes
		} else {
			d.OtherRX = leg.RxBytes
		}
	}
	if prev != nil && d.fastInterval(c, prev) {
		d.Streak = min(downloadWindows, prev.Streak+1)
	}
	rs.Download = &d
}

func (d downloadEvidence) fastInterval(c Config, prev *downloadEvidence) bool {
	sec := d.At - prev.At
	if prev.At <= 0 || sec < PassInterval || sec > 2*PassInterval ||
		d.Leg != prev.Leg || d.Outer != prev.Outer || d.SpeedAt != prev.SpeedAt || d.Base != prev.Base ||
		d.RX <= prev.RX || d.OtherRX < prev.OtherRX || d.Bytes <= prev.Bytes ||
		d.In <= prev.In || d.Out <= prev.Out || d.Out-prev.Out < minTCPPackets {
		return false
	}
	// Only marked reply TCP counts. Neither the speed endpoint (local
	// sockets), ICMP nor arbitrary traffic on the device qualifies. Exclude
	// small ACKs, discount IP/TCP headers, and conservatively charge ALL
	// other-leg RX against the relay's total before capping by selected RX.
	bytes, packets := d.Bytes-prev.Bytes, d.In-prev.In
	other := d.OtherRX - prev.OtherRX
	if bytes/packets < 512 || bytes/packets > 65535 || bytes <= other ||
		bytes > maxPlausibleKbps*125*uint64(sec+1) {
		return false
	}
	n := min(bytes-other, d.RX-prev.RX)
	headers := packets * 120
	if n <= headers {
		return false
	}
	n -= headers
	// Budget an extra second for whole-second timestamps. Every interval
	// must contribute its share of at least one full test's worth of data.
	return n*downloadWindows >= uint64(c.Settings.SpeedTestMB)<<20 &&
		comfortablyFast(c, int(n/(125*uint64(sec+1))), d.Base)
}

func canDeferSpeedTest(c Config, r RelayConfig, rl *SpeedRelayLog, st *State, now int64) bool {
	if st == nil || st.Version != StateVersion || st.ConfigHash != c.Hash() || st.Passes <= downloadWindows ||
		rl == nil || rl.LastConfig == "" || rl.LastConfig != c.Hash() || len(rl.Samples) < 2 ||
		rl.LastAttempt <= 0 || rl.LastAttempt > now || now-rl.LastAttempt >= fullTestIntervals*speedInterval(c) {
		return false
	}
	rs := st.Relays[r.ID]
	if rs == nil || rs.Download == nil || !downloadHealthy(c, r, st, rs) {
		return false
	}
	d, v := rs.Download, rl.Verdict
	if d.Streak != downloadWindows || d.Leg != rs.Leg || d.Outer != rs.Outer ||
		d.At != rs.MeasuredAt || d.At > now || now-d.At > 2*PassInterval ||
		v.State != QoSOK || v.LowStreak != 0 || v.FailAt >= v.LastAt ||
		v.LastAt != rl.LastAttempt || v.LastAt != rs.SpeedAt || v.LastAt != d.SpeedAt ||
		v.LastKbps != rs.SpeedKbps || v.BaselineSrc != BaselineP90 ||
		v.BaselineKbps != rs.BaselineKbps || v.BaselineKbps != d.Base {
		return false
	}
	// No deferral during warmup, after a failure or a low, or at the first
	// sign of recovery. The effective P90 may have changed since the test.
	last := rl.Samples[len(rl.Samples)-2:]
	if last[0].At <= now-QoSMaxAge(c.Settings) || last[0].At >= last[1].At ||
		last[1].At != v.LastAt || last[1].Kbps != v.LastKbps || v.Since > last[0].At {
		return false
	}
	for _, x := range last {
		if !x.OK || x.Low || x.Leg != d.Leg || x.ElapsedMS <= 0 || x.Bytes < int64(c.Settings.SpeedTestMB)<<20 ||
			!comfortablyFast(c, x.Kbps, d.Base) {
			return false
		}
	}
	base, src := Baseline(rl.Samples, now, c.Settings, NominalKbps(c.Settings, r.ID))
	return src == BaselineP90 && base <= d.Base
}
