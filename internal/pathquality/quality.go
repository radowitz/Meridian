package pathquality

import (
	"sort"
	"time"

	"github.com/radowitz/meridian/internal/model"
)

// Grades of one path on one pass, worst last.
const (
	GradeGood = "good"
	GradeMild = "mild"
	GradePoor = "poor"
	GradeDown = "down"
	// GradeNone: never measured yet.
	GradeNone = "none"
)

// Relay statuses.
const (
	// StatusActive: in the sharing set at its quality weight.
	StatusActive = "active"
	// StatusReduced: mildly degraded for ReduceAfterSec: weight capped.
	StatusReduced = "reduced"
	// StatusStandby: mildly degraded for StandbyAfterSec while a better
	// relay is in the set: no new connections, existing ones stay.
	StatusStandby = "standby"
	// StatusEvicted: below the floor (or silent) for long enough: no new
	// connections; existing ones are cleared unless configured otherwise.
	StatusEvicted = "evicted"
	// StatusRecovering: good again for RecoverAfterSec: re-admitted at a
	// fraction of its weight that doubles every RampStepSec.
	StatusRecovering = "recovering"
	// StatusDisabled: manual override.
	StatusDisabled = "disabled"
)

// Carrying-path upstream values.
const (
	UpstreamMain   = "main"
	UpstreamBackup = "backup"
)

// Alerts.
const (
	AlertNone             = ""
	AlertAllPoor          = "all_relays_poor" // no relay usable, no backup (or backup not configured)
	AlertBackupNotBetter  = "all_relays_poor_backup_not_better"
	AlertBackupUnusable   = "all_relays_poor_backup_unusable"
	AlertNothingReachable = "nothing_reachable"
	AlertOnBackup         = "on_backup"
	// AlertOnBackupReturning: on the backup hub while some enabled relay
	// answers again; the gateway returns once it has answered for
	// ReturnReachablePasses consecutive passes and min_dwell_sec passed.
	AlertOnBackupReturning = "on_backup_returning"
	// AlertAllThrottled: every reachable relay is qos_throttled; the one
	// with the best last speed test carries alone (no backup switch).
	AlertAllThrottled = "all_relays_throttled"
)

// Reasons (status changes; Reason of a relay).
const (
	ReasonDown         = "down"
	ReasonPoorLoss     = "poor_loss"
	ReasonPoorRTT      = "poor_rtt"
	ReasonNoThroughput = "no_throughput"
	ReasonNoDelivery   = "no_delivery"
	ReasonMildLoss     = "mild_loss"
	ReasonMildRTT      = "mild_rtt"
	ReasonInflation    = "rtt_inflation"
	ReasonRelapse      = "relapse"
	ReasonRecovered    = "recovered"
	ReasonManual       = "manual"
	// ReasonRetained: every relay fell below the floor, but at least one
	// still answers. The best of those stays in the set (status reduced)
	// and carries the whole share instead of the backup hub taking over.
	ReasonRetained = "retained_best"
)

// Passive-signal constants (documented, not settings).
const (
	// ewmaAlpha smooths loss and RTT per pass (5 s): a step change shows
	// about 2/3 within three passes.
	ewmaAlpha = 0.3
	// minTCPPackets: fewer TCP packets sent into a relay on one pass say
	// nothing about delivery.
	minTCPPackets = 20
	// noDeliveryPasses: passes in a row with TCP sent and (almost) nothing
	// back before the relay counts as poor.
	noDeliveryPasses = 3
	// loadedBps: a relay carrying at least this (rx+tx bytes/s) is loaded:
	// its RTT then reflects behaviour under load.
	loadedBps = 64 * 1024
	// businessBps: below this the relay carries no business traffic worth
	// a throughput probe.
	businessBps = 16 * 1024
	// lowDeliveryPeerBps / lowDeliveryRatio: a relay delivering less than
	// 1/4 of a peer's bytes per unit of weight, while that peer delivers at
	// least this much, is suspicious.
	lowDeliveryPeerBps = 128 * 1024
	lowDeliveryRatio   = 4
	// legFailsNeed / legRecoversNeed: leg (UDP/WSS) hysteresis in passes.
	legFailsNeed    = 3
	legRecoversNeed = 5
	// weightDeadband: relays scoring within 30% of the best get equal
	// weight ("near-equal when quality is similar").
	weightDeadband = 1.3
	// weightDeadbandMS: relays within this many score points (ms) of the
	// best are equal too, so a few milliseconds of jitter on a short path
	// do not shift weights.
	weightDeadbandMS = 10.0
	// weightChurn: raw weights (0–100) are only re-published when one moves
	// by at least this much or the set changes.
	weightChurn = 10
	// rttInflation: under load, an RTT this many times the path's baseline
	// (and at least inflationMinMS above it) is suspicious.
	rttInflation   = 3.0
	inflationMinMS = 50.0
	// gradeHysteresis: a path leaves a grade only below this fraction of
	// the threshold that put it there.
	gradeHysteresis = 0.7
	// scoreAlpha smooths the score the weights are computed from (slower
	// than the grade: weights should not chase noise).
	scoreAlpha = 0.1
	// weightHoldSec: quality-only weight changes are published at most
	// this often (status changes are published at once).
	weightHoldSec = 30
)

// rampLevels are the re-admission fractions (percent of the quality weight).
var rampLevels = []int{25, 50, 100}

// LegSample is one pass on one gateway interface.
type LegSample struct {
	Iface string `json:"iface"`
	Sent  int    `json:"sent"`
	Recv  int    `json:"recv"`
	// RTTus is the average echo round trip of the replies (0: none).
	RTTus int64 `json:"rtt_us"`
	// RxBytes/TxBytes are the interface's cumulative counters.
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	// Handshake is the WireGuard latest handshake (epoch, 0 unknown).
	Handshake int64 `json:"handshake"`
}

// ProbeResult is one throughput probe (a paced burst of large echoes).
type ProbeResult struct {
	Sent        int   `json:"sent"`
	Recv        int   `json:"recv"`
	PacketBytes int   `json:"packet_bytes"`
	ElapsedMS   int64 `json:"elapsed_ms"`
}

// Kbps is the delivered rate of the probe (replies only, one direction).
func (p ProbeResult) Kbps() int {
	if p.ElapsedMS <= 0 {
		return 0
	}
	return int(int64(p.Recv) * int64(p.PacketBytes) * 8 / p.ElapsedMS)
}

// LossPermille of the probe.
func (p ProbeResult) LossPermille() int {
	if p.Sent <= 0 {
		return 1000
	}
	return (p.Sent - p.Recv) * 1000 / p.Sent
}

// Cost is the probe's billed bytes on the relay, both directions, with
// IPv4 + ICMP headers and the WireGuard overhead (about 60 bytes).
func (p ProbeResult) Cost() int64 {
	per := int64(p.PacketBytes + 28 + 60)
	return int64(p.Sent)*per + int64(p.Recv)*per
}

// PathSample is one pass on one path (a relay, or the backup hub).
type PathSample struct {
	Legs []LegSample `json:"legs"`
	// TCPOut/TCPIn: cumulative TCP packets of this relay's connections,
	// original direction (from the LAN) and reply direction; New: new
	// connections assigned (nft counters share_r<i>_*).
	TCPOut              uint64 `json:"tcp_out"`
	DeliveryUnavailable bool   `json:"delivery_unavailable,omitempty"`
	TCPIn               uint64 `json:"tcp_in"`
	// Bytes of marked TCP replies only. Missing is distinct from zero.
	TCPInBytes   uint64 `json:"tcp_in_bytes,omitempty"`
	TCPInBytesOK bool   `json:"tcp_in_bytes_ok,omitempty"`
	New          uint64 `json:"new"`
	// Probe is set when a throughput probe ran on this pass.
	Probe *ProbeResult `json:"probe,omitempty"`
	// Outer is the address family the dual leg's peer endpoint has in the
	// kernel now ("v4", "v6"; "" unknown or not dual).
	Outer string `json:"outer,omitempty"`
	// V4Reach: on IPv6, the relay's IPv4 accepted a TCP connection.
	V4Reach bool `json:"v4_reach,omitempty"`
}

// Measurement is one pass of the gateway's loop.
type Measurement struct {
	Now    int64                 `json:"now"`
	Relays map[string]PathSample `json:"relays"`
	Backup *PathSample           `json:"backup,omitempty"`
	// QoS is the relays' verdict file as read this pass (nil: none, or
	// speed tests off; no relay is then throttled).
	QoS map[string]QoSEntry `json:"qos,omitempty"`
}

// PathState is what the controller keeps about one path between passes.
type PathState struct {
	Leg      string `json:"leg"`
	LegFails []int  `json:"leg_fails"`
	LegOKs   []int  `json:"leg_oks"`
	// Reachable: some leg of the path (not only the selected one) answered
	// this pass. Grade reflects only the selected leg; a relay is completely
	// unreachable only when no leg answers.
	Reachable bool `json:"reachable"`

	Have     bool    `json:"have"`
	LossEWMA float64 `json:"loss_ewma"` // per mille
	RTTEWMA  float64 `json:"rtt_ewma"`  // ms
	BaseRTT  float64 `json:"base_rtt"`  // ms
	LastRTT  float64 `json:"last_rtt"`  // ms, 0: no reply
	LastLoss int     `json:"last_loss"` // per mille
	// ScoreAvg is the slowly averaged score the weights use.
	ScoreAvg   float64 `json:"score_avg"`
	MeasuredAt int64   `json:"measured_at"`

	Grade     string `json:"grade"`
	GoodSince int64  `json:"good_since"`
	MildSince int64  `json:"mild_since"`
	PoorSince int64  `json:"poor_since"`
	DownSince int64  `json:"down_since"`
	// Why is the reason for the current grade (mild/poor/down).
	Why string `json:"why"`

	PrevSet    bool   `json:"prev_set"`
	PrevRx     uint64 `json:"prev_rx"`
	PrevTx     uint64 `json:"prev_tx"`
	PrevTCPOut uint64 `json:"prev_tcp_out"`
	PrevTCPIn  uint64 `json:"prev_tcp_in"`
	PrevNew    uint64 `json:"prev_new"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	RxBps      int64  `json:"rx_bps"`
	TxBps      int64  `json:"tx_bps"`
	NewConns   uint64 `json:"new_conns"`
	Loaded     bool   `json:"loaded"`

	DeliveryTrial    bool   `json:"delivery_trial,omitempty"`
	DeliveryBaseline bool   `json:"delivery_baseline,omitempty"`
	NoDeliveryStreak int    `json:"no_delivery_streak"`
	NoDeliveryAt     int64  `json:"no_delivery_at"`
	Suspicious       string `json:"suspicious"`

	ProbeAt         int64  `json:"probe_at"`
	ProbeOK         bool   `json:"probe_ok"`
	ProbeKbps       int    `json:"probe_kbps"`
	ProbeLoss       int    `json:"probe_loss"`
	ProbeFailedAt   int64  `json:"probe_failed_at"`
	ProbeDay        string `json:"probe_day"`
	ProbeBytesToday int64  `json:"probe_bytes_today"`
	// ProbeWanted: run a throughput probe on the next pass.
	ProbeWanted bool `json:"probe_wanted"`
}

// RelayState is one relay's controller state.
type RelayState struct {
	PathState
	Status      string `json:"status"`
	StatusSince int64  `json:"status_since"`
	Reason      string `json:"reason"`
	RampLevel   int    `json:"ramp_level"`
	RampSince   int64  `json:"ramp_since"`
	Raw         int    `json:"raw"`
	RawStatus   string `json:"raw_status"`
	Weight      int    `json:"weight"`
	Drain       bool   `json:"drain"`
	// QoS verdict as read from the speed tests (QoS* values) and the last
	// valid test: speed (kbit/s, 0 none), time, baseline and its source.
	QoS       string `json:"qos"`
	Throttled bool   `json:"throttled"`
	// Retention replaces the status/reason, but must not erase a TCP
	// fault or its recovery wait when another carrier becomes available.
	DeliveryFault bool              `json:"delivery_fault,omitempty"`
	SpeedKbps     int               `json:"speed_kbps"`
	SpeedAt       int64             `json:"speed_at"`
	BaselineKbps  int               `json:"baseline_kbps"`
	BaselineSrc   string            `json:"baseline_src"`
	Download      *downloadEvidence `json:"download,omitempty"`
	// The dual leg's outer address family (RelayConfig.Dual; empty
	// otherwise): see outerStep.
	Outer        string `json:"outer,omitempty"`
	OuterSince   int64  `json:"outer_since,omitempty"`
	OuterReason  string `json:"outer_reason,omitempty"`
	OuterFails   int    `json:"outer_fails,omitempty"`
	OuterWSSOKs  int    `json:"outer_wss_oks,omitempty"`
	OuterBackoff int    `json:"outer_backoff,omitempty"`
	OuterNextTry int64  `json:"outer_next_try,omitempty"`
	OuterProbing bool   `json:"outer_probing,omitempty"`
	OuterLastTry int64  `json:"outer_last_try,omitempty"`
	// OuterRetried: this try of IPv4 was undone before it was measured and
	// has been applied once more (outerStep).
	OuterRetried bool `json:"outer_retried,omitempty"`
}

// StateVersion is the controller state's format. Version 1 states (RTT and
// loss could reduce or evict a relay) are migrated (migrateState).
const StateVersion = 2

// State is persisted between passes (/run/meridian/pathq/state.json).
type State struct {
	Version         int    `json:"version"`
	ConfigHash      string `json:"config_hash"`
	Upstream        string `json:"upstream"`
	UpstreamSince   int64  `json:"upstream_since"`
	LastSwitch      int64  `json:"last_switch"`
	AllEvictedSince int64  `json:"all_evicted_since"`
	// AllDownSince: since when every enabled relay is completely
	// unreachable (the only ground for taking the backup hub).
	AllDownSince  int64 `json:"all_down_since"`
	MainGoodSince int64 `json:"main_good_since"`
	// MainReachablePasses: consecutive passes in which at least one
	// enabled relay answered on some leg (RelayState.Reachable).
	MainReachablePasses int `json:"main_reachable_passes"`
	// BackupGroupDownSince (backup group only): since when every
	// backup-group relay is completely unreachable.
	BackupGroupDownSince int64 `json:"backup_group_down_since,omitempty"`
	// SwitchReason: why the carrying hub last changed (Switch* codes).
	SwitchReason string                 `json:"switch_reason,omitempty"`
	Alert        string                 `json:"alert"`
	WeightsAt    int64                  `json:"weights_at"`
	Designated   string                 `json:"designated"`
	Relays       map[string]*RelayState `json:"relays"`
	Backup       *PathState             `json:"backup,omitempty"`
	BackupDrain  bool                   `json:"backup_drain"`
	Passes       int64                  `json:"passes"`
}

// ReturnReachablePasses: consecutive passes (~15 s) some enabled relay must
// answer before the gateway leaves the backup hub (with min_dwell_sec).
const ReturnReachablePasses = 3

// Reasons of the last change of the carrying hub (State.SwitchReason).
const (
	SwitchAllDown        = "all_relays_down" // every relay, every leg, unreachable
	SwitchRelayReachable = "relay_reachable" // a relay answered 3 passes, dwell met
	SwitchBackupDown     = "backup_down"     // the backup stopped answering
)

// Decision is what the shell applies.
type Decision struct {
	Upstream string
	// Designated is the relay (or "backup") table 102 follows: group DNS
	// of this host and every exit-marked packet without a relay mark.
	Designated string
	Relays     []RelayDecision
	// BackupDrain clears the backup hub's connections.
	BackupDrain bool
}

// RelayDecision is one relay's part of a Decision.
type RelayDecision struct {
	ID     string
	Leg    string
	Weight int
	Drain  bool
	// Outer: the dual leg's address family to apply ("v4", "v6"; "" not dual).
	Outer string
}

// NewState is the state an install starts from: every relay active at
// equal weight on its preferred leg, the main path carrying.
func NewState(c Config, now int64) *State {
	st := &State{Version: StateVersion, ConfigHash: c.Hash(), Upstream: UpstreamMain, UpstreamSince: now, Relays: map[string]*RelayState{}}
	w := InitialWeights(c)
	for i, r := range c.Relays {
		st.Relays[r.ID] = &RelayState{
			PathState: newPathState(r.Legs),
			Status:    StatusActive, StatusSince: now, Raw: 100, Weight: w[i],
		}
	}
	if c.Backup != nil {
		ps := newPathState([]Leg{{Iface: c.Backup.Iface, Mode: "wss"}})
		st.Backup = &ps
	}
	st.Designated = c.Relays[0].ID
	return st
}

func newPathState(legs []Leg) PathState {
	return PathState{Leg: legs[0].Iface, LegFails: make([]int, len(legs)), LegOKs: make([]int, len(legs)), Grade: GradeNone}
}

// EqualWeights splits Buckets over n relays (the remainder to the first).
func EqualWeights(n int) []int {
	if n <= 0 {
		return nil
	}
	out := make([]int, n)
	for i := range out {
		out[i] = Buckets / n
	}
	out[0] += Buckets - (Buckets/n)*n
	return out
}

// InitialDecision is what the static install applies (NewState's).
func InitialDecision(c Config) Decision {
	return decisionOf(c, NewState(c, 0))
}

// Step runs one pass. st is updated in place (a nil or foreign state is
// replaced by NewState). It never returns a decision that routes outside
// the compiled interfaces: legs come from the config, weights sum to
// Buckets on the main path (or are all zero on the backup).
func Step(c Config, st *State, m Measurement) (*State, Decision) {
	now := m.Now
	if st == nil || st.ConfigHash != c.Hash() || (st.Version != 1 && st.Version != StateVersion) || len(st.Relays) != len(c.Relays) {
		st = NewState(c, now)
	}
	for _, r := range c.Relays {
		if st.Relays[r.ID] == nil {
			st = NewState(c, now)
			break
		}
	}
	if c.Backup != nil && st.Backup == nil {
		st = NewState(c, now)
	}
	if st.Version == 1 {
		migrateState(st, now)
	}
	st.Passes++
	s := c.Settings
	// 1. Measurements → per-path reachability (relays: RTT and loss are
	// telemetry only) and the QoS verdict of the speed tests.
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		sample, ok := m.Relays[r.ID]
		// A pass that verified a try of IPv4 (switched back at once) leaves
		// the relay's reachability as it was.
		if outerStep(r, rs, sample, ok, now) {
			// A skipped family trial cannot extend an old delivery fault.
			rs.DeliveryBaseline = false
			rs.NoDeliveryAt, rs.NoDeliveryStreak = 0, 0
			if rs.Why == ReasonNoDelivery {
				rs.PoorSince, rs.MildSince = 0, 0
				rs.Grade, rs.Why = GradeGood, ""
			}
		} else {
			observe(&rs.PathState, r.Legs, sample, ok, now, s, true)
		}
		readQoS(c, rs, r.ID, m.QoS, now)
	}
	if c.Backup != nil {
		var sample PathSample
		ok := m.Backup != nil
		if ok {
			sample = *m.Backup
		}
		observe(st.Backup, []Leg{{Iface: c.Backup.Iface}}, sample, ok, now, s, false)
	}
	markLowDelivery(c, st)
	// 2. Relay status machine.
	for _, r := range c.Relays {
		transition(st.Relays[r.ID], r.ID, now, s)
	}
	// 3. Weights and the carrying path.
	weigh(c, st, now)
	carry(c, st, now)
	// Only the speed-test scheduler consumes these observations.
	for _, r := range c.Relays {
		recordDownload(c, r, st, m)
	}
	// The old ICMP throughput probes are gone: the speed tests replace them.
	return st, decisionOf(c, st)
}

func decisionOf(c Config, st *State) Decision {
	d := Decision{Upstream: st.Upstream, Designated: st.Designated, BackupDrain: st.BackupDrain}
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		w := rs.Weight
		if st.Upstream == UpstreamBackup && !c.Grouped() {
			w = 0
		}
		d.Relays = append(d.Relays, RelayDecision{ID: r.ID, Leg: rs.Leg, Weight: w, Drain: rs.Drain, Outer: rs.Outer})
	}
	return d
}

// observe folds one pass into a path's state and grades it.
//
// For sharing relays RTT and ping loss are telemetry. Sustained failure
// to return TCP traffic is a delivery fault even when ICMP works.
func observe(ps *PathState, legs []Leg, sample PathSample, ok bool, now int64, s model.PathQuality, relay bool) {
	// Leg choice with hysteresis: the preferred (first) leg unless it has
	// failed legFailsNeed passes; back to it after legRecoversNeed answers.
	answered := func(i int) bool {
		return ok && i < len(sample.Legs) && sample.Legs[i].Recv > 0
	}
	if len(ps.LegFails) != len(legs) {
		ps.LegFails, ps.LegOKs = make([]int, len(legs)), make([]int, len(legs))
	}
	cur := 0
	ps.Reachable = false
	for i, l := range legs {
		if l.Iface == ps.Leg {
			cur = i
		}
		if answered(i) {
			ps.Reachable = true
			ps.LegOKs[i]++
			ps.LegFails[i] = 0
		} else {
			ps.LegFails[i]++
			ps.LegOKs[i] = 0
		}
	}
	switch {
	case cur != 0 && ps.LegOKs[0] >= legRecoversNeed:
		cur = 0
	case ps.LegFails[cur] >= legFailsNeed:
		for i := range legs {
			if answered(i) {
				cur = i
				break
			}
		}
	}
	prevLeg := ps.Leg
	ps.Leg = legs[cur].Iface

	// Counters over all legs (traffic of the path).
	var rx, tx uint64
	if ok {
		for _, l := range sample.Legs {
			rx += l.RxBytes
			tx += l.TxBytes
		}
	}
	interval := int64(PassInterval)
	if ps.MeasuredAt > 0 && now > ps.MeasuredAt {
		interval = now - ps.MeasuredAt
	}
	// Only adjacent observations on the same leg with both counters
	// present can prove failure. An old state starts with a fresh baseline.
	validTCP := ok && !sample.DeliveryUnavailable
	continuous := ps.DeliveryBaseline && validTCP && prevLeg == ps.Leg &&
		now > ps.MeasuredAt && interval <= 2*PassInterval &&
		sample.TCPOut >= ps.PrevTCPOut && sample.TCPIn >= ps.PrevTCPIn
	ps.DeliveryBaseline = validTCP
	dOut, dIn := uint64(0), uint64(0)
	if ok {
		if ps.PrevSet {
			ps.RxBps = int64(delta(rx, ps.PrevRx)) / interval
			ps.TxBps = int64(delta(tx, ps.PrevTx)) / interval
			dOut, dIn = delta(sample.TCPOut, ps.PrevTCPOut), delta(sample.TCPIn, ps.PrevTCPIn)
			ps.NewConns += delta(sample.New, ps.PrevNew)
		}
		ps.PrevSet = true
		ps.PrevRx, ps.PrevTx, ps.PrevTCPOut, ps.PrevTCPIn, ps.PrevNew = rx, tx, sample.TCPOut, sample.TCPIn, sample.New
		ps.RxBytes, ps.TxBytes = rx, tx
	}
	ps.Loaded = ps.RxBps+ps.TxBps >= loadedBps
	// Passive delivery: TCP sent into the relay with (almost) nothing back.
	// Use division to avoid overflow. Exactly 5% is not a fault.
	enoughTCP := continuous && dOut >= minTCPPackets && answered(cur)
	if enoughTCP && dIn > (dOut-1)/20 {
		ps.DeliveryTrial = false
	}
	if enoughTCP && dIn <= (dOut-1)/20 {
		ps.NoDeliveryStreak++
		ps.NoDeliveryAt = now
	} else {
		ps.NoDeliveryStreak, ps.NoDeliveryAt = 0, 0
	}

	// Ping burst on the leg in use.
	var ls LegSample
	if ok && cur < len(sample.Legs) {
		ls = sample.Legs[cur]
	}
	down := ls.Sent == 0 || ls.Recv == 0
	loss := 1000
	if ls.Sent > 0 {
		loss = (ls.Sent - ls.Recv) * 1000 / ls.Sent
	}
	ps.LastLoss = loss
	ps.MeasuredAt = now
	if !ps.Have {
		ps.LossEWMA = float64(loss)
	} else {
		ps.LossEWMA += ewmaAlpha * (float64(loss) - ps.LossEWMA)
	}
	if !down {
		rtt := float64(ls.RTTus) / 1000
		ps.LastRTT = rtt
		if !ps.Have || ps.RTTEWMA == 0 {
			ps.RTTEWMA = rtt
		} else {
			ps.RTTEWMA += ewmaAlpha * (rtt - ps.RTTEWMA)
		}
		switch {
		case ps.BaseRTT == 0 || rtt < ps.BaseRTT:
			ps.BaseRTT = rtt
		case !ps.Loaded:
			// The baseline follows a lasting change of the idle RTT slowly.
			ps.BaseRTT += 0.02 * (rtt - ps.BaseRTT)
		}
		inst := rtt + float64(loss)
		if ps.ScoreAvg == 0 {
			ps.ScoreAvg = inst
		} else {
			ps.ScoreAvg += scoreAlpha * (inst - ps.ScoreAvg)
		}
	} else {
		ps.LastRTT = 0
	}
	ps.Have = true

	// Throughput probe result.
	day := time.Unix(now, 0).UTC().Format("2006-01-02")
	if ps.ProbeDay != day {
		ps.ProbeDay, ps.ProbeBytesToday = day, 0
	}
	if ok && sample.Probe != nil {
		p := *sample.Probe
		ps.ProbeWanted = false
		ps.ProbeAt = now
		ps.ProbeKbps, ps.ProbeLoss = p.Kbps(), p.LossPermille()
		ps.ProbeOK = ps.ProbeLoss <= s.ProbeLossPermille && ps.ProbeKbps >= s.ProbeFloorKbps
		ps.ProbeBytesToday += p.Cost()
		if !ps.ProbeOK {
			ps.ProbeFailedAt = now
		}
	}

	// Grade.
	grade, why := GradeGood, ""
	inflated := ps.Loaded && ps.BaseRTT > 0 && ps.LastRTT >= rttInflation*ps.BaseRTT && ps.LastRTT-ps.BaseRTT >= inflationMinMS
	probeFailed := ps.ProbeFailedAt > 0 && ps.ProbeFailedAt == ps.ProbeAt && now-ps.ProbeFailedAt < int64(s.ProbeMinIntervalSec)
	noDelivery := ps.NoDeliveryStreak >= noDeliveryPasses
	// Leaving a grade needs the value clearly below its threshold
	// (gradeHysteresis), so a path hovering at a threshold does not flip
	// grade, and with it its timers, on every pass.
	prev := gradeRank(ps.Grade)
	lim := func(v int, rank int) float64 {
		if prev >= rank {
			return float64(v) * gradeHysteresis
		}
		return float64(v)
	}
	switch {
	case down:
		grade, why = GradeDown, ReasonDown
	case relay && noDelivery:
		grade, why = GradePoor, ReasonNoDelivery
	case relay:
	// Remaining relay quality decisions belong to the speed tests.
	case probeFailed:
		grade, why = GradePoor, ReasonNoThroughput
	case noDelivery:
		grade, why = GradePoor, ReasonNoDelivery
	case ps.LossEWMA >= lim(s.PoorLossPermille, 2):
		grade, why = GradePoor, ReasonPoorLoss
	case ps.RTTEWMA >= lim(s.PoorRTTMS, 2):
		grade, why = GradePoor, ReasonPoorRTT
	case ps.LossEWMA >= lim(s.MildLossPermille, 1):
		grade, why = GradeMild, ReasonMildLoss
	case ps.RTTEWMA >= lim(s.MildRTTMS, 1):
		grade, why = GradeMild, ReasonMildRTT
	case inflated:
		grade, why = GradeMild, ReasonInflation
	}
	ps.Grade, ps.Why = grade, why
	since := func(v *int64, on bool) {
		switch {
		case on && *v == 0:
			*v = now
		case !on:
			*v = 0
		}
	}
	rank := gradeRank(grade)
	since(&ps.GoodSince, rank == 0)
	since(&ps.MildSince, rank >= 1)
	since(&ps.PoorSince, rank >= 2)
	since(&ps.DownSince, rank >= 3)
	ps.Suspicious = ""
	switch {
	case inflated:
		ps.Suspicious = ReasonInflation
	case grade == GradeMild:
		ps.Suspicious = why
	}
	if relay {
		ps.Suspicious = ""
	}
}

func gradeRank(g string) int {
	switch g {
	case GradeMild:
		return 1
	case GradePoor:
		return 2
	case GradeDown:
		return 3
	}
	return 0
}

func delta(cur, prev uint64) uint64 {
	if cur < prev {
		// Counter reset (the nft table was reloaded, or the interface was
		// re-created): count from zero.
		return cur
	}
	return cur - prev
}

// markLowDelivery flags a loaded relay that delivers far less per unit of
// weight than a peer: a passive hint (no decision on its own) that may
// trigger a throughput probe.
func markLowDelivery(c Config, st *State) {
	best := 0.0
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		if rs.Weight > 0 && rs.RxBps >= lowDeliveryPeerBps {
			if v := float64(rs.RxBps) / float64(rs.Weight); v > best {
				best = v
			}
		}
	}
	if best == 0 {
		return
	}
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		if rs.Weight > 0 && rs.NewConns > 0 && rs.Suspicious == "" && float64(rs.RxBps)/float64(rs.Weight)*lowDeliveryRatio < best {
			rs.Suspicious = "low_delivery"
		}
	}
}

// readQoS copies the verdict of the speed tests onto the relay. Without a
// verdict file (or with speed tests off) no relay is throttled.
func readQoS(c Config, rs *RelayState, id string, q map[string]QoSEntry, now int64) {
	rs.Throttled = false
	if c.SpeedPort == 0 || c.Settings.SpeedTestOff {
		rs.QoS, rs.SpeedKbps, rs.SpeedAt, rs.BaselineKbps, rs.BaselineSrc = QoSOff, 0, 0, 0, ""
		return
	}
	e, ok := q[id]
	if !ok {
		if rs.QoS == "" || rs.QoS == QoSOff {
			rs.QoS = QoSUnknown
		}
		if rs.BaselineKbps == 0 {
			rs.BaselineKbps, rs.BaselineSrc = NominalKbps(c.Settings, id), BaselineNominal
		}
		return
	}
	rs.QoS, rs.SpeedKbps, rs.SpeedAt, rs.BaselineKbps, rs.BaselineSrc = e.State, e.LastKbps, e.LastAt, e.BaselineKbps, e.BaselineSrc
	if e.State == QoSThrottled && !e.Throttled(now, c.Settings) {
		// A verdict nobody refreshed within the baseline window.
		rs.QoS = QoSUnknown
	}
	rs.Throttled = rs.QoS == QoSThrottled
}

// legacyQualityReason: a reason of the version 1 controller that came from
// RTT, loss or the ICMP throughput probe.
func legacyQualityReason(r string) bool {
	switch r {
	case ReasonPoorLoss, ReasonPoorRTT, ReasonNoThroughput, ReasonNoDelivery, ReasonMildLoss, ReasonMildRTT, ReasonInflation:
		return true
	}
	return false
}

// migrateState turns a version 1 state into version 2: a relay reduced,
// standing by or evicted on RTT, loss or the old throughput probe is
// active again (evicted only for being down stays evicted); grades are
// re-derived from reachability on this pass. The carrying hub, the switch
// times and the retained relay are kept (the next steps re-check them).
func migrateState(st *State, now int64) {
	for _, rs := range st.Relays {
		switch {
		case rs.Status == StatusStandby,
			rs.Status == StatusReduced && rs.Reason != ReasonRetained,
			rs.Status == StatusEvicted && legacyQualityReason(rs.Reason):
			rs.Status, rs.StatusSince, rs.Reason = StatusActive, now, ""
		case rs.Status == StatusRecovering && legacyQualityReason(rs.Reason):
			rs.Reason = ReasonRecovered
		}
		if rs.Grade == GradeMild || rs.Grade == GradePoor {
			rs.Grade, rs.Why = GradeGood, ""
			rs.MildSince, rs.PoorSince = 0, 0
		}
		rs.ProbeWanted = false
	}
	st.Version = StateVersion
}

// transition moves a relay's status: reachability (down → evicted, good
// again → recovering → ramped back), and the QoS verdict (throttled →
// reduced at no weight while others carry; clear → recovering).
func transition(rs *RelayState, id string, now int64, s model.PathQuality) {
	set := func(status, reason string) {
		if rs.Status != status {
			rs.Status, rs.StatusSince = status, now
		}
		rs.Reason = reason
	}
	elapsed := func(since int64, sec int) bool { return since > 0 && now-since >= int64(sec) }
	for _, o := range s.Overrides {
		if o.Relay == id && o.Disabled {
			set(StatusDisabled, ReasonManual)
			return
		}
	}
	if rs.Status == StatusDisabled {
		set(StatusActive, ReasonManual)
	}
	readmit := func() {
		if rs.Throttled {
			set(StatusReduced, ReasonQoSThrottled)
			return
		}
		set(StatusRecovering, ReasonRecovered)
		rs.RampLevel, rs.RampSince = 1, now
	}
	if rs.Why == ReasonNoDelivery && elapsed(rs.PoorSince, s.EvictAfterSec) {
		rs.DeliveryFault, rs.DeliveryTrial = true, true
	} else if elapsed(rs.GoodSince, s.RecoverAfterSec) && rs.NoDeliveryStreak == 0 {
		rs.DeliveryFault = false
	}
	if retained(rs) {
		// Retained: only being completely unreachable (no leg answers)
		// evicts it; weigh()/retain() release it once another relay carries.
		if !rs.Reachable {
			set(StatusEvicted, ReasonDown)
		}
		return
	}
	switch rs.Status {
	case StatusActive, StatusReduced, StatusRecovering, StatusStandby:
		if elapsed(rs.DownSince, s.DownAfterSec) {
			set(StatusEvicted, ReasonDown)
			return
		}
		if rs.DeliveryFault {
			set(StatusEvicted, ReasonNoDelivery)
			return
		}
		if rs.Status == StatusStandby {
			set(StatusActive, "")
		}
		switch {
		case rs.Throttled:
			set(StatusReduced, ReasonQoSThrottled)
		case rs.Status == StatusReduced:
			// Throttling cleared (or a reason this controller no longer
			// uses): back in, ramped.
			set(StatusRecovering, ReasonQoSRecovered)
			rs.RampLevel, rs.RampSince = 1, now
		case rs.Status == StatusRecovering && rs.Grade == GradeDown:
			set(StatusEvicted, ReasonRelapse)
		case rs.Status == StatusRecovering && rs.DeliveryTrial:
			// Passing ICMP alone does not prove a TCP blackhole is gone.
			rs.RampLevel, rs.RampSince = 1, now
		case rs.Status == StatusRecovering && now-rs.RampSince >= int64(s.RampStepSec):
			rs.RampLevel++
			rs.RampSince = now
			if rs.RampLevel >= len(rampLevels) {
				set(StatusActive, ReasonRecovered)
			}
		}
	case StatusEvicted:
		if !rs.DeliveryFault && elapsed(rs.GoodSince, s.RecoverAfterSec) {
			readmit()
		}
	default:
		set(StatusActive, "")
	}
}

// soleHealthy: r is retained only because it is the only relay of its group
// that is not disabled (retain() releases a relay once a peer carries, and
// it has none), while answering well and not throttled. Nothing about it is
// poor: no alert. Its status and the failover around it are unchanged.
func soleHealthy(c Config, r RelayConfig, rs *RelayState) bool {
	if rs.DeliveryFault || rs.Grade != GradeGood || rs.Throttled || rs.QoS == QoSThrottled {
		return false
	}
	for _, o := range c.Relays {
		if o.ID == r.ID {
			continue
		}
		disabled := false
		for _, ov := range c.Settings.Overrides {
			if ov.Relay == o.ID && ov.Disabled {
				disabled = true
			}
		}
		if !disabled {
			return false
		}
	}
	return true
}

func inSet(status string) bool {
	return status == StatusActive || status == StatusReduced || status == StatusRecovering
}

// carrier: in the set, answering and not throttled (a throttled relay only
// carries when retained).
func carrier(rs *RelayState) bool {
	return inSet(rs.Status) && rs.Grade != GradeDown && !(rs.Status == StatusReduced && rs.Reason == ReasonQoSThrottled)
}

// Score is the fixed quality comparison: averaged RTT in ms plus averaged
// loss in per mille (1% loss weighs like 10 ms), with a large penalty for
// poor and a larger one for down. Lower is better. Telemetry only for the
// relays (the panel shows it); it no longer sets weights.
func Score(ps PathState) float64 {
	v := ps.RTTEWMA + ps.LossEWMA
	switch ps.Grade {
	case GradePoor:
		v += 10000
	case GradeDown, GradeNone:
		v += 1000000
	}
	return v
}

// weigh sets every relay's raw weight (0–100) and the normalised weights:
// every normal relay equally (the half-hourly speed tests do not split the
// share by ratio), a recovering one at its ramp level, a throttled one at
// zero while another carries.
func weigh(full Config, st *State, now int64) {
	c := full.groupOf(st.Upstream)
	if full.Grouped() {
		// The group that does not carry gets nothing (it keeps being
		// measured and speed-tested).
		for _, r := range full.Relays {
			if !full.InGroup(r, st.Upstream) {
				rs := st.Relays[r.ID]
				rs.Raw, rs.RawStatus, rs.Weight = 0, rs.Status, 0
			}
		}
		defer setDrains(full, st)
	}
	s := c.Settings
	raw := make([]int, len(c.Relays))
	retain(c, st, now)
	any := false
	for i, r := range c.Relays {
		rs := st.Relays[r.ID]
		if !inSet(rs.Status) || !carries(rs) {
			continue
		}
		if rs.Status == StatusReduced && rs.Reason == ReasonQoSThrottled {
			continue
		}
		w := 100
		for _, o := range s.Overrides {
			if o.Relay == r.ID && o.Weight > 0 {
				w = o.Weight
			}
		}
		if rs.Status == StatusRecovering {
			lvl := rs.RampLevel
			if lvl < 1 {
				lvl = 1
			}
			if lvl > len(rampLevels) {
				lvl = len(rampLevels)
			}
			w = w * rampLevels[lvl-1] / 100
			if w < 1 {
				w = 1
			}
		}
		raw[i] = w
		any = true
	}
	st.Alert = AlertNone
	if !any {
		// No relay carries and none answers (retain() keeps the best
		// answering one otherwise): keep what was there.
		for i, r := range c.Relays {
			raw[i] = st.Relays[r.ID].Raw
		}
		st.Alert = AlertNothingReachable
	} else {
		for _, r := range c.Relays {
			if rs := st.Relays[r.ID]; retained(rs) && !soleHealthy(c, r, rs) {
				st.Alert = AlertAllPoor
				if rs.Throttled {
					st.Alert = AlertAllThrottled
				}
			}
		}
	}
	// Publish when the set changed (weights only change with it now).
	structural := false
	for i, r := range c.Relays {
		rs := st.Relays[r.ID]
		if rs.Raw != raw[i] || rs.Status != rs.RawStatus {
			structural = true
		}
	}
	if structural {
		for i, r := range c.Relays {
			rs := st.Relays[r.ID]
			rs.Raw, rs.RawStatus = raw[i], rs.Status
		}
		st.WeightsAt = now
	}
	cur := make([]int, len(c.Relays))
	for i, r := range c.Relays {
		cur[i] = st.Relays[r.ID].Raw
	}
	norm := Normalize(cur)
	for i, r := range c.Relays {
		st.Relays[r.ID].Weight = norm[i]
	}
	setDrains(c, st)
	// Table 102 (this host's own marked traffic: group DNS) follows the
	// heaviest relay; ties go to the first.
	bi, bw := -1, 0
	for i, r := range c.Relays {
		if w := st.Relays[r.ID].Weight; w > bw {
			bi, bw = i, w
		}
	}
	if bi >= 0 {
		st.Designated = c.Relays[bi].ID
	}
}

// fullyDown: the relay is completely unreachable this pass: none of its
// legs answered (the selected leg's grade alone is not enough). Such a
// relay is never retained, and only when every enabled relay is fully down
// does the backup hub take over. An earlier eviction for being down does
// not count once it answers again.
func fullyDown(rs *RelayState) bool {
	return !rs.Reachable
}

// carries: the relay may take weight this pass. A retained relay carries
// while any of its legs answers, even if its selected leg missed.
func carries(rs *RelayState) bool {
	return rs.Grade != GradeDown || (retained(rs) && !fullyDown(rs))
}

func retained(rs *RelayState) bool {
	return rs.Status == StatusReduced && rs.Reason == ReasonRetained
}

// A working but throttled carrier beats one with a delivery fault.
// Within the same delivery class prefer unthrottled, then faster.
func better(a, b *RelayState) bool {
	if a.DeliveryFault != b.DeliveryFault {
		return !a.DeliveryFault
	}
	if a.DeliveryTrial != b.DeliveryTrial {
		return !a.DeliveryTrial
	}
	if a.Throttled != b.Throttled {
		return !a.Throttled
	}
	return a.SpeedKbps > b.SpeedKbps
}

// retain keeps the sharing set from emptying. While some other relay
// carries (in the set, answering, not throttled), a retained relay is
// released: reduced when it is throttled, else back in at its ramp. When
// none carries, the best relay that still answers and is not disabled —
// delivery first, then QoS and last speed test — is retained
// (status reduced, reason retained_best) and carries the whole share; a
// relay already retained stays unless another is not throttled while it
// is, or tested faster by the switching advantage. A completely
// unreachable relay is never retained, and throttling never takes the
// backup hub.
func retain(c Config, st *State, now int64) {
	s := c.Settings
	set := func(rs *RelayState, status, reason string) {
		if rs.Status != status {
			rs.Status, rs.StatusSince = status, now
		}
		rs.Reason = reason
	}
	// During a TCP trial keep a usable throttled peer carrying too.
	// Otherwise normalization would give an unverified relay all buckets.
	normal, trial, fallback := false, false, false
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		if !retained(rs) && carrier(rs) {
			if rs.DeliveryTrial {
				trial = true
			} else {
				normal = true
			}
		}
		if rs.Status != StatusDisabled && !fullyDown(rs) && !rs.DeliveryFault && !rs.DeliveryTrial && (rs.Throttled || retained(rs)) {
			fallback = true
		}
	}
	if normal || (trial && !fallback) {
		for _, r := range c.Relays {
			rs := st.Relays[r.ID]
			if !retained(rs) {
				continue
			}
			if rs.DeliveryFault {
				set(rs, StatusEvicted, ReasonNoDelivery)
			} else if rs.Throttled {
				set(rs, StatusReduced, ReasonQoSThrottled)
			} else {
				set(rs, StatusRecovering, ReasonRecovered)
				rs.RampLevel, rs.RampSince = 1, now
			}
		}
		return
	}
	bi, cur := -1, -1
	for i, r := range c.Relays {
		rs := st.Relays[r.ID]
		if retained(rs) {
			cur = i
		}
		if rs.Status == StatusDisabled || fullyDown(rs) {
			continue
		}
		if bi < 0 || better(rs, st.Relays[c.Relays[bi].ID]) {
			bi = i
		}
	}
	if cur >= 0 && bi >= 0 && cur != bi {
		cs, bs := st.Relays[c.Relays[cur].ID], st.Relays[c.Relays[bi].ID]
		if !fullyDown(cs) && cs.Status != StatusDisabled && cs.DeliveryFault == bs.DeliveryFault && cs.DeliveryTrial == bs.DeliveryTrial && cs.Throttled == bs.Throttled &&
			int64(bs.SpeedKbps)*100 <= int64(cs.SpeedKbps)*int64(100+s.SwitchAdvantagePct) {
			bi = cur
		}
	}
	for i, r := range c.Relays {
		rs := st.Relays[r.ID]
		switch {
		case i == bi:
			set(rs, StatusReduced, ReasonRetained)
		case retained(rs) && rs.DeliveryFault:
			set(rs, StatusEvicted, ReasonNoDelivery)
		case retained(rs):
			set(rs, StatusEvicted, ReasonDown)
		}
	}
}

// setDrains: an evicted relay that gets no new connections (weight 0, or
// the backup hub carries) has its existing connections cleared, unless
// the operator keeps them.
func setDrains(c Config, st *State) {
	for _, r := range c.Relays {
		rs := st.Relays[r.ID]
		rs.Drain = rs.Status == StatusEvicted && (rs.Weight == 0 || st.Upstream == UpstreamBackup) && !c.Settings.KeepConnectionsOnEvict
	}
}

// Normalize turns raw weights into integers summing to Buckets (largest
// remainder, ties to the lower index). All zero stays all zero.
func Normalize(raw []int) []int {
	out := make([]int, len(raw))
	total := 0
	for _, w := range raw {
		if w > 0 {
			total += w
		}
	}
	if total == 0 {
		return out
	}
	type rem struct {
		i int
		r int
	}
	var rems []rem
	sum := 0
	for i, w := range raw {
		if w <= 0 {
			continue
		}
		out[i] = w * Buckets / total
		sum += out[i]
		rems = append(rems, rem{i, w * Buckets % total})
	}
	sort.SliceStable(rems, func(a, b int) bool { return rems[a].r > rems[b].r })
	for k := 0; sum < Buckets; k++ {
		out[rems[k%len(rems)].i]++
		sum++
	}
	return out
}

// carry decides the carrying hub (main path or backup hub).
func carry(c Config, st *State, now int64) {
	s := c.Settings
	elapsed := func(since int64, sec int) bool { return since > 0 && now-since >= int64(sec) }
	dwellOK := st.LastSwitch == 0 || now-st.LastSwitch >= int64(s.MinDwellSec)
	// The main path's state is the main group's (every relay without
	// groups): the backup group never counts toward it.
	mainRelays := c.groupOf(UpstreamMain).Relays
	nIn, reachable, good := 0, 0, false
	for _, r := range mainRelays {
		rs := st.Relays[r.ID]
		if inSet(rs.Status) {
			nIn++
		}
		if rs.Status == StatusDisabled {
			continue
		}
		if !fullyDown(rs) {
			reachable++
		}
		if rs.Grade == GradeGood {
			good = true
		}
	}
	if good {
		if st.MainGoodSince == 0 {
			st.MainGoodSince = now
		}
	} else {
		st.MainGoodSince = 0
	}
	if reachable > 0 {
		st.MainReachablePasses++
	} else {
		st.MainReachablePasses = 0
	}
	if nIn == 0 {
		if st.AllEvictedSince == 0 {
			st.AllEvictedSince = now
		}
	} else {
		st.AllEvictedSince = 0
	}
	allDown := true
	for _, r := range mainRelays {
		if rs := st.Relays[r.ID]; rs.Status != StatusDisabled && !fullyDown(rs) {
			allDown = false
		}
	}
	if allDown {
		if st.AllDownSince == 0 {
			st.AllDownSince = now
		}
	} else {
		st.AllDownSince = 0
	}
	switchTo := func(up, why string) {
		st.Upstream, st.UpstreamSince, st.LastSwitch, st.SwitchReason = up, now, now, why
	}
	st.BackupDrain = false
	if c.Backup == nil && !c.Grouped() {
		return
	}
	// The backup is usable while it answers (the backup group: while some
	// backup-group relay answers on some leg). It is taken only when every
	// main relay is completely unreachable: a better backup score alone
	// never switches (poor relays keep the best of them, see retain).
	var backupUsable, backupGrade0Down bool
	var backupDownSince int64
	if c.Grouped() {
		up := false
		for _, r := range c.groupOf(UpstreamBackup).Relays {
			if rs := st.Relays[r.ID]; rs.Status != StatusDisabled && !fullyDown(rs) {
				up = true
			}
		}
		if up {
			st.BackupGroupDownSince = 0
		} else if st.BackupGroupDownSince == 0 {
			st.BackupGroupDownSince = now
		}
		backupUsable, backupGrade0Down, backupDownSince = up, !up, st.BackupGroupDownSince
	} else {
		b := st.Backup
		backupUsable = b.Grade != GradeDown && b.Grade != GradeNone
		backupGrade0Down, backupDownSince = b.Grade == GradeDown, b.DownSince
	}
	switch st.Upstream {
	case UpstreamMain:
		if !allDown {
			// Some relay still answers (in the set, or retained). Connections
			// still on the backup hub from an earlier takeover are cleared
			// once it stops answering.
			st.BackupDrain = !c.Grouped() && elapsed(backupDownSince, s.DownAfterSec) && !s.KeepConnectionsOnEvict
			return
		}
		// Every relay is completely unreachable: this pass (fast path), or
		// confirmed for backup_after_sec.
		mainDown := reachable == 0 && nIn == 0
		if !mainDown && !elapsed(st.AllDownSince, s.BackupAfterSec) {
			return
		}
		switch {
		case !backupUsable && mainDown:
			st.Alert = AlertNothingReachable
		case !backupUsable:
			st.Alert = AlertBackupUnusable
		case mainDown || dwellOK:
			switchTo(UpstreamBackup, SwitchAllDown)
			st.Alert = AlertOnBackup
		}
	case UpstreamBackup:
		st.Alert = AlertOnBackup
		backupDown := elapsed(backupDownSince, s.DownAfterSec)
		// Return as soon as some enabled relay has answered (any leg) for
		// ReturnReachablePasses consecutive passes and min_dwell_sec passed:
		// its quality does not matter, the main path's rules (retain the
		// best reachable relay) decide the sharing. This also takes back an
		// older state that went to the backup through a score advantage.
		switch {
		case reachable > 0 && st.MainReachablePasses >= ReturnReachablePasses && dwellOK:
			switchTo(UpstreamMain, SwitchRelayReachable)
			st.Alert = AlertNone
		case reachable > 0 && backupDown:
			switchTo(UpstreamMain, SwitchBackupDown)
			st.Alert = AlertNone
		case reachable > 0:
			st.Alert = AlertOnBackupReturning
		case reachable == 0 && backupGrade0Down:
			st.Alert = AlertNothingReachable
		}
		if st.Upstream == UpstreamMain {
			// Back on the main path: if no relay is in the set yet, the
			// comparatively best reachable one carries (weigh ran before).
			weigh(c, st, now)
		}
	}
	if st.Upstream == UpstreamBackup {
		if c.Grouped() {
			// The backup group shares like the main group: its weights, its
			// designated relay (weigh runs on the carrying group). The
			// carrying hub's alert stands.
			alert := st.Alert
			weigh(c, st, now)
			st.Alert = alert
		} else {
			st.Designated = UpstreamBackup
		}
	}
	setDrains(c, st)
}

// probeAllowed: probes on, the interval since the last one passed and the
// day's budget has room for one more.
func probeAllowed(ps *PathState, now int64, s model.PathQuality, _ bool) bool {
	if s.ProbeOff {
		return false
	}
	if ps.ProbeAt > 0 && now-ps.ProbeAt < int64(s.ProbeMinIntervalSec) {
		return false
	}
	return ps.ProbeBytesToday+ProbeCostEstimate(s) <= int64(s.ProbeDailyBudgetMB)*1024*1024
}

// ProbeCostEstimate is the billed bytes of one probe (both directions,
// headers and WireGuard overhead), an estimate shown by the panel.
func ProbeCostEstimate(s model.PathQuality) int64 {
	n := int64(probePackets(s))
	return 2 * n * int64(probePacketBytes+28+60)
}

// probePacketBytes is the ICMP payload of a probe packet.
const probePacketBytes = 1200

func probePackets(s model.PathQuality) int {
	n := s.ProbeBytes / probePacketBytes
	if n < 10 {
		n = 10
	}
	return n
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
