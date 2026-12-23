package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/store"
)

// GET /api/traffic: the gateway's cumulative forwarded-throughput counters
// (domestic / foreign, up / down; compile.writeTrafficCounters), read
// through the host agent's fixed /v1/traffic. The panel does not compute
// rates: a client polls, and rate = Δbytes / Δread_at between two samples
// whose reset is false. reset is true when any directional counter went backwards or its
// nft handle changed since the previous read the panel served (an apply
// replaces table inet meridian and zeroes the counters); such a sample is a
// new baseline, not a rate.
//
//	{"available": true, "read_at": "2026-11-17T01:02:03.123Z", "reset": false,
//	 "counters": {"up_domestic": {"bytes": 1, "packets": 1}, ...},
//	 "missing": ["down_foreign"], "code": "", "message": "",
//	 "connections": {"available": true, "read_at": "...", "scope": "lan_and_remote_access",
//	                 "split": true, "domestic": 12, "foreign": 30, "redirected": 4, "total": 46}}
//
// connections: active conntrack entries of LAN and remote-access devices
// through the gateway (hostexec/traffic_conns.go). total = domestic +
// foreign + redirected; redirected are sniff-forwarded TCP connections whose
// side conntrack does not record. On a failed read available is false and the
// counts are null (never 0) with code "read_failed"; it is independent of the
// counters' availability.

// TrafficRuntime is the host agent's counter read (hostexec.Client in main).
type TrafficRuntime interface {
	TrafficStatus(ctx context.Context) (hostexec.TrafficStatus, error)
}

type splitTrafficRuntime interface {
	TrafficCounters(context.Context) (hostexec.TrafficStatus, error)
	TrafficConnections(context.Context) (*hostexec.ConnCounts, error)
}

type trafficSample struct {
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
}

type trafficView struct {
	// Transport failures invalidate a concurrent scan. An agent that
	// answered with an nft error can still supply connection counts.
	requestFailed bool
	Windows       map[string]trafficWindow `json:"windows,omitempty"`
	Available     bool                     `json:"available"`
	ReadAt        string                   `json:"read_at,omitempty"`
	Reset         bool                     `json:"reset"`
	Epoch         uint64                   `json:"counter_epoch,omitempty"`
	Counters      map[string]trafficSample `json:"counters"`
	Missing       []string                 `json:"missing,omitempty"`
	Code          string                   `json:"code,omitempty"`
	Message       string                   `json:"message,omitempty"`
	// Connections is null when the agent is unreachable or too old to read them.
	Connections *connView            `json:"connections"`
	UsageSince  map[string]time.Time `json:"usage_since,omitempty"`
	Usage       map[string]uint64    `json:"usage_bytes,omitempty"`
}

type connView struct {
	Available  bool   `json:"available"`
	ReadAt     string `json:"read_at,omitempty"`
	Scope      string `json:"scope"`
	Split      bool   `json:"split"`
	Domestic   *int   `json:"domestic"`
	Foreign    *int   `json:"foreign"`
	Redirected *int   `json:"redirected"`
	Total      *int   `json:"total"`
	Code       string `json:"code,omitempty"`
	Message    string `json:"message,omitempty"`
}

func connectionsView(c *hostexec.ConnCounts) *connView {
	if c == nil {
		return nil
	}
	v := &connView{ReadAt: c.ReadAt, Scope: "lan_and_remote_access"}
	if c.Error != "" || c.Total == nil {
		v.Code, v.Message = "read_failed", c.Error
		return v
	}
	v.Available, v.Total, v.Redirected = true, c.Total, c.Redirected
	if c.Domestic != nil && c.Foreign != nil {
		v.Split, v.Domestic, v.Foreign = true, c.Domestic, c.Foreign
	}
	return v
}

const (
	trafficUsageKey    = store.TrafficUsageKey
	trafficConnRefresh = 5 * time.Second
)

type trafficUsageCounter struct {
	Total     uint64
	Sample    hostexec.TrafficCounter
	BootID    string
	StartedAt time.Time
}

type trafficLast struct {
	mu      sync.Mutex
	seen    map[string]hostexec.TrafficCounter
	bootID  string
	epoch   uint64
	rateAt  int64
	history trafficHistory
	// Serving snapshots must not wait on SQLite or sample computation.
	snapshotMu     sync.Mutex
	done           chan struct{}
	latest         trafficView
	sampleCtx      context.Context
	conn           *connView
	connAt         time.Time
	connCancel     context.CancelFunc
	connGeneration uint64
	usage          map[string]trafficUsageCounter
	savedAt        time.Time
	dirty          bool
}

// StartTrafficSampler shares a single host probe among all dashboard tabs and
// collects usage even when the dashboard is closed.
func (s *Server) StartTrafficSampler(ctx context.Context) <-chan struct{} {
	t := &s.traffic
	t.snapshotMu.Lock()
	defer t.snapshotMu.Unlock()
	if t.done != nil {
		return t.done
	}
	if s.Traffic == nil {
		done := make(chan struct{})
		close(done)
		return done
	}
	t.done = make(chan struct{})
	t.sampleCtx = ctx
	t.latest = trafficView{Counters: map[string]trafficSample{}}
	go s.sampleTraffic(ctx)
	return t.done
}

func (s *Server) sampleTraffic(ctx context.Context) {
	defer close(s.traffic.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	read := s.Traffic.TrafficStatus
	if split, ok := s.Traffic.(splitTrafficRuntime); ok {
		read = split.TrafficCounters
	}
	for ctx.Err() == nil {
		v := s.readTrafficWith(ctx, read)
		s.traffic.publishTraffic(v)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	s.traffic.mu.Lock()
	s.saveTrafficUsage(time.Now(), true)
	s.traffic.mu.Unlock()
}

func (t *trafficLast) publishTraffic(v trafficView) {
	t.snapshotMu.Lock()
	defer t.snapshotMu.Unlock()
	if v.requestFailed && !t.latest.requestFailed {
		t.conn, t.connAt = nil, time.Time{}
		t.connGeneration++
		if t.connCancel != nil {
			t.connCancel()
			t.connCancel = nil
		}
	}
	t.latest = v
}

func (s *Server) loadTrafficUsage() error {
	if s.traffic.usage != nil {
		return nil
	}
	var usage map[string]trafficUsageCounter
	if s.Store != nil {
		raw, ok, err := s.Store.Get(trafficUsageKey)
		if err != nil {
			return err
		}
		if ok {
			if err := json.Unmarshal([]byte(raw), &usage); err != nil {
				return err
			}
		}
		minutes, live, err := s.Store.TrafficHistory()
		if err != nil {
			return err
		}
		s.traffic.history = trafficHistory{minutes: minutes, live: live, clean: len(minutes)}
	}
	if usage == nil {
		usage = make(map[string]trafficUsageCounter)
	}
	s.traffic.usage = usage
	return nil
}

func (s *Server) saveTrafficUsage(now time.Time, checkpoint bool) {
	if s.Store == nil || !s.traffic.dirty || (!checkpoint && now.Sub(s.traffic.savedAt) < 30*time.Second) {
		return
	}
	s.traffic.savedAt = now
	raw, err := json.Marshal(s.traffic.usage)
	if err == nil {
		h := &s.traffic.history
		err = s.Store.SaveTraffic(string(raw), h.minutes, h.live, h.clean)
	}
	if err != nil {
		log.Printf("save traffic usage: %v", err)
		return
	}
	s.traffic.history.clean = len(s.traffic.history.minutes)
	s.traffic.dirty = false
}

func (s *Server) trafficUsageView() map[string]uint64 {
	usage := map[string]uint64{}
	for _, region := range []string{"domestic", "foreign"} {
		up, hasUp := s.traffic.usage["traffic_up_"+region]
		down, hasDown := s.traffic.usage["traffic_down_"+region]
		if hasUp && hasDown {
			usage[region] = up.Total + down.Total
		}
	}
	return usage
}

func (s *Server) populateTrafficUsage(v *trafficView) {
	v.Usage = s.trafficUsageView()
	for region := range v.Usage {
		var since time.Time
		for _, direction := range []string{"up", "down"} {
			counter, ok := s.traffic.usage["traffic_"+direction+"_"+region]
			if !ok {
				continue
			}
			if counter.StartedAt.IsZero() {
				since = time.Time{}
				break
			}
			if since.IsZero() || counter.StartedAt.Before(since) {
				since = counter.StartedAt
			}
		}
		if !since.IsZero() {
			if v.UsageSince == nil {
				v.UsageSince = make(map[string]time.Time)
			}
			v.UsageSince[region] = since
		}
	}
}

// trafficKey drops the "traffic_" prefix of the nft counter name.
func trafficKey(name string) string {
	const p = "traffic_"
	if len(name) > len(p) && name[:len(p)] == p {
		return name[len(p):]
	}
	return name
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	t := &s.traffic
	t.snapshotMu.Lock()
	sampling, v := t.done != nil, t.latest
	if split, ok := s.Traffic.(splitTrafficRuntime); sampling && ok && v.Connections == nil && !v.requestFailed {
		age := time.Since(t.connAt)
		if age < 2*trafficConnRefresh {
			v.Connections = t.conn
		}
		if age >= trafficConnRefresh && t.connCancel == nil && t.sampleCtx.Err() == nil {
			ctx, cancel := context.WithTimeout(t.sampleCtx, 10*time.Second)
			t.connCancel = cancel
			go t.readTrafficConnections(ctx, cancel, split, t.connGeneration)
		}
	}
	t.snapshotMu.Unlock()
	if !sampling {
		v = s.readTraffic(r.Context())
	}
	writeTraffic(w, r, v)
}

// Only a page poll requests a scan. Keep slow conntrack reads off the byte
// sampler and share one scan and its result across all polling pages.
func (t *trafficLast) readTrafficConnections(ctx context.Context, cancel context.CancelFunc, split splitTrafficRuntime, generation uint64) {
	defer cancel()
	c, err := split.TrafficConnections(ctx)
	t.snapshotMu.Lock()
	defer t.snapshotMu.Unlock()
	if generation != t.connGeneration {
		return
	}
	t.connCancel, t.connAt = nil, time.Now()
	t.conn = nil
	if err == nil && ctx.Err() == nil {
		t.conn = connectionsView(c)
	}
}

func (s *Server) readTraffic(ctx context.Context) trafficView {
	if s.Traffic == nil {
		return trafficView{Counters: map[string]trafficSample{}, Code: "agent_unavailable", Message: "没有配置 host agent，读不到流量计数"}
	}
	return s.readTrafficWith(ctx, s.Traffic.TrafficStatus)
}

func (s *Server) readTrafficWith(ctx context.Context, read func(context.Context) (hostexec.TrafficStatus, error)) trafficView {
	v := trafficView{Counters: map[string]trafficSample{}}
	ctx, cancel := context.WithTimeout(ctx, statusAgentTimeout)
	defer cancel()
	st, err := read(ctx)
	v.requestFailed = err != nil
	v.ReadAt = st.ReadAt
	if err == nil {
		v.Connections = connectionsView(st.Connections)
	}
	switch {
	case err != nil && errors.Is(err, hostexec.ErrUnavailable):
		v.Code, v.Message = "agent_unavailable", err.Error()
	case err != nil:
		v.Code, v.Message = "read_failed", err.Error()
	case st.Error != "":
		v.Code, v.Message = "read_failed", st.Error
	case st.Counters == nil:
		v.Code, v.Message = "read_failed", "host agent 未返回流量计数器列表"
	}
	s.traffic.mu.Lock()
	defer s.traffic.mu.Unlock()
	checkpoint := false
	if err := s.loadTrafficUsage(); err != nil {
		// Preserve raw speed readings without overwriting unread history.
		log.Printf("load traffic usage: %v", err)
	} else {
		defer func() { s.saveTrafficUsage(time.Now(), v.Reset || checkpoint) }()
	}
	if v.Code != "" {
		s.traffic.history.at = 0
		s.traffic.clearTrafficRate()
		s.populateTrafficUsage(&v)
		return v
	}
	rateAt := trafficTimestamp(st.ReadAt)
	for _, m := range st.Missing {
		if m == "traffic_ipv4" || m == "traffic_ipv6" {
			continue
		}
		v.Missing = append(v.Missing, trafficKey(m))
	}
	if len(st.Counters) == 0 {
		checkpoint = s.traffic.clearMissingTrafficUsage(nil)
		v.Windows = s.traffic.windows(rateAt, nil, false)
		s.traffic.seen = nil
		s.traffic.clearTrafficRate()
		v.Code, v.Message = "not_installed", "网关还没有流量计数器（还没有按当前版本安装）"
		s.populateTrafficUsage(&v)
		return v
	}
	v.Available = true
	bootChanged := st.BootID != "" && s.traffic.bootID != "" && st.BootID != s.traffic.bootID
	v.Reset = bootChanged
	next := make(map[string]hostexec.TrafficCounter, len(st.Counters))
	for _, c := range st.Counters {
		next[c.Name] = c
		v.Counters[trafficKey(c.Name)] = trafficSample{Bytes: c.Bytes, Packets: c.Packets}
		if c.Name == "traffic_ipv4" || c.Name == "traffic_ipv6" {
			continue
		}
		if p, ok := s.traffic.seen[c.Name]; ok && counterReset(p, c) {
			v.Reset = true
		}
		if s.traffic.usage == nil {
			continue
		}
		p, known := s.traffic.usage[c.Name]
		delta := c.Bytes
		if known && p.Sample.Name == "" {
			// An authoritative read saw this counter disappear. A new object
			// can reuse the same handle and already exceed the old value.
			v.Reset = true
		} else if known && !counterReset(p.Sample, c) && (p.BootID == "" || st.BootID == "" || p.BootID == st.BootID) {
			delta -= p.Sample.Bytes
		}
		if !known || p.Sample != c || (st.BootID != "" && p.BootID != st.BootID) {
			bootID := p.BootID
			if st.BootID != "" {
				bootID = st.BootID
			}
			if !known {
				p.StartedAt, _ = time.Parse(time.RFC3339Nano, st.ReadAt)
				if p.StartedAt.IsZero() {
					p.StartedAt = time.Now()
				}
			}
			s.traffic.usage[c.Name] = trafficUsageCounter{Total: p.Total + delta, Sample: c, BootID: bootID, StartedAt: p.StartedAt}
			s.traffic.dirty = true
		}
	}
	checkpoint = s.traffic.clearMissingTrafficUsage(next)
	if s.traffic.usage != nil {
		v.Windows = s.traffic.windows(rateAt, next, bootChanged)
	}
	s.traffic.seen = next
	prevRateAt := s.traffic.rateAt
	if v.Reset || (prevRateAt > 0 && (rateAt <= prevRateAt || rateAt-prevRateAt > int64(trafficMaxGap))) {
		s.traffic.epoch++
	}
	s.traffic.rateAt = rateAt
	v.Epoch = s.traffic.epoch
	if st.BootID != "" {
		s.traffic.bootID = st.BootID
	}
	s.populateTrafficUsage(&v)
	return v
}

func (t *trafficLast) clearMissingTrafficUsage(next map[string]hostexec.TrafficCounter) bool {
	changed := false
	for name, usage := range t.usage {
		if _, found := next[name]; found || usage.Sample.Name == "" {
			continue
		}
		// Keep the lifetime total and its start date. An empty sample records
		// the missing baseline in the existing checkpoint format.
		usage.Sample = hostexec.TrafficCounter{}
		t.usage[name] = usage
		changed = true
	}
	t.dirty = t.dirty || changed
	return changed
}

func (t *trafficLast) clearTrafficRate() {
	if t.rateAt != 0 {
		t.epoch++
		t.rateAt = 0
	}
}

func counterReset(p, c hostexec.TrafficCounter) bool {
	return p.Handle != c.Handle || c.Bytes < p.Bytes || c.Packets < p.Packets
}
