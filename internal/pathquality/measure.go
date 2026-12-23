package pathquality

import (
	"github.com/radowitz/meridian/internal/nftcounter"

	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Runner runs one fixed program (ping, wg, nft) and returns its output.
type Runner interface {
	Run(ctx context.Context, prog string, args ...string) (string, error)
}

// ExecRunner runs programs from PATH.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, prog string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, prog, args...).CombinedOutput()
	return string(out), err
}

// Measurer gathers one pass: a burst of small echoes on every leg and on
// the backup path (in parallel), the interfaces' byte counters, the
// WireGuard handshakes, the per-relay nft counters, and the throughput
// probes the previous pass asked for.
type Measurer struct {
	Run Runner
	// SysRoot prefixes /sys/class/net (tests).
	SysRoot string
	// Clock is the wall clock used to time probes (tests may fix it).
	Clock func() time.Time
	// QoSPath is the verdict file (default QoSPath).
	QoSPath string
	// Connect opens a TCP connection (nil: net.Dialer; tests replace it).
	Connect func(ctx context.Context, addr string) error
}

var (
	rePingCount = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
	rePingRTT   = regexp.MustCompile(`= [0-9.]+/([0-9.]+)/`)
)

// ParsePing reads ping's -q summary: sent, received and the average RTT.
func ParsePing(out string) (sent, recv int, rttUS int64) {
	m := rePingCount.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, 0
	}
	sent, _ = strconv.Atoi(m[1])
	recv, _ = strconv.Atoi(m[2])
	if r := rePingRTT.FindStringSubmatch(out); r != nil && recv > 0 {
		if v, err := strconv.ParseFloat(r[1], 64); err == nil {
			rttUS = int64(v*1000 + 0.5)
		}
	}
	return sent, recv, rttUS
}

// ParseNFTCounters reads "nft -j list counters table inet meridian":
// name → (packets).
func ParseNFTCounters(out string) map[string]uint64 {
	packets, _ := nftTotals(out)
	return packets
}

func nftTotals(out string) (map[string]uint64, map[string]uint64) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string  `json:"name"`
				Table   string  `json:"table"`
				Packets *uint64 `json:"packets"`
				Bytes   *uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	res, octets := map[string]uint64{}, map[string]uint64{}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return res, octets
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil && o.Counter.Table == "meridian" && o.Counter.Packets != nil {
			res[o.Counter.Name] = *o.Counter.Packets
			if o.Counter.Bytes != nil {
				octets[o.Counter.Name] = *o.Counter.Bytes
			}
		}
	}
	return res, octets
}

// Read all relay counters from the same dump. An absent name or any
// incomplete netlink response drops back to the existing nft JSON reader.
func (ms Measurer) relayCounters(ctx context.Context, c Config) (map[string]uint64, map[string]uint64) {
	if _, real := ms.Run.(ExecRunner); real {
		var names []string
		for _, r := range c.Relays {
			prefix := fmt.Sprintf("share_r%d_", r.Index)
			names = append(names, prefix+"tcp_out", prefix+"tcp_in", prefix+"new")
		}
		if c.Backup != nil {
			names = append(names, "share_bk_new")
		}
		if totals := nftcounter.Read(ctx, names); len(totals) > 0 {
			packets, octets := map[string]uint64{}, map[string]uint64{}
			for _, total := range totals {
				packets[total.Name] = total.Packets
				octets[total.Name] = total.Bytes
			}
			return packets, octets
		}
	}
	out, err := ms.Run.Run(ctx, "nft", "-j", "list", "counters", "table", "inet", "meridian")
	if err != nil {
		return nil, nil
	}
	return nftTotals(out)
}

func (ms Measurer) ping(ctx context.Context, iface, addr string) LegSample {
	if _, real := ms.Run.(ExecRunner); real {
		if v, ok := echoBurst(ctx, iface, addr); ok {
			return v
		}
	}
	ls := LegSample{Iface: iface}
	out, _ := ms.Run.Run(ctx, "ping", "-n", "-q", "-I", iface, "-c", strconv.Itoa(PingCount), "-i", "0.2", "-W", "1", addr)
	ls.Sent, ls.Recv, ls.RTTus = ParsePing(out)
	if ls.Sent == 0 {
		ls.Sent = PingCount
	}
	return ls
}

// probe runs one throughput probe: Settings.ProbeBytes in packets of
// probePacketBytes, paced at Settings.ProbeRateKbps.
func (ms Measurer) probe(ctx context.Context, c Config, iface, addr string) ProbeResult {
	s := c.Settings
	n := probePackets(s)
	interval := float64(probePacketBytes*8) / float64(s.ProbeRateKbps*1000)
	if interval < 0.002 {
		interval = 0.002
	}
	deadline := int(float64(n)*interval) + 3
	start := ms.now()
	out, _ := ms.Run.Run(ctx, "ping", "-n", "-q", "-I", iface, "-c", strconv.Itoa(n), "-i", strconv.FormatFloat(interval, 'f', 3, 64),
		"-s", strconv.Itoa(probePacketBytes), "-W", "1", "-w", strconv.Itoa(deadline), addr)
	elapsed := ms.now().Sub(start).Milliseconds()
	sent, recv, _ := ParsePing(out)
	if sent == 0 {
		sent = n
	}
	return ProbeResult{Sent: sent, Recv: recv, PacketBytes: probePacketBytes, ElapsedMS: elapsed}
}

func (ms Measurer) now() time.Time {
	if ms.Clock != nil {
		return ms.Clock()
	}
	return time.Now()
}

func (ms Measurer) counter(iface, name string) uint64 {
	b, err := os.ReadFile(filepath.Join(ms.SysRoot, "/sys/class/net", iface, "statistics", name))
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v
}

// connect: a TCP connection to addr opens within 2 s (closed at once).
func (ms Measurer) connect(ctx context.Context, addr string) error {
	if ms.Connect != nil {
		return ms.Connect(ctx, addr)
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(cctx, "tcp4", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// outer is the family of iface's (single) peer endpoint: "v6" for a
// bracketed address, "v4" otherwise, "" when there is none.
func (ms Measurer) outer(ctx context.Context, iface string) string {
	out, err := ms.Run.Run(ctx, "wg", "show", iface, "endpoints")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 || f[1] == "(none)" {
			continue
		}
		if strings.HasPrefix(f[1], "[") {
			return "v6"
		}
		return "v4"
	}
	return ""
}

// Read only handshake times (never a dump, which contains private keys).
// Keep the latest peer per device. Missing rows or a failed bulk query fall
// back to the old interface-specific read for just the affected devices.
func (ms Measurer) handshakes(ctx context.Context, legs []LegSample) map[string]int64 {
	latest := make(map[string]int64, len(legs))
	read := func(iface string) {
		out, err := ms.Run.Run(ctx, "wg", "show", iface, "latest-handshakes")
		if err != nil {
			return
		}
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			dev := iface
			if iface == "all" && len(f) == 3 {
				dev, f = f[0], f[1:]
			} else if iface == "all" || len(f) != 2 {
				continue
			}
			v, err := strconv.ParseInt(f[1], 10, 64)
			if old, ok := latest[dev]; err == nil && v >= 0 && (!ok || v > old) {
				latest[dev] = v
			}
		}
	}
	if len(legs) > 1 {
		read("all")
	}
	for _, leg := range legs {
		if _, ok := latest[leg.Iface]; !ok {
			read(leg.Iface)
		}
	}
	return latest
}

// Measure gathers one pass. st (may be nil) says which probes are wanted.
func (ms Measurer) Measure(ctx context.Context, c Config, st *State, now int64) Measurement {
	if ms.Run == nil {
		ms.Run = ExecRunner{}
	}
	m := Measurement{Now: now, Relays: map[string]PathSample{}}
	type job struct {
		relay int // -1: backup
		leg   int
	}
	var jobs []job
	for i, r := range c.Relays {
		for j := range r.Legs {
			jobs = append(jobs, job{i, j})
		}
	}
	if c.Backup != nil {
		jobs = append(jobs, job{-1, 0})
	}
	results := make([]LegSample, len(jobs))
	var wg sync.WaitGroup
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for k, jb := range jobs {
		wg.Add(1)
		go func(k int, jb job) {
			defer wg.Done()
			if jb.relay < 0 {
				results[k] = ms.ping(pctx, c.Backup.Iface, c.Backup.Probe)
			} else {
				r := c.Relays[jb.relay]
				results[k] = ms.ping(pctx, r.Legs[jb.leg].Iface, r.Probe)
			}
		}(k, jb)
	}
	wg.Wait()
	counters, octets := ms.relayCounters(ctx, c)
	handshakes := ms.handshakes(ctx, results)
	fill := func(ls LegSample) LegSample {
		ls.RxBytes, ls.TxBytes = ms.counter(ls.Iface, "rx_bytes"), ms.counter(ls.Iface, "tx_bytes")
		ls.Handshake = handshakes[ls.Iface]
		return ls
	}
	for k, jb := range jobs {
		results[k] = fill(results[k])
		if jb.relay < 0 {
			ps := PathSample{Legs: []LegSample{results[k]}}
			ps.New = counters["share_bk_new"]
			m.Backup = &ps
			continue
		}
		r := c.Relays[jb.relay]
		ps := m.Relays[r.ID]
		ps.Legs = append(ps.Legs, results[k])
		pre := fmt.Sprintf("share_r%d_", r.Index)
		var outOK, inOK bool
		ps.TCPOut, outOK = counters[pre+"tcp_out"]
		ps.TCPIn, inOK = counters[pre+"tcp_in"]
		ps.TCPInBytes, ps.TCPInBytesOK = octets[pre+"tcp_in"]
		ps.DeliveryUnavailable = !outOK || !inOK
		ps.New = counters[pre+"new"]
		m.Relays[r.ID] = ps
	}
	// The dual legs' current outer family (what the kernel has now), and
	// whether the relay's IPv4 accepts a connection (only while the leg is
	// on IPv6: that is when IPv4 coming back matters).
	// The connects run side by side: a relay whose IPv4 drops them
	// silently costs the pass one timeout, not one per relay.
	type v4probe struct {
		id, addr string
		ok       bool
	}
	var v4 []v4probe
	for _, r := range c.Relays {
		if r.Dual == nil {
			continue
		}
		ps := m.Relays[r.ID]
		ps.Outer = ms.outer(ctx, r.Dual.Iface)
		m.Relays[r.ID] = ps
		if ps.Outer == "v6" && r.Dual.V4Probe != "" {
			v4 = append(v4, v4probe{id: r.ID, addr: r.Dual.V4Probe})
		}
	}
	var probes sync.WaitGroup
	for i := range v4 {
		probes.Add(1)
		go func(p *v4probe) {
			defer probes.Done()
			p.ok = ms.connect(ctx, p.addr) == nil
		}(&v4[i])
	}
	probes.Wait()
	for _, p := range v4 {
		ps := m.Relays[p.id]
		ps.V4Reach = p.ok
		m.Relays[p.id] = ps
	}
	// The speed tests' QoS verdict (written by "meridian path-speedtest").
	if c.SpeedPort != 0 && !c.Settings.SpeedTestOff {
		path := ms.QoSPath
		if path == "" {
			path = QoSPath
		}
		if b, err := os.ReadFile(filepath.Join(ms.SysRoot, path)); err == nil {
			if q, err := ParseQoS(c, string(b)); err == nil {
				m.QoS = q
			}
		}
	}
	// Throughput probes, one relay at a time (they would compete for the
	// same access line otherwise), on the leg in use.
	if st != nil {
		for _, r := range c.Relays {
			rs := st.Relays[r.ID]
			if rs == nil || !rs.ProbeWanted || c.Settings.ProbeOff {
				continue
			}
			leg := rs.Leg
			if leg == "" {
				leg = r.Legs[0].Iface
			}
			p := ms.probe(ctx, c, leg, r.Probe)
			ps := m.Relays[r.ID]
			ps.Probe = &p
			m.Relays[r.ID] = ps
		}
	}
	return m
}
