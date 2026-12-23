package pathquality

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

const lastFull = int64(1_700_000_000)

func downloadLog(c Config) *SpeedLog {
	l := &SpeedLog{Version: 1, Started: lastFull - 86400, LastRun: lastFull, Relays: map[string]*SpeedRelayLog{}}
	rl := l.relay("access")
	for i := 7; i >= 0; i-- {
		x := SpeedSample{At: lastFull - int64(i)*1800, Leg: "m02", OK: true, Kbps: 200000, Bytes: 20 << 20, ElapsedMS: 839}
		rl.Samples = append(rl.Samples, FoldSample(&rl.Verdict, rl.Samples, x, c.Settings, 200000))
	}
	rl.LastAttempt, rl.LastConfig = lastFull, c.Hash()
	l.relay("access2").LastAttempt = lastFull + 900
	l.LastRun = lastFull + 900
	return l
}

func downloadPass(l *SpeedLog, now, i int64) Measurement {
	n := uint64(i + 1)
	v := l.Relays["access"].Verdict
	return Measurement{Now: now, QoS: map[string]QoSEntry{"access": {ID: "access", State: v.State, Since: v.Since, LastAt: v.LastAt, LastKbps: v.LastKbps, BaselineKbps: v.BaselineKbps, BaselineSrc: v.BaselineSrc}},
		Relays: map[string]PathSample{
			"access": {TCPIn: n * 100000, TCPOut: n * 50000, TCPInBytes: n * 120000000, TCPInBytesOK: true, Legs: []LegSample{
				{Iface: "m02", Sent: 5, Recv: 5, RTTus: 30000, RxBytes: n * 120001000},
				{Iface: "m02w", Sent: 5, Recv: 5, RTTus: 40000, RxBytes: n * 1000},
			}},
			"access2": {Legs: []LegSample{{Iface: "m03", Sent: 5, Recv: 5, RTTus: 35000}}},
		}}
}

func downloadState(c Config, l *SpeedLog, now int64) *State {
	var st *State
	for i := int64(0); i <= 3; i++ {
		st, _ = Step(c, st, downloadPass(l, now-(3-i)*PassInterval, i))
	}
	return st
}

func TestDownloadDefersOnlyWhileProven(t *testing.T) {
	c := speedConfig(t, nil)
	l := downloadLog(c)
	now := lastFull + 1800
	st := downloadState(c, l, now)
	if DueRelay(c, l, now) != "access" || DueSpeedTest(c, l, st, now) != "" {
		t.Fatalf("expected a deferral: %+v", st.Relays["access"])
	}
	before, _ := json.Marshal(l)
	if id, ran := SpeedRun(context.Background(), c, l, now, SpeedTester{State: st}, nil, nil); ran || id != "" {
		t.Fatal("deferral counted as a test")
	}
	if after, _ := json.Marshal(l); !bytes.Equal(before, after) {
		t.Fatal("skip mutated log or QoS")
	}
	if DueSpeedTest(c, l, st, now+10) != "" || DueSpeedTest(c, l, st, now+11) != "access" {
		t.Fatal("stale proof")
	}
	// A due peer must not wait for a healthy relay or consume its evidence.
	l.Relays["access2"].LastAttempt = lastFull
	if id := DueSpeedTest(c, l, st, now); id != "access2" {
		t.Fatal(id)
	}
	// Steady full load: three 20 MiB transfers saved, then a forced test.
	for _, age := range []int64{1800, 3600, 5400, 7199, 7200} {
		now = lastFull + age
		l.Relays["access2"].LastAttempt = now
		st = downloadState(c, l, now)
		if got := DueSpeedTest(c, l, st, now); (got == "access") != (age == 7200) {
			t.Fatalf("age %d: %s", age, got)
		}
	}
}

func TestDownloadRequiresEveryWindow(t *testing.T) {
	c := speedConfig(t, nil)
	l := downloadLog(c)
	now := lastFull + 1800
	for name, breakWindow := range map[string]func(*PathSample){
		"missing bytes":   func(p *PathSample) { p.TCPInBytesOK = false },
		"missing packets": func(p *PathSample) { p.DeliveryUnavailable = true },
		"idle":            func(p *PathSample) { p.TCPInBytes -= 120000000 },
		"RX alone":        func(p *PathSample) { p.TCPInBytes -= 119000000; p.TCPIn -= 99000 },
		"reset":           func(p *PathSample) { p.TCPInBytes = 1 },
		"reset packets":   func(p *PathSample) { p.TCPIn = 1 },
		"no ACKs":         func(p *PathSample) { p.TCPOut -= 50000 },
		"tiny packets":    func(p *PathSample) { p.TCPIn += 2000000 },
		"probe":           func(p *PathSample) { p.Probe = &ProbeResult{Sent: 5, Recv: 5} },
		"other leg":       func(p *PathSample) { p.Legs[1].RxBytes += 120000000 },
		"missing leg":     func(p *PathSample) { p.Legs = p.Legs[:1] },
		"leg reset":       func(p *PathSample) { p.Legs[0].RxBytes = 1 },
		"wrong device":    func(p *PathSample) { p.Legs[0].Iface = "m03" },
		"loss":            func(p *PathSample) { p.Legs[0].Recv-- },
		"inflated RTT":    func(p *PathSample) { p.Legs[0].RTTus = 120000 },
		"slow":            func(p *PathSample) { p.TCPInBytes -= 40000000 },
		"implausible":     func(p *PathSample) { p.TCPInBytes = 1 << 63 },
	} {
		t.Run(name, func(t *testing.T) {
			st := downloadState(c, l, now)
			m := downloadPass(l, now+5, 4)
			p := m.Relays["access"]
			breakWindow(&p)
			m.Relays["access"] = p
			st, _ = Step(c, st, m)
			if id := DueSpeedTest(c, l, st, m.Now); id != "access" {
				t.Fatalf("deferred on %s", name)
			}
		})
	}
	for _, gap := range []int64{-1, 0, 1, 4, 11, 60} {
		st := downloadState(c, l, now)
		st, _ = Step(c, st, downloadPass(l, now+gap, 4))
		if d := st.Relays["access"].Download; d != nil && d.Streak != 0 {
			t.Fatalf("gap %d", gap)
		}
	}
}

func TestDownloadWindowThresholds(t *testing.T) {
	c := speedConfig(t, nil)
	prev := downloadEvidence{At: 100, Base: 200000, Leg: "m02"}
	d := downloadEvidence{At: 105, Base: 200000, Leg: "m02", In: 80000, Out: 20000, RX: 120000000}
	// At 120 Mbit/s, allow six seconds and 120 bytes of headers per packet.
	d.Bytes = 120000*125*6 + d.In*120
	if !d.fastInterval(c, &prev) {
		t.Fatal("rejected sufficient download")
	}
	d.Bytes--
	if d.fastInterval(c, &prev) {
		t.Fatal("rounded up insufficient download")
	}
	d.Bytes++
	c.Settings.QoSRecoverPct = 60
	if d.fastInterval(c, &prev) {
		t.Fatal("custom recovery threshold ignored")
	}
	// At low baselines the absolute volume guard dominates.
	prev.Base, d.Base, d.In = 1000, 1000, 6000
	d.Bytes = (20<<20)/3 + d.In*120
	if d.fastInterval(c, &prev) {
		t.Fatal("less than a full test")
	}
	d.Bytes++
	if !d.fastInterval(c, &prev) {
		t.Fatal("full test volume rejected")
	}
}

func TestDownloadDay(t *testing.T) {
	c := speedConfig(t, nil)
	c.Relays = c.Relays[:1]
	for _, tc := range []struct {
		name  string
		proof bool
		want  int
	}{{"idle", false, 48}, {"busy", true, 12}} {
		t.Run(tc.name, func(t *testing.T) {
			l := downloadLog(c)
			l.LastRun = lastFull
			rl := l.Relays["access"]
			var st *State
			runs := 0
			for sec := int64(5); sec <= 86400; sec += 5 {
				now := lastFull + sec
				m := downloadPass(l, now, sec/5)
				if !tc.proof {
					p := m.Relays["access"]
					p.TCPIn, p.TCPOut, p.TCPInBytes = 0, 0, 0
					m.Relays["access"] = p
				}
				st, _ = Step(c, st, m)
				if sec%60 != 0 || DueSpeedTest(c, l, st, now) == "" {
					continue
				}
				x := rl.Samples[len(rl.Samples)-1]
				x.At = now
				rl.Samples = append(rl.Samples, FoldSample(&rl.Verdict, rl.Samples, x, c.Settings, 200000))
				rl.LastAttempt, l.LastRun = now, now
				runs++
			}
			if runs != tc.want || rl.Verdict.BaselineKbps != 200000 {
				t.Fatalf("runs %d: %+v", runs, rl.Verdict)
			}
			t.Logf("one simulated day: %d full tests, %d MiB", runs, runs*c.Settings.SpeedTestMB)
		})
	}
}

func TestDownloadCannotMaskRisk(t *testing.T) {
	c := speedConfig(t, nil)
	now := lastFull + 1800
	for name, change := range map[string]func(*SpeedRelayLog, *RelayState){
		"old log":           func(l *SpeedRelayLog, r *RelayState) { l.LastConfig = "" },
		"first low":         func(l *SpeedRelayLog, r *RelayState) { l.Verdict.LowStreak = 1 },
		"throttled":         func(l *SpeedRelayLog, r *RelayState) { l.Verdict.State = QoSThrottled },
		"just recovered":    func(l *SpeedRelayLog, r *RelayState) { l.Verdict.Since = lastFull },
		"recover threshold": func(l *SpeedRelayLog, r *RelayState) { l.Samples[6].Kbps = 100000 },
		"failure":           func(l *SpeedRelayLog, r *RelayState) { l.Samples[7].OK = false },
		"short":             func(l *SpeedRelayLog, r *RelayState) { l.Samples[7].Bytes = 1 << 20 },
		"warmup":            func(l *SpeedRelayLog, r *RelayState) { l.Samples = l.Samples[3:] },
		"higher P90":        func(l *SpeedRelayLog, r *RelayState) { l.Samples[3].Kbps = 250000 },
		"previous leg":      func(l *SpeedRelayLog, r *RelayState) { l.Samples[6].Leg = "m02w" },
		"changed leg":       func(l *SpeedRelayLog, r *RelayState) { r.Leg = "m02w" },
		"outer retry":       func(l *SpeedRelayLog, r *RelayState) { r.OuterProbing = true },
		"drain":             func(l *SpeedRelayLog, r *RelayState) { r.Drain = true },
		"evicted":           func(l *SpeedRelayLog, r *RelayState) { r.Status = StatusEvicted },
		"ramp":              func(l *SpeedRelayLog, r *RelayState) { r.Status = StatusRecovering },
		"delivery":          func(l *SpeedRelayLog, r *RelayState) { r.DeliveryFault = true },
		"trial":             func(l *SpeedRelayLog, r *RelayState) { r.DeliveryTrial = true },
		"no proof":          func(l *SpeedRelayLog, r *RelayState) { r.Download = nil },
		"two windows":       func(l *SpeedRelayLog, r *RelayState) { r.Download.Streak = 2 },
		"future":            func(l *SpeedRelayLog, r *RelayState) { r.Download.At++; r.MeasuredAt++ },
	} {
		t.Run(name, func(t *testing.T) {
			l := downloadLog(c)
			st := downloadState(c, l, now)
			change(l.Relays["access"], st.Relays["access"])
			if id := DueSpeedTest(c, l, st, now); id != "access" {
				t.Fatal("skipped risky test")
			}
		})
	}
}

func TestDownloadCommandReloadAndWeights(t *testing.T) {
	c := speedConfig(t, nil)
	l := downloadLog(c)
	now := lastFull + 1800
	var st, control *State
	var a, b Decision
	for i := int64(0); i <= 3; i++ {
		m := downloadPass(l, now-(3-i)*5, i)
		st, a = Step(c, st, m)
		p := m.Relays["access"]
		p.TCPInBytesOK = false
		m.Relays["access"] = p
		control, b = Step(c, control, m)
		if !reflect.DeepEqual(a, b) {
			t.Fatal("weights changed")
		}
	}
	dir := t.TempDir()
	write := func(name string, x any) string {
		path := filepath.Join(dir, name)
		data, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	logPath := write("log", l)
	qos := filepath.Join(dir, "qos")
	args := []string{"--config", write("cfg", c), "--state", write("state", st), "--log", logPath, "--qos", qos, "--lock", filepath.Join(dir, "lock"), "--now", strconv.FormatInt(now, 10)}
	var out, errs bytes.Buffer
	if code := RunSpeedTest(args, &out, &errs); code != 0 || out.String() != "access deferred: sustained business download\n" {
		t.Fatalf("%d %s %s", code, out.String(), errs.String())
	}
	if _, err := os.Stat(qos); !os.IsNotExist(err) || !reflect.DeepEqual(l, LoadSpeedLog(logPath)) {
		t.Fatal("skip published or modified measurements")
	}
}

type downloadRunner string

func (r downloadRunner) Run(_ context.Context, prog string, _ ...string) (string, error) {
	switch prog {
	case "nft":
		return string(r), nil
	case "ping":
		return "5 packets transmitted, 5 received\nrtt min/avg/max/mdev = 20/21/22/1 ms", nil
	case "wg":
		return "", nil
	default:
		panic(prog)
	}
}

func TestDownloadFromMarkedCounters(t *testing.T) {
	c := speedConfig(t, nil)
	l := downloadLog(c)
	root := t.TempDir()
	put := func(path, body string) {
		t.Helper()
		if err := writeAtomic(filepath.Join(root, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(QoSPath, FormatQoS(c, l.Verdicts()))
	var st *State
	for i := int64(1); i <= 5; i++ {
		now := lastFull + 1800 + (i-4)*6
		put("/sys/class/net/m02/statistics/rx_bytes", strconv.FormatInt(i*139000000, 10))
		put("/sys/class/net/m02w/statistics/rx_bytes", strconv.FormatInt(i*1550, 10))
		// Moving the same download to another relay invalidates evidence,
		// even when the original leg keeps receiving at the same rate.
		relay := 1
		if i == 5 {
			relay = 2
		}
		nft := fmt.Sprintf(`{"nftables":[
		  {"counter":{"table":"meridian","name":"share_r%d_tcp_in","packets":%d,"bytes":%d}},
		  {"counter":{"table":"meridian","name":"share_r%d_tcp_out","packets":%d}}]}`,
			relay, i*110000, i*138000000, relay, i*33000)
		ms := Measurer{Run: downloadRunner(nft), SysRoot: root}
		m := ms.Measure(context.Background(), c, st, now)
		st, _ = Step(c, st, m)
		if i >= 4 && (DueSpeedTest(c, l, st, now) == "") != (i == 4) {
			t.Fatalf("step %d: %+v", i, st.Relays["access"])
		}
	}
}

func TestDownloadLowRetryAndRecovery(t *testing.T) {
	c := speedConfig(t, nil)
	l := downloadLog(c)
	rl := l.Relays["access"]
	for i, tc := range []struct {
		kbps     int
		state    string
		streak   int
		wantTest bool
	}{{49000, QoSOK, 1, true}, {0, QoSOK, 1, true}, {49000, QoSThrottled, 2, true},
		{100000, QoSOK, 0, true}, {200000, QoSOK, 0, true}, {200000, QoSOK, 0, false}} {
		at := rl.LastAttempt + 1800
		x := SpeedSample{At: at, Leg: "m02", OK: tc.kbps > 0, Kbps: tc.kbps, Bytes: 20 << 20, ElapsedMS: 839}
		wait := int64(1800)
		if !x.OK {
			x.Reason = SpeedFailShort
			wait = 450
		} // retry at 300, subject to global gap
		rl.Samples = append(rl.Samples, FoldSample(&rl.Verdict, rl.Samples, x, c.Settings, 200000))
		rl.LastAttempt, l.LastRun = at, at
		l.Relays["access2"].LastAttempt = at + 1
		now := at + wait
		st := downloadState(c, l, now)
		if rl.Verdict.State != tc.state || rl.Verdict.LowStreak != tc.streak ||
			DueSpeedTest(c, l, st, now-1) != "" || (DueSpeedTest(c, l, st, now) == "access") != tc.wantTest {
			t.Fatalf("step %d: %+v", i, rl.Verdict)
		}
	}
}

func BenchmarkDownloadSchedule(b *testing.B) {
	c := Config{hash: "bench", Interval: PassInterval, SpeedPort: SpeedPort, Settings: defSettings(), Relays: []RelayConfig{
		{ID: "access", Legs: []Leg{{Iface: "m02"}, {Iface: "m02w"}}},
		{ID: "access2", Legs: []Leg{{Iface: "m03"}}},
	}}
	l := downloadLog(c)
	now := lastFull + 1800
	st := downloadState(c, l, now)
	if DueSpeedTest(c, l, st, now) != "" {
		b.Fatal("expected deferral")
	}
	for _, tc := range []struct {
		name string
		st   *State
	}{{"original", nil}, {"sustained", st}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				DueSpeedTest(c, l, tc.st, now)
			}
		})
	}
}
