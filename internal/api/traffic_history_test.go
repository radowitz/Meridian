package api

import (
	"context"
	"errors"
	"math/rand"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/store"
)

var trafficStart = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)

func trafficSummary(buckets []store.TrafficBucket, now int64, duration time.Duration, regions, protocols bool) trafficWindow {
	cut := now - int64(duration)
	var region, proto store.TrafficSpan
	for _, b := range buckets {
		if b.End <= cut {
			continue
		}
		if b.Start < cut {
			b.Region = clipTraffic(b.Region, cut, now)
			b.Protocol = clipTraffic(b.Protocol, cut, now)
		}
		mergeTrafficSpan(&region, b.Region)
		mergeTrafficSpan(&proto, b.Protocol)
	}
	return formatTrafficWindow(now, duration, regions, protocols, region, proto)
}

func TestTrafficIndexedWindowsMatchScan(t *testing.T) {
	rng := rand.New(rand.NewSource(297))
	now := trafficStart.UnixNano()
	h := trafficHistory{}
	for i := range 6500 {
		step := 500*time.Millisecond + time.Duration(rng.Intn(900))*time.Millisecond
		// Exercise expiration even in the week index, rollback through a bucket
		// with and without retained detail, and reconstruction from disk.
		switch {
		case i%701 == 700:
			h = trafficHistory{minutes: h.minutes, live: h.live, clean: len(h.minutes)}
		case i%241 == 240:
			step = -time.Duration(rng.Intn(170000)) * time.Millisecond
		case i%431 == 430:
			step = 13 * time.Hour
		}
		next := now + int64(step)
		d := store.TrafficBucket{Start: now, End: next}
		if step > 0 && step <= trafficMaxGap {
			if rng.Intn(4) > 0 {
				d.Region = store.TrafficSpan{Since: now, Until: next, Covered: int64(step), First: rng.Uint64(), Second: rng.Uint64()}
			}
			if rng.Intn(3) > 0 {
				d.Protocol = store.TrafficSpan{Since: now, Until: next, Covered: int64(step), First: rng.Uint64(), Second: rng.Uint64()}
			}
		}
		h.record(next, d)
		now = next
		regions, protocols := i%11 != 0, i%13 != 0
		for _, duration := range []time.Duration{time.Minute, 24 * time.Hour, trafficWeek} {
			buckets, totals := h.minutes, &h.minuteTotals
			if duration == time.Minute {
				buckets, totals = h.live, &h.liveTotals
			}
			got := totals.summary(buckets, now, duration, regions, protocols)
			want := trafficSummary(buckets, now, duration, regions, protocols)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("sample %d duration %s: indexed %+v, scan %+v", i, duration, got, want)
			}
		}
	}
}

func trafficAt(second int) string {
	return trafficStart.Add(time.Duration(second) * time.Second).Format(time.RFC3339Nano)
}

func trafficFixture(second int, step uint64) hostexec.TrafficStatus {
	st := hostexec.TrafficStatus{ReadAt: trafficAt(second), BootID: "one"}
	for i, weight := range []uint64{1, 2, 3, 4, 7, 3} {
		st.Counters = append(st.Counters, hostexec.TrafficCounter{Name: hostexec.TrafficCounterNames[i], Bytes: weight * (1000000 + step), Handle: uint64(i + 1)})
	}
	return st
}

func checkTrafficBytes(t *testing.T, w trafficWindow, regions, protocols uint64) {
	t.Helper()
	if w.Domestic == nil || w.Foreign == nil || *w.Domestic != 4*regions || *w.Foreign != 6*regions ||
		!w.Proto.Available || w.Proto.IPv4 == nil || w.Proto.IPv6 == nil || *w.Proto.IPv4 != 7*protocols || *w.Proto.IPv6 != 3*protocols {
		t.Fatalf("bad window, expected region %d, protocol %d: %+v", regions, protocols, w)
	}
}

func TestTrafficWindowUpgradeAndPartialCoverage(t *testing.T) {
	stub := &stubTraffic{}
	s := &Server{Traffic: stub}
	for i := 0; i <= 62; i++ {
		stub.st = trafficFixture(i, uint64(i))
		if i < 2 {
			stub.st.Counters = stub.st.Counters[:4+i]
			stub.st.Missing = hostexec.TrafficCounterNames[4+i:]
		}
		v := getTrafficView(t, s)
		if v.Reset || !v.Available || len(v.Missing) > 0 || len(v.Windows) != 3 || v.Usage["domestic"] != 4*(1000000+uint64(i)) {
			t.Fatalf("sample %d: %+v", i, v)
		}
		for name, w := range v.Windows {
			if w.Until != trafficAt(i) {
				t.Fatalf("%s end: %+v", name, w)
			}
			if i == 0 && (w.Domestic != nil || w.Foreign != nil || w.Since != "") {
				t.Fatalf("initial sample included: %+v", w)
			}
			if i < 3 {
				code := "not_installed"
				if i == 2 {
					code = "warming_up"
				}
				if w.Proto.Available || w.Proto.IPv4 != nil || w.Proto.IPv6 != nil || w.Proto.Code != code {
					t.Fatalf("sample %d: %+v", i, w)
				}
				continue
			}
			start := 0
			if name == "live" {
				start = max(0, i-60)
			}
			checkTrafficBytes(t, w, uint64(i-start), uint64(i-2))
			if w.Since != trafficAt(start) || w.Proto.Since != trafficAt(2) || w.CoveredSec != int64(i-start) || w.Proto.CoveredSec != int64(i-2) ||
				w.Complete != (name == "live" && i >= 60) || w.Proto.Complete != (name == "live" && i >= 62) {
				t.Fatalf("sample %d %s: %+v", i, name, w)
			}
		}
	}
}

func TestTrafficWindowDiscontinuities(t *testing.T) {
	for _, tt := range []struct {
		name            string
		change          func(*stubTraffic)
		regions, protos uint64
		reset           bool
	}{
		{"reboot", func(stub *stubTraffic) { stub.st.BootID = "two" }, 0, 0, true},
		{"direction handle", func(stub *stubTraffic) { stub.st.Counters[0].Handle++ }, 0, 1, true},
		{"protocol handle", func(stub *stubTraffic) { stub.st.Counters[4].Handle++ }, 1, 0, false},
		{"counter decreased", func(stub *stubTraffic) { stub.st.Counters[5].Bytes = 0 }, 1, 0, false},
		{"missing ipv6", func(stub *stubTraffic) { stub.st.Counters = stub.st.Counters[:5] }, 1, 0, false},
		{"missing direction", func(stub *stubTraffic) { stub.st.Counters = stub.st.Counters[1:] }, 0, 1, false},
		{"read failed", func(stub *stubTraffic) { stub.err = errors.New("offline") }, 0, 0, false},
		{"invalid time", func(stub *stubTraffic) { stub.st.ReadAt = "bad" }, 0, 0, false},
		{"duplicate", func(stub *stubTraffic) { stub.st.ReadAt = trafficAt(0) }, 0, 0, false},
		{"long gap", func(stub *stubTraffic) { stub.st.ReadAt = trafficAt(600) }, 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := &stubTraffic{st: trafficFixture(0, 0)}
			s := &Server{Traffic: stub}
			getTrafficView(t, s)
			stub.st = trafficFixture(1, 1)
			tt.change(stub)
			v := getTrafficView(t, s)
			w := v.Windows["24h"]
			if v.Reset != tt.reset || w.CoveredSec != int64(tt.regions) || w.Proto.CoveredSec != int64(tt.protos) || (w.Domestic != nil) != (tt.regions != 0) || w.Proto.Available != (tt.protos != 0) {
				t.Fatalf("%+v", v)
			}
			if tt.name == "read failed" || tt.name == "invalid time" {
				stub.err = nil
				stub.st = trafficFixture(2, 10)
				w = getTrafficView(t, s).Windows["live"]
				if w.Domestic != nil || w.Proto.Available {
					t.Fatalf("outage became traffic: %+v", w)
				}
			}
		})
	}
}

func TestTrafficWindowsRestartAndClockCorrection(t *testing.T) {
	stub := &stubTraffic{st: trafficFixture(0, 0)}
	s := newTest(t)
	s.Traffic = stub
	getTrafficView(t, s)
	for i := 1; i <= 65; i++ {
		stub.st = trafficFixture(i, uint64(i))
		s.readTraffic(context.Background())
	}
	// A forced checkpoint saves both resolutions even if the latest delta was zero.
	stub.st.ReadAt = trafficAt(66)
	s.readTraffic(context.Background())
	s.saveTrafficUsage(time.Now(), true)
	stub.st = trafficFixture(70, 1000)
	s = &Server{Traffic: stub, Store: s.Store}
	v := getTrafficView(t, s)
	checkTrafficBytes(t, v.Windows["live"], 55, 55)
	checkTrafficBytes(t, v.Windows["7d"], 65, 65)
	if v.Usage["domestic"] != 4*1001000 || v.Windows["7d"].CoveredSec != 66 {
		t.Fatalf("%+v", v)
	}
	stub.st = trafficFixture(71, 1001)
	checkTrafficBytes(t, getTrafficView(t, s).Windows["24h"], 66, 66)
	stub.st = trafficFixture(60, 1200)
	checkTrafficBytes(t, getTrafficView(t, s).Windows["7d"], 60, 60)
	s.saveTrafficUsage(time.Now(), true)
	s = &Server{Traffic: stub, Store: s.Store}
	checkTrafficBytes(t, getTrafficView(t, s).Windows["7d"], 60, 60)
	stub.st = trafficFixture(61, 1201)
	checkTrafficBytes(t, getTrafficView(t, s).Windows["7d"], 61, 61)
	stub.st = trafficFixture(61+7*86400, 1234)
	v = getTrafficView(t, s)
	if w := v.Windows["7d"]; w.Domestic != nil || w.Proto.Available || w.Complete || w.Proto.Code != "warming_up" {
		t.Fatalf("expired: %+v", w)
	}
}

func TestTrafficHistoryLoadAndRollingEdges(t *testing.T) {
	// More than a week of 1 Hz samples. Keep bounded buckets even with
	// no browser requests, and clip the oldest partial minute.
	h := trafficHistory{}
	now := trafficStart.UnixNano()
	for i := 0; i < 8*86400+31; i++ {
		next := now + int64(time.Second)
		d := store.TrafficBucket{Start: now, End: next,
			Region:   store.TrafficSpan{Since: now, Until: next, Covered: next - now, First: 4, Second: 6},
			Protocol: store.TrafficSpan{Since: now, Until: next, Covered: next - now, First: 7, Second: 3}}
		h.record(next, d)
		now = next
	}
	if len(h.minutes) != 7*1440+1 || len(h.live) != 120 {
		t.Fatalf("unbounded history: %d %d", len(h.minutes), len(h.live))
	}
	for _, span := range []time.Duration{time.Minute, 24 * time.Hour, trafficWeek} {
		b := h.minutes
		if span == time.Minute {
			b = h.live
		}
		w := trafficSummary(b, now, span, true, true)
		secs := uint64(span / time.Second)
		checkTrafficBytes(t, w, secs, secs)
		if !w.Complete || !w.Proto.Complete || w.Since != trafficTime(now-int64(span)) || w.Proto.Since != w.Since || w.CoveredSec != int64(secs) || w.Proto.CoveredSec != int64(secs) {
			t.Fatalf("%+v", w)
		}
	}
}

type countingTraffic struct{ calls atomic.Int64 }

func (f *countingTraffic) TrafficStatus(context.Context) (hostexec.TrafficStatus, error) {
	n := f.calls.Add(1)
	return trafficFixture(int(n), uint64(n)), nil
}

type splitCountingTraffic struct {
	countingTraffic
	scans   atomic.Int64
	release chan struct{}
}

func (f *splitCountingTraffic) TrafficStatus(ctx context.Context) (hostexec.TrafficStatus, error) {
	f.scans.Add(1)
	return f.countingTraffic.TrafficStatus(ctx)
}

func (f *splitCountingTraffic) TrafficCounters(ctx context.Context) (hostexec.TrafficStatus, error) {
	return f.countingTraffic.TrafficStatus(ctx)
}

func (f *splitCountingTraffic) TrafficConnections(ctx context.Context) (*hostexec.ConnCounts, error) {
	f.scans.Add(1)
	select {
	case <-f.release:
		total := 42
		return &hostexec.ConnCounts{Total: &total}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestTrafficDemandKeepsCountersSampling(t *testing.T) {
	stub := &splitCountingTraffic{release: make(chan struct{})}
	s := &Server{Traffic: stub}
	ctx, cancel := context.WithCancel(context.Background())
	done := s.StartTrafficSampler(ctx)
	defer func() { cancel(); <-done }()
	wait := func(done func() bool) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for traffic sampler")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait(func() bool { return stub.calls.Load() >= 2 })
	if stub.scans.Load() != 0 {
		t.Fatal("scanned connections without a page request")
	}
	getTrafficView(t, s)
	wait(func() bool { return stub.scans.Load() == 1 })
	before := stub.calls.Load()
	for range 15 {
		if v := getTrafficView(t, s); !v.Available || v.Connections != nil {
			t.Fatalf("a pending connection scan blocked counters: %+v", v)
		}
	}
	wait(func() bool { return stub.calls.Load() > before })
	close(stub.release)
	wait(func() bool {
		v := getTrafficView(t, s)
		return v.Connections != nil && v.Connections.Total != nil && *v.Connections.Total == 42
	})
	if stub.scans.Load() != 1 {
		t.Fatal("page requests launched duplicate scans")
	}
	// Simulate a page reopening after the previous connection sample expired.
	s.traffic.snapshotMu.Lock()
	s.traffic.connAt = time.Now().Add(-10 * time.Second)
	s.traffic.snapshotMu.Unlock()
	if stub.scans.Load() != 1 {
		t.Fatal("an expired connection result triggered a scan without demand")
	}
	getTrafficView(t, s)
	wait(func() bool { return stub.scans.Load() == 2 })
}

type trafficOutageFixture struct {
	*countingTraffic
	outage  atomic.Bool
	failure error
	scans   chan chan int
	stop    chan struct{}
}

func (f *trafficOutageFixture) TrafficCounters(ctx context.Context) (hostexec.TrafficStatus, error) {
	if f.outage.Load() {
		return hostexec.TrafficStatus{}, f.failure
	}
	return f.countingTraffic.TrafficStatus(ctx)
}

func (f *trafficOutageFixture) TrafficConnections(ctx context.Context) (*hostexec.ConnCounts, error) {
	reply := make(chan int, 1)
	select {
	case f.scans <- reply:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case total := <-reply:
		// Simulate an already completed response delivered after cancellation.
		return &hostexec.ConnCounts{Total: &total}, nil
	case <-f.stop:
		return nil, context.Canceled
	}
}

func TestTrafficAgentOutageInvalidatesCachedAndInFlightConnections(t *testing.T) {
	for _, tc := range []struct {
		code string
		err  error
	}{{"agent_unavailable", hostexec.ErrUnavailable}, {"read_failed", context.DeadlineExceeded}} {
		t.Run(tc.code, func(t *testing.T) { testTrafficOutage(t, tc.err, tc.code) })
	}
}

func testTrafficOutage(t *testing.T, failure error, code string) {
	stub := &trafficOutageFixture{failure: failure, countingTraffic: &countingTraffic{}, scans: make(chan chan int, 4), stop: make(chan struct{})}
	s := &Server{Traffic: stub}
	ctx, cancel := context.WithCancel(context.Background())
	done := s.StartTrafficSampler(ctx)
	defer func() { close(stub.stop); cancel(); <-done }()
	waitView := func(pred func(trafficView) bool) trafficView {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			v := getTrafficView(t, s)
			if pred(v) {
				return v
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for view: %+v", v)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	nextScan := func() chan int {
		t.Helper()
		select {
		case reply := <-stub.scans:
			return reply
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for a connection scan")
			return nil
		}
	}
	hasTotal := func(v trafficView, total int) bool {
		return v.Connections != nil && v.Connections.Available && v.Connections.Total != nil && *v.Connections.Total == total
	}
	waitView(func(v trafficView) bool { return v.Available })
	nextScan() <- 42
	waitView(func(v trafficView) bool { return hasTotal(v, 42) })
	s.traffic.snapshotMu.Lock()
	s.traffic.connAt = time.Now().Add(-6 * time.Second)
	s.traffic.snapshotMu.Unlock()
	getTrafficView(t, s)
	stale := nextScan()
	stub.outage.Store(true)
	if v := waitView(func(v trafficView) bool { return v.Code == code }); v.Connections != nil {
		t.Fatalf("agent outage leaked cached connections: %+v", v.Connections)
	}
	stub.outage.Store(false)
	waitView(func(v trafficView) bool { return v.Available })
	nextScan() <- 84
	waitView(func(v trafficView) bool { return hasTotal(v, 84) })
	stale <- 43
	for range 10 {
		if v := getTrafficView(t, s); !hasTotal(v, 84) {
			t.Fatalf("late result from before the outage: %+v", v.Connections)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTrafficRateEpochAfterUnobservedDiscontinuity(t *testing.T) {
	stub := &stubTraffic{st: trafficFixture(0, 0)}
	s := &Server{Traffic: stub}
	prev := getTrafficView(t, s)
	for _, sec := range []int{1, 60, 50, 51, 52} {
		if sec == 52 {
			stub.err = errors.New("brief outage")
			getTrafficView(t, s)
			stub.err = nil
		}
		stub.st = trafficFixture(sec, uint64(sec+100))
		if sec == 50 || sec == 51 || sec == 52 {
			// The clock rolls back but the host counter keeps increasing.
			stub.st = trafficFixture(sec, uint64(sec+200))
		}
		v := getTrafficView(t, s)
		changed := sec == 60 || sec == 50 || sec == 52
		if v.Reset || (v.Epoch != prev.Epoch) != changed {
			t.Fatalf("sample %d: reset %v, epoch %d after %d", sec, v.Reset, v.Epoch, prev.Epoch)
		}
		prev = v
	}
}

func TestTrafficSamplerSharedAndFlushed(t *testing.T) {
	s := newTest(t)
	stub := &countingTraffic{}
	s.Traffic = stub
	ctx, cancel := context.WithCancel(context.Background())
	done := s.StartTrafficSampler(ctx)
	defer func() { cancel(); <-done }()
	if s.StartTrafficSampler(ctx) != done {
		t.Fatal("started another sampler")
	}
	deadline := time.Now().Add(5 * time.Second)
	for stub.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	n := stub.calls.Load()
	if n < 2 {
		t.Fatal("no samples with the browser closed")
	}
	for range 100 {
		checkTrafficBytes(t, getTrafficView(t, s).Windows["live"], uint64(n-1), uint64(n-1))
	}
	if stub.calls.Load() != n {
		t.Fatal("reads probed host")
	}
	minutes, live, err := s.Store.TrafficHistory()
	if err != nil || len(minutes) == 0 || len(live) == 0 || minutes[0].Region.First != 4*uint64(n-1) {
		t.Fatalf("final checkpoint missing: %v %v %v", minutes, live, err)
	}
}

func TestTrafficSmallRollbackAndMeasuredZero(t *testing.T) {
	stub := &stubTraffic{}
	s := &Server{Traffic: stub}
	for i := 0; i <= 10; i++ {
		stub.st = trafficFixture(i, uint64(i))
		getTrafficView(t, s)
	}
	stub.st = trafficFixture(8, 1000)
	for _, w := range getTrafficView(t, s).Windows {
		checkTrafficBytes(t, w, 8, 8)
		if w.CoveredSec != 8 || w.Proto.CoveredSec != 8 {
			t.Fatalf("overlapping duration: %+v", w)
		}
	}
	stub.st = trafficFixture(9, 1001)
	for _, w := range getTrafficView(t, s).Windows {
		checkTrafficBytes(t, w, 9, 9)
	}
	stub.st = trafficFixture(600, 9000)
	getTrafficView(t, s)
	stub.st.ReadAt = trafficAt(601)
	checkTrafficBytes(t, getTrafficView(t, s).Windows["live"], 0, 0)
}

func TestTrafficRollbackAcrossMinuteCheckpoint(t *testing.T) {
	stub := &stubTraffic{}
	s := newTest(t)
	s.Traffic = stub
	// One burst at [0,1]. At t=61 it has left live, but at t=59 it
	// must return with the rest of the retained first minute.
	for sec := 0; sec <= 61; sec++ {
		stub.st = trafficFixture(sec, uint64(min(1, sec)))
		v := s.readTraffic(context.Background())
		if sec == 60 {
			checkTrafficBytes(t, v.Windows["live"], 1, 1)
		}
		if sec == 61 {
			w := v.Windows["live"]
			checkTrafficBytes(t, w, 0, 0)
			if w.Since != trafficAt(1) || !w.Complete || w.CoveredSec != 60 || !w.Proto.Complete || w.Proto.CoveredSec != 60 {
				t.Fatalf("extra seconds in live: %+v", w)
			}
			checkTrafficBytes(t, v.Windows["24h"], 1, 1)
		}
	}
	restart := func() {
		s.saveTrafficUsage(time.Now(), true)
		if s.traffic.dirty {
			t.Fatal("checkpoint failed")
		}
		s = &Server{Traffic: stub, Store: s.Store}
	}
	restart()
	stub.st = trafficFixture(59, 20)
	for i := 0; i < 2; i++ {
		v := getTrafficView(t, s)
		for _, key := range []string{"24h", "7d", "live"} {
			w := v.Windows[key]
			checkTrafficBytes(t, w, 1, 1)
			if w.Since != trafficAt(0) || w.Proto.Since != trafficAt(0) || w.CoveredSec != 59 || w.Proto.CoveredSec != 59 || w.Until != trafficAt(59) || w.Complete || w.Proto.Complete {
				t.Fatalf("restart %d, %s: %+v", i, key, w)
			}
		}
		if i == 0 {
			restart()
		}
	}
	stub.st = trafficFixture(60, 21)
	checkTrafficBytes(t, getTrafficView(t, s).Windows["live"], 2, 2)
	stub.st = trafficFixture(61, 21)
	v := getTrafficView(t, s)
	checkTrafficBytes(t, v.Windows["live"], 1, 1)
	checkTrafficBytes(t, v.Windows["24h"], 2, 2)
	checkTrafficBytes(t, v.Windows["7d"], 2, 2)
}

func TestTrafficLargeRollbackRetainsPartialMinute(t *testing.T) {
	stub := &stubTraffic{}
	s := newTest(t)
	s.Traffic = stub
	for sec := 0; sec <= 360; sec++ {
		stub.st = trafficFixture(sec, uint64(sec))
		s.readTraffic(context.Background())
	}
	s.saveTrafficUsage(time.Now(), true)
	stub.st = trafficFixture(95, 500)
	for i := 0; i < 2; i++ {
		v := getTrafficView(t, s)
		for _, key := range []string{"24h", "7d"} {
			w := v.Windows[key]
			checkTrafficBytes(t, w, 95, 95)
			if w.CoveredSec != 95 || w.Proto.CoveredSec != 95 || w.Until != trafficAt(95) {
				t.Fatalf("restart %d %s: %+v", i, key, w)
			}
		}
		if w := v.Windows["live"]; w.Domestic != nil || w.Proto.Available || w.CoveredSec != 0 {
			t.Fatalf("invented live samples: %+v", w)
		}
		if i == 0 {
			s.saveTrafficUsage(time.Now(), true)
			s = &Server{Traffic: stub, Store: s.Store}
		}
	}
	stub.st = trafficFixture(96, 501)
	v := getTrafficView(t, s)
	checkTrafficBytes(t, v.Windows["live"], 1, 1)
	checkTrafficBytes(t, v.Windows["7d"], 96, 96)
}

func TestTrafficRollbackAtDetailBoundary(t *testing.T) {
	stub := &stubTraffic{}
	s := &Server{Traffic: stub}
	// Roll back exactly a minute. Include the initial burst, half of the
	// intersected second, and none of the large burst after it.
	for sec := 0; sec <= 119; sec++ {
		step := uint64(min(1, sec))
		if sec >= 60 {
			step += 4
		}
		if sec >= 61 {
			step += 100
		}
		stub.st = trafficFixture(sec, step)
		s.readTraffic(context.Background())
	}
	stub.st = trafficFixture(119, 105)
	stub.st.ReadAt = trafficStart.Add(119500 * time.Millisecond).Format(time.RFC3339Nano)
	s.readTraffic(context.Background())
	stub.st.ReadAt = trafficStart.Add(59500 * time.Millisecond).Format(time.RFC3339Nano)
	v := getTrafficView(t, s)
	for _, key := range []string{"live", "24h", "7d"} {
		w := v.Windows[key]
		checkTrafficBytes(t, w, 3, 3)
		if w.Since != trafficAt(0) || w.CoveredSec != 59 || w.Proto.CoveredSec != 59 || w.Complete || w.Proto.Complete {
			t.Fatalf("%s: %+v", key, w)
		}
	}
}
