package hostexec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/compile"
)

const sampleCounters = `{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},
{"counter": {"family": "inet", "name": "share_r1_new", "table": "meridian", "handle": 9, "packets": 5, "bytes": 300}},
{"counter": {"family": "inet", "name": "traffic_up_domestic", "table": "meridian", "handle": 11, "packets": 10, "bytes": 1000}},
{"counter": {"family": "inet", "name": "traffic_up_foreign", "table": "meridian", "handle": 12, "packets": 20, "bytes": 2000}},
{"counter": {"family": "inet", "name": "traffic_down_domestic", "table": "meridian", "handle": 13, "packets": 30, "bytes": 30000}},
{"counter": {"family": "inet", "name": "traffic_down_foreign", "table": "other", "handle": 14, "packets": 1, "bytes": 1}}]}`

type trafficRunner struct {
	out  string
	err  error
	cmds []string
}

func (r *trafficRunner) Run(_ context.Context, prog string, args ...string) (string, error) {
	r.cmds = append(r.cmds, prog+" "+strings.Join(args, " "))
	return r.out, r.err
}

func TestTrafficNamesMatchCompile(t *testing.T) {
	if !reflect.DeepEqual(TrafficCounterNames, compile.TrafficCounterNames) {
		t.Fatal("hostexec and compile disagree on the traffic counter names")
	}
}

func TestParseTrafficCounters(t *testing.T) {
	got, missing, err := ParseTrafficCounters(sampleCounters)
	if err != nil {
		t.Fatal(err)
	}
	want := []TrafficCounter{
		{Name: "traffic_up_domestic", Bytes: 1000, Packets: 10, Handle: 11},
		{Name: "traffic_up_foreign", Bytes: 2000, Packets: 20, Handle: 12},
		{Name: "traffic_down_domestic", Bytes: 30000, Packets: 30, Handle: 13},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	// The other table's counter of the same name does not count.
	if !reflect.DeepEqual(missing, []string{"traffic_down_foreign", "traffic_ipv4", "traffic_ipv6"}) {
		t.Fatalf("missing %v", missing)
	}
	if _, _, err := ParseTrafficCounters("not json"); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestTrafficStatusFixedCommand(t *testing.T) {
	r := &trafficRunner{out: sampleCounters}
	a := &Agent{Token: func() (string, error) { return "tok", nil }, Runner: r}
	st := a.TrafficStatus(context.Background())
	if len(st.Counters) != 3 || st.ReadAt == "" || st.Error != "" {
		t.Fatalf("%+v", st)
	}
	if len(r.cmds) != 1 || r.cmds[0] != "nft -j list counters table inet meridian" {
		t.Fatalf("%v", r.cmds)
	}
	r.err = errors.New("No such file or directory")
	st = a.TrafficStatus(context.Background())
	if st.Error == "" || !reflect.DeepEqual(st.Missing, TrafficCounterNames) || st.Counters == nil {
		t.Fatalf("%+v", st)
	}
}

func TestServeTrafficRejectsParameters(t *testing.T) {
	r := &trafficRunner{out: sampleCounters}
	a := &Agent{Token: func() (string, error) { return "tok", nil }, Runner: r}
	h := a.Handler()
	req := httptest.NewRequest("POST", "/v1/traffic", strings.NewReader(`{"table":"filter"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || len(r.cmds) != 0 {
		t.Fatalf("%d %v", rec.Code, r.cmds)
	}
	req = httptest.NewRequest("POST", "/v1/traffic", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "traffic_up_foreign") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestServeTrafficSplitReads(t *testing.T) {
	oldPath, oldLocal := conntrackPath, localAddrsFunc
	t.Cleanup(func() { conntrackPath, localAddrsFunc = oldPath, oldLocal })
	conntrackPath = filepath.Join(t.TempDir(), "nf_conntrack")
	if err := os.WriteFile(conntrackPath, []byte(sampleConntrack), 0600); err != nil {
		t.Fatal(err)
	}
	scans := 0
	localAddrsFunc = func() (map[netip.Addr]bool, error) {
		scans++
		return nil, nil
	}
	r := &trafficRunner{out: sampleCounters}
	h := (&Agent{Token: func() (string, error) { return "tok", nil }, Runner: r}).Handler()
	for _, tc := range []struct {
		query       string
		nft         int
		connections bool
	}{
		{"?read=counters", 1, false},
		{"?read=counters", 2, false},
		{"?read=connections", 2, true},
		{"?read=connections", 2, true},
		{"", 3, true},
	} {
		req := httptest.NewRequest("POST", "/v1/traffic"+tc.query, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var got TrafficStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.query, rec.Code, rec.Body)
		}
		wantScans := 0
		if tc.connections {
			wantScans = 1
		}
		if scans != wantScans || len(r.cmds) != tc.nft || (got.Connections != nil) != tc.connections {
			t.Fatalf("%s: scans=%d nft calls=%v response=%+v", tc.query, scans, r.cmds, got)
		}
	}
}

func TestTrafficNativeOnlyAfterCLIParity(t *testing.T) {
	a := &Agent{}
	native := []TrafficCounter{{Name: "traffic_ipv4", Handle: 7, Bytes: 12, Packets: 2}}
	cli := []TrafficCounter{{Name: "traffic_ipv4", Handle: 8, Bytes: 1, Packets: 1}}
	a.verifyNativeTraffic(cli, native)
	if a.trafficNative.Load() != trafficNativeUnchecked {
		t.Fatal("counter replaced between readings was verified")
	}
	cli[0].Handle = 0
	a.verifyNativeTraffic(cli, native)
	if a.trafficNative.Load() != trafficNativeIncompatible {
		t.Fatal("CLI without handles was treated as compatible")
	}
	a = &Agent{}
	cli[0] = native[0]
	cli[0].Bytes += 30
	a.verifyNativeTraffic(cli, native)
	if a.trafficNative.Load() != trafficNativeVerified {
		t.Fatal("matching handle and increasing bytes were not verified")
	}
}

func TestTrafficVerifiedNativeRejectsHandlelessFallback(t *testing.T) {
	handled := strings.Replace(sampleCounters, `"handle": 11`, `"handle": 7`, 1)
	r := &trafficRunner{out: handled}
	a := &Agent{Runner: r}
	a.trafficNative.Store(trafficNativeVerified)
	if st := a.TrafficStatus(context.Background()); st.Error != "" || len(st.Counters) != 3 || st.Counters[0].Handle != 7 {
		t.Fatalf("compatible fallback: %+v", st)
	}
	r.out = strings.Replace(handled, `"handle": 7, `, "", 1)
	if st := a.TrafficStatus(context.Background()); st.Error == "" || len(st.Counters) != 0 {
		t.Fatalf("handleless fallback must not update any baseline: %+v", st)
	}
	legacy := &Agent{Runner: r}
	if st := legacy.TrafficStatus(context.Background()); st.Error != "" || len(st.Counters) != 3 || st.Counters[0].Handle != 0 {
		t.Fatalf("legacy handleless reader: %+v", st)
	}
	r.out = strings.Replace(handled, `"packets": 10, `, "", 1)
	if st := a.TrafficStatus(context.Background()); st.Error == "" || len(st.Counters) != 0 {
		t.Fatalf("missing packet count must not appear as a counter reset: %+v", st)
	}
	r.out = strings.Replace(handled, `"bytes": 1000`, `"bytes": 1030`, 1)
	if st := a.TrafficStatus(context.Background()); st.Error != "" || len(st.Counters) != 3 || st.Counters[0].Handle != 7 || st.Counters[0].Bytes != 1030 {
		t.Fatalf("compatible recovery: %+v", st)
	}
	r.out = `{"nftables":[]}`
	if st := a.TrafficStatus(context.Background()); st.Error != "" || st.Counters == nil || len(st.Counters) != 0 ||
		!reflect.DeepEqual(st.Missing, TrafficCounterNames) {
		t.Fatalf("an empty successful dump confirms absence: %+v", st)
	}
	for _, malformed := range []string{`{}`, `{"nftables":null}`} {
		r.out = malformed
		if st := a.TrafficStatus(context.Background()); st.Error == "" {
			t.Fatalf("response without a dump treated as empty: %+v", st)
		}
	}
}

func TestParseTrafficProtocolCounters(t *testing.T) {
	out := strings.TrimSuffix(sampleCounters, "]}") + `,
{"counter":{"family":"inet","name":"traffic_ipv6","table":"meridian","handle":16,"bytes":9,"packets":1}},
{"counter":{"family":"inet","name":"traffic_ipv4","table":"meridian","handle":15,"bytes":0,"packets":0}}]}`
	got, missing, err := ParseTrafficCounters(out)
	if err != nil || len(got) != 5 || got[3] != (TrafficCounter{Name: "traffic_ipv4", Handle: 15}) ||
		got[4] != (TrafficCounter{Name: "traffic_ipv6", Handle: 16, Bytes: 9, Packets: 1}) || !reflect.DeepEqual(missing, []string{"traffic_down_foreign"}) {
		t.Fatalf("got %+v missing %v error %v", got, missing, err)
	}
}

func TestTrafficMissingBytesIsNotZero(t *testing.T) {
	got, missing, err := ParseTrafficCounters(`{"nftables":[{"counter":{"family":"inet","name":"traffic_ipv6","table":"meridian","handle":17,"packets":2}}]}`)
	if err == nil || len(got) != 0 || len(missing) != 0 {
		t.Fatalf("got %v missing %v err %v", got, missing, err)
	}
}
