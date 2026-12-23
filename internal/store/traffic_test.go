package store

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestTrafficCheckpointIncrementalAndAtomic(t *testing.T) {
	s := openTest(t)
	minutes := []TrafficBucket{{Start: 1, End: 2}, {Start: 2, End: 3}, {Start: 3, End: 4}}
	if err := s.SaveTraffic("old", minutes, nil, 0); err != nil {
		t.Fatal(err)
	}
	// This row is already saved. A full history rewrite would abort.
	if _, err := s.db.Exec(`CREATE TRIGGER keep_middle BEFORE DELETE ON traffic_minutes WHEN OLD.start_ns=2 BEGIN SELECT RAISE(ABORT,'clean bucket removed'); END`); err != nil {
		t.Fatal(err)
	}
	minutes = minutes[1:]
	minutes[1].Region.First = ^uint64(0)
	live := minutes[1:]
	if err := s.SaveTraffic("new", minutes, live, 1); err != nil {
		t.Fatal(err)
	}
	// Duplicate start makes the final insert fail. Even usage and live
	// must still correspond to the previous successful checkpoint.
	if err := s.SaveTraffic("broken", append(minutes, minutes[1]), nil, 1); err == nil {
		t.Fatal("invalid tail should fail")
	}
	got, recent, err := s.TrafficHistory()
	if err != nil || !reflect.DeepEqual(got, minutes) || !reflect.DeepEqual(recent, live) {
		t.Fatalf("%+v %+v %v", got, recent, err)
	}
	if usage, ok, err := s.Get(TrafficUsageKey); err != nil || !ok || usage != "new" {
		t.Fatalf("got %q %v %v", usage, ok, err)
	}
}

func TestTrafficOpenLegacyDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meridian.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the old database containing only kv.
	if _, err = s.db.Exec("DROP TABLE traffic_minutes"); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"topology": "{}", TrafficUsageKey: "existing"} {
		if err := s.Put(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if m, l, err := s.TrafficHistory(); err != nil || len(m)+len(l) != 0 {
		t.Fatalf("%v %v %v", m, l, err)
	}
	if usage, ok, err := s.Get(TrafficUsageKey); err != nil || !ok || usage != "existing" {
		t.Fatalf("usage %q %v %v", usage, ok, err)
	}
	if err := s.SaveTraffic("current", nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if raw, ok, err := s.Get("topology"); err != nil || !ok || raw != "{}" {
		t.Fatalf("topology %q %v %v", raw, ok, err)
	}
}
