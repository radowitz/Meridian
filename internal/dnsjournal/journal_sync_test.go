package dnsjournal

import (
	"testing"
	"time"
)

func TestJournalSyncOnDemand(t *testing.T) {
	clock := newClock()
	cfg := Config{Dir: t.TempDir(), Now: clock.Now, SyncInterval: time.Hour}
	j := openTest(t, cfg)
	timer := func() *time.Timer {
		j.mu.Lock()
		defer j.mu.Unlock()
		return j.syncTimer
	}
	add := func(name string) {
		j.Add(rec(clock.Now(), "192.0.2.12", name))
		j.Flush()
	}
	if timer() != nil {
		t.Fatal("empty journal has a sync timer")
	}
	add("first.example.test")
	if first := timer(); first == nil {
		t.Fatal("write did not schedule a sync")
	} else {
		add("second.example.test")
		if timer() != first {
			t.Fatal("second write changed the existing deadline")
		}
	}
	if rep := j.Clear(); rep.Cleared != 2 || timer() != nil {
		t.Fatalf("clear left data or an armed timer: %+v", rep)
	}
	add("persist.example.test")
	j.Close()
	if timer() != nil {
		t.Fatal("close left a sync scheduled")
	}
	reopened := openTest(t, cfg)
	if page, err := reopened.Query(Query{}); err != nil || len(page.Records) != 1 || page.Records[0].Name != "persist.example.test" {
		t.Fatalf("records after reopening: %+v, %v", page, err)
	}
}
