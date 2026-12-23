package sniff

import (
	"testing"
	"time"
)

func TestJournalSyncOnDemand(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	cfg := func(c *JournalConfig) { c.SyncInterval = time.Hour }
	j := openJ(t, dir, clock, cfg)
	timer := func() *time.Timer {
		j.mu.Lock()
		defer j.mu.Unlock()
		return j.syncTimer
	}
	add := func(i int) {
		j.Add(jrec(clock, i))
		j.Flush()
	}
	if timer() != nil {
		t.Fatal("empty journal has a sync timer")
	}
	add(0)
	if first := timer(); first == nil {
		t.Fatal("write did not schedule a sync")
	} else {
		add(1)
		if timer() != first {
			t.Fatal("second write changed the existing deadline")
		}
	}
	if n := j.Clear(); n != 2 || timer() != nil {
		t.Fatalf("clear removed %d records, timer armed: %v", n, timer() != nil)
	}
	add(2)
	j.Close()
	if timer() != nil {
		t.Fatal("close left a sync scheduled")
	}
	reopened := openJ(t, dir, clock, cfg)
	if page, err := reopened.Query(JournalQuery{}); err != nil || len(page.Records) != 1 || page.Records[0].Dest != jrec(clock, 2).Dest {
		t.Fatalf("records after reopening: %+v, %v", page, err)
	}
}

func TestJournalSyncDeadline(t *testing.T) {
	clock := &fakeClock{t: jT0}
	j := openJ(t, t.TempDir(), clock, func(c *JournalConfig) { c.SyncInterval = 5 * time.Millisecond })
	j.Add(jrec(clock, 0))
	j.Flush()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j.mu.Lock()
		pending := j.syncTimer != nil
		j.mu.Unlock()
		if !pending {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("scheduled sync did not run")
		}
		time.Sleep(time.Millisecond)
	}
}
