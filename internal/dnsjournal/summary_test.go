package dnsjournal

import (
	"fmt"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestSummaryIndexMatchesScan(t *testing.T) {
	c := newClock()
	j := openTest(t, Config{MaxRecords: 1400, Now: c.Now})
	add := func(i int) {
		r := rec(c.Now(), "192.0.2.1", fmt.Sprintf("q%d.example.test", i))
		r.MAC = fmt.Sprintf("02:00:00:00:00:%02x", i%7)
		if i%9 == 0 {
			r.MAC = ""
		}
		r.Group = fmt.Sprintf("g_%d", i%19)
		j.Add(r)
	}
	check := func() {
		t.Helper()
		j.Flush()
		want, err := j.Summary(SummaryQuery{From: "2000-01-01T00:00:00Z"})
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < 2; n++ {
			got, err := j.Summary(SummaryQuery{})
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("aggregates differ: %v got %+v want %+v", err, got, want)
			}
			if len(got.Devices) != 0 {
				d := got.Devices[0]
				d.ByGroup["extra"] = 20
				d.ByResult["unknown"] = 4
				d.TopNames[0].Count = 9999
				if len(d.MACs) > 0 {
					d.MACs[0] = "changed"
				}
			}
		}
	}
	for i := 0; i < 510; i++ {
		add(i)
	}
	check()
	if j.summary == nil {
		t.Fatal("not cached")
	}
	for _, i := range []int{18, 33, 28, 511, 512, 513, 11, 0} {
		add(i)
		check()
	}
	c.Add(-10 * time.Second)
	add(70)
	check()
	c.Add(time.Minute)
	add(12)
	check()
	for i := 0; i < 1300; i++ {
		add(i)
		if i%100 == 0 {
			j.Flush()
		}
	}
	check()
	c.Add(24*time.Hour - 30*time.Second)
	check()
	c.Add(time.Minute)
	check()
	c.Add(-time.Hour)
	check()
	j.Clear()
	check()
	add(41)
	check()
}
func TestSummaryParallelReaders(t *testing.T) {
	c := newClock()
	j := openTest(t, Config{Now: c.Now})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 30; k++ {
				s, err := j.Summary(SummaryQuery{})
				if err != nil {
					t.Error(err)
				}
				for _, d := range s.Devices {
					d.ByResult["never"] = 1
				}
			}
		}()
	}
	for i := 0; i < 35; i++ {
		j.Add(rec(c.Now(), "192.0.2.1", "old.example.test"))
		if i%8 == 0 {
			j.Flush()
			j.Clear()
		}
	}
	wg.Wait()
	j.Flush()
	j.Clear()
	if s, _ := j.Summary(SummaryQuery{}); len(s.Devices) != 0 {
		t.Fatal("resurrected cleared data")
	}
}

func TestSummaryCorruptAppendDoesNotRecountOlderRow(t *testing.T) {
	c := newClock()
	j := openTest(t, Config{Now: c.Now})
	add := func() {
		j.Add(rec(c.Now(), "192.0.2.5", "test.example"))
		j.Flush()
	}
	add()
	if _, err := j.Summary(SummaryQuery{}); err != nil || j.summary == nil {
		t.Fatal("first snapshot", err)
	}
	first := j.segs[0]
	offset := first.size
	add()
	f, err := os.OpenFile(first.path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("!"), offset)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	got, err := j.Summary(SummaryQuery{})
	if err != nil || len(got.Devices) != 1 || got.Devices[0].Total != 1 || j.summary != nil {
		t.Fatalf("damaged suffix should force exact scan: %+v %v", got.Devices, err)
	}
}
