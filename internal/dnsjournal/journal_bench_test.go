package dnsjournal

import (
	"fmt"
	"testing"
)

func BenchmarkJournalRead(b *testing.B) {
	c := newClock()
	j, err := Open(Config{Dir: b.TempDir(), Now: c.Now})
	if err != nil {
		b.Fatal(err)
	}
	defer j.Close()
	for i := 0; i < 45755; i++ {
		j.Add(rec(c.Now(), fmt.Sprintf("192.0.2.%d", 1+i%23), fmt.Sprintf("service%d.example.test", i%503)))
		if i%128 == 127 {
			j.Flush()
		}
	}
	j.Flush()
	if st := j.Stats(); st.Records != 45755 {
		b.Fatal(st)
	}
	for _, tc := range []struct {
		name string
		q    Query
		want int
	}{
		{"FirstPage", Query{Limit: 50}, 45755},
		{"Filtered", Query{Device: "192.0.2.1", Limit: 20}, (45755 + 22) / 23},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				page, err := j.Query(tc.q)
				if err != nil || page.Matched != tc.want || len(page.Records) != tc.q.Limit || page.NextBefore == 0 {
					b.Fatal(err, page.Matched)
				}
			}
		})
	}
}

func BenchmarkDeviceSummary(b *testing.B) {
	for _, mode := range []string{"same", "append", "full"} {
		b.Run(mode, func(b *testing.B) {
			c := newClock()
			j, err := Open(Config{Dir: b.TempDir(), Now: c.Now})
			if err != nil {
				b.Fatal(err)
			}
			defer j.Close()
			add := func(i int) {
				j.Add(rec(c.Now(), fmt.Sprintf("192.0.2.%d", 1+i%23), fmt.Sprintf("service%d.example.test", i%503)))
			}
			for i := 0; i < 45755; i++ {
				add(i)
				if i%128 == 127 {
					j.Flush()
				}
			}
			j.Flush()
			q := SummaryQuery{}
			if mode == "full" {
				q.From = "2000-01-01T00:00:00Z"
			}
			check := func() {
				s, e := j.Summary(q)
				if e != nil || len(s.Devices) != 23 {
					b.Fatal(e, len(s.Devices))
				}
			}
			check()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if mode == "append" {
					add(45755 + i)
					j.Flush()
				}
				check()
			}
			b.StopTimer()
		})
	}
}
