package sniff

import (
	"fmt"
	"testing"
)

// The same active set, with and without an address that has no history.
func BenchmarkJournalRead(b *testing.B) {
	c := &fakeClock{t: jT0}
	j, err := OpenJournal(JournalConfig{Dir: b.TempDir(), Now: c.Now, RecordNames: true})
	if err != nil {
		b.Fatal(err)
	}
	defer j.Close()
	s := &Server{Journal: j, active: make(map[uint64]*activeConn)}
	for i := 0; i < 49268; i++ {
		r := jrec(c, i)
		r.Source = fmt.Sprintf("192.0.2.%d", 1+i%51)
		if i == 0 {
			r.Source = "192.0.2.201"
		}
		if i < 150 {
			r.Conn = uint64(i + 1)
			s.addActive(r, nil, nil)
		}
		j.Add(r)
		if i%128 == 127 {
			j.Flush()
		}
	}
	j.Flush()
	if st := j.Stats(); st.Records != 49268 {
		b.Fatal(st)
	}
	for _, tc := range []struct {
		name string
		q    JournalQuery
		want int
	}{
		{"LiveMiss", JournalQuery{Device: "192.0.2.202", ActiveOnly: true}, 0},
		{"LiveAll", JournalQuery{ActiveOnly: true}, 150},
		{"SparsePage", JournalQuery{Device: "192.0.2.201", Limit: 50, PageOnly: true}, 1},
		{"FirstPage", JournalQuery{Limit: 50, PageOnly: true}, 150},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				page, err := s.journalPage(tc.q)
				if err != nil || page.ActiveMatched != tc.want {
					b.Fatal(err, page.ActiveMatched)
				}
				if tc.name == "SparsePage" && (page.Matched != 1 || page.Records[0].ID != 1) {
					b.Fatal("missing first record")
				}
			}
		})
	}
}
