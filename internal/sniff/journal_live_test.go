package sniff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestJournalChangesWakesAfterActivityAndCommit(t *testing.T) {
	j, err := OpenJournal(JournalConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	s := &Server{Journal: j, active: make(map[uint64]*activeConn)}
	handler := s.StatusHandler()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	read := func(after string) string {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/journal/changes?after="+after, nil).WithContext(ctx))
		var body struct{ Revision string }
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body.Revision
	}
	checkChange := func(change func()) {
		t.Helper()
		current := read("")
		result := make(chan string, 1)
		go func() { result <- read(current) }()
		select {
		case <-result:
			t.Fatal("idle request returned before a change")
		case <-time.After(20 * time.Millisecond):
		}
		change()
		select {
		case next := <-result:
			if next == "" || next == current {
				t.Fatalf("expected a new revision, got %q", next)
			}
		case <-ctx.Done():
			t.Fatal("change did not wake the request")
		}
	}
	record := ConnRecord{Conn: 1, Start: time.Now(), Source: "192.0.2.10"}
	checkChange(func() { s.addActive(record, nil, nil) })
	checkChange(func() { j.Add(record) })
	page, err := j.Query(JournalQuery{})
	if err != nil || len(page.Records) != 1 {
		t.Fatalf("notified before record was queryable: %v, %d records", err, len(page.Records))
	}
	checkChange(func() { j.Clear() })
}

func TestJournalActiveOnly(t *testing.T) {
	j, err := OpenJournal(JournalConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	s := &Server{Journal: j, active: make(map[uint64]*activeConn)}
	r := ConnRecord{Start: time.Now(), Source: "192.0.2.1"}
	j.Add(r)
	j.Flush()
	for i := 1; i <= JournalActiveMax+2; i++ {
		r.Conn = uint64(i)
		s.addActive(r, nil, nil)
	}
	r.Source = "192.0.2.2"
	r.Conn = 999
	s.addActive(r, nil, nil)
	h := s.StatusHandler()
	get := func(q string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/journal?"+q, nil))
		return w
	}
	query := "active_only=true&device=192.0.2.1"
	w := get(query)
	var page JournalPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Records) != 0 || page.Matched != 0 || page.NextBefore != 0 || page.ActiveMatched != JournalActiveMax+2 || len(page.Active) != JournalActiveMax || page.Active[0].Conn != JournalActiveMax+2 {
		t.Fatalf("active-only status=%d history=%d active=%d/%d", w.Code, len(page.Records), len(page.Active), page.ActiveMatched)
	}
	for _, bad := range []string{"active_only=false", query + "&active_only=true", query + "&before=1", query + "&result=ok", query + "&text=example", query + "&limit=2", "active_only=true&device=bad"} {
		if get(bad).Code != 400 {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestJournalDeviceSpellingAfterRestart(t *testing.T) {
	cfg := JournalConfig{Dir: t.TempDir()}
	j, err := OpenJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"192.0.2.10", "::ffff:192.0.2.10", "2001:0DB8::1", "2001:db8::1"} {
		j.Add(ConnRecord{Start: time.Now(), Source: source})
	}
	j.Flush()
	check := func() {
		for _, device := range []string{"::ffff:192.0.2.10", "2001:db8::1"} {
			p, err := j.Query(JournalQuery{Device: device, Limit: 1, PageOnly: true})
			if err != nil || p.Matched != 2 || len(p.Records) != 1 || p.NextBefore == 0 {
				t.Fatalf("%s: %+v %v", device, p, err)
			}
		}
	}
	check()
	j.Close()
	j, err = OpenJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	check()
}
