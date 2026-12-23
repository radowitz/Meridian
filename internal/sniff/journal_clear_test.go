package sniff

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestJournalClearDiscardsStalledBatchAndQueue(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	j := openJ(t, dir, clock, func(cfg *JournalConfig) { cfg.Queue = 1 })
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var unblock sync.Once
	defer unblock.Do(func() { close(resume) })
	j.testHookWrite = func() {
		once.Do(func() {
			close(entered)
			<-resume
		})
	}
	j.Add(jrec(clock, 1))
	<-entered
	j.Add(jrec(clock, 2)) // fills the queue while the first batch is stalled
	done := make(chan int, 1)
	go func() { done <- j.Clear() }()
	select {
	case n := <-done:
		if n != 0 {
			t.Fatalf("cleared %d persisted records", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("clear blocked on a batch that had not started writing")
	}
	want := jrec(clock, 3)
	j.Add(want)
	unblock.Do(func() { close(resume) })
	j.Flush()
	j.Close()
	reopened := openJ(t, dir, clock, nil)
	if p, _ := reopened.Query(JournalQuery{}); len(p.Records) != 1 || p.Records[0].Dest != want.Dest {
		t.Fatalf("after reopen, want only the post-clear record %s, got %+v", want.Dest, p.Records)
	}
}

func TestJournalClearReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove files from a read-only directory")
	}
	clock := &fakeClock{t: jT0}
	dir := filepath.Join(t.TempDir(), "journal")
	j := openJ(t, dir, clock, nil)
	j.Add(jrec(clock, 1))
	j.Flush()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	n := j.Clear()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j.Close()
	reopened := openJ(t, dir, clock, nil)
	p, _ := reopened.Query(JournalQuery{})
	if n != 0 || len(p.Records) != 1 {
		t.Fatalf("reported %d cleared despite denied unlink, %d records on reopen", n, len(p.Records))
	}
}

func TestJournalClearResidualSurvivesRestart(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	blocked := filepath.Join(dir, segName(1))
	deny := true
	config := func(cfg *JournalConfig) {
		cfg.MaxRecords = 8 // one record per segment
		cfg.clearRemove = func(path string) error {
			if deny && path == blocked {
				return syscall.EACCES
			}
			return os.Remove(path)
		}
	}
	j := openJ(t, dir, clock, config)
	j.Add(jrec(clock, 1))
	j.Add(jrec(clock, 2))
	j.Flush()
	s := New(DefaultConfig())
	s.Journal = j
	r := httptest.NewRecorder()
	s.StatusHandler().ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/v1/journal/clear", nil))
	if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "1 条记录") {
		t.Fatalf("partial clear returned %d %q", r.Code, r.Body.String())
	}
	if st := j.Stats(); st.Records != 0 || st.ClearResidual == nil || st.ClearResidual.Records != 1 || st.ClearResidual.Bytes == 0 {
		t.Fatalf("unexpected clear stats: %+v, residual %+v", st, st.ClearResidual)
	}
	if _, err := os.Stat(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, segName(2))); !os.IsNotExist(err) {
		t.Fatalf("successfully deleted segment remains: %v", err)
	}
	j.Add(jrec(clock, 3))
	j.Close()

	reopened := openJ(t, dir, clock, config)
	if p, _ := reopened.Query(JournalQuery{}); len(p.Records) != 1 || p.Records[0].ID != 3 ||
		p.Stats.ClearResidual == nil || p.Stats.ClearResidual.Records != 1 {
		t.Fatalf("unexpected records or residual after restart: %+v, residual %+v", p, p.Stats.ClearResidual)
	}
	deny = false
	s.Journal = reopened
	r = httptest.NewRecorder()
	s.StatusHandler().ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/v1/journal/clear", nil))
	var response struct {
		Cleared int          `json:"cleared"`
		Stats   JournalStats `json:"stats"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &response); err != nil || r.Code != http.StatusOK ||
		response.Cleared != 2 || response.Stats.ClearResidual != nil || response.Stats.Records != 0 {
		t.Fatalf("retry returned %d %q", r.Code, r.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, journalClearMarker)); !os.IsNotExist(err) {
		t.Fatalf("clear marker kept after successful retry: %v", err)
	}
}

func TestJournalClearDoesNotBlockNewAdds(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	entered, resume := make(chan struct{}), make(chan struct{})
	j := openJ(t, dir, clock, func(cfg *JournalConfig) {
		cfg.clearRemove = func(path string) error {
			close(entered)
			<-resume
			return os.Remove(path)
		}
	})
	j.Add(jrec(clock, 1))
	j.Flush()
	done := make(chan journalClearResult, 1)
	go func() { done <- j.clear() }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("clear did not reach unlink")
	}
	added := make(chan struct{})
	go func() {
		j.Add(jrec(clock, 2))
		close(added)
	}()
	select {
	case <-added:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("unlink blocked Add")
	}
	closed := make(chan struct{})
	go func() {
		j.Close()
		close(closed)
	}()
	close(resume)
	if result := <-done; result.cleared != 1 || result.failure() != "" {
		t.Fatalf("clear result: %+v", result)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close blocked after clear finished")
	}
	reopened := openJ(t, dir, clock, nil)
	if p, _ := reopened.Query(JournalQuery{}); len(p.Records) != 1 || p.Records[0].ID != 2 {
		t.Fatalf("post-clear write missing: %+v", p.Records)
	}
}

func TestClearResidualNamesOff(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	path := filepath.Join(dir, segName(1))
	deny := func(p string) error {
		if p == path {
			return syscall.EACCES
		}
		return os.Remove(p)
	}
	cfg := JournalConfig{Dir: dir, Now: clock.Now, RecordNames: true, clearRemove: deny}
	j, err := OpenJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	j.Add(jrec(clock, 1))
	j.Flush()
	if r := j.clear(); r.residual.Records != 1 {
		t.Fatalf("residual %+v", r)
	}
	j.Add(jrec(clock, 2))
	j.Close()
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "host1.example.com") {
		t.Fatal("missing original name", err)
	}
	cfg.RecordNames = false
	for i := 0; i < 2; i++ {
		j, err = OpenJournal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p, err := j.Query(JournalQuery{})
		j.Close()
		if err != nil || len(p.Records) != 1 || p.Records[0].ID != 2 || p.Records[0].Name != "" {
			t.Fatal("post-clear record changed", err)
		}
		data, err = os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "example.com") {
			t.Fatal("residual still contains a name", err)
		}
		if _, err = os.Stat(filepath.Join(dir, journalClearMarker)); err != nil {
			t.Fatal("boundary gone", err)
		}
	}
}

func TestExpiredUndeletableNamesOff(t *testing.T) {
	clock := &fakeClock{t: jT0}
	dir := t.TempDir()
	j := openJ(t, dir, clock, func(cfg *JournalConfig) { cfg.RecordNames = true })
	j.Add(jrec(clock, 1))
	j.Close()
	clock.Add(DefaultJournalMaxAge + time.Hour)
	blocked := filepath.Join(dir, segName(1))
	j = openJ(t, dir, clock, func(cfg *JournalConfig) {
		cfg.clearRemove = func(p string) error {
			if p == blocked {
				return syscall.EACCES
			}
			return os.Remove(p)
		}
	})
	if q, err := j.Query(JournalQuery{}); err != nil || len(q.Records) != 0 {
		t.Fatal("expired row visible", err)
	}
	data, err := os.ReadFile(blocked)
	if err != nil || strings.Contains(string(data), "example.com") {
		t.Fatal("expired segment still contains a name", err)
	}
}
