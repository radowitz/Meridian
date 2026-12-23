package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/store"
)

func TestStatusUnlockHistory(t *testing.T) {
	s := newTest(t)
	status := func() statusUnlockJob {
		t.Helper()
		rr := do(s, http.MethodGet, "/api/status", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("status: %d %s", rr.Code, rr.Body.String())
		}
		var v statusView
		var raw struct {
			Jobs map[string]map[string]json.RawMessage `json:"jobs"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if flag := string(raw.Jobs["unlock"]["has_done"]); flag != "true" && flag != "false" {
			t.Fatalf("expected a boolean has_done in unlock job: %s", rr.Body.String())
		}
		if raw.Jobs["lists"]["has_done"] != nil || raw.Jobs["mesh"]["has_done"] != nil || raw.Jobs["unlock"]["items"] != nil {
			t.Fatalf("unexpected job fields: %s", rr.Body.String())
		}
		return v.Jobs.Unlock
	}
	if got := status(); got.State != "none" || got.HasDone {
		t.Fatalf("empty history: %+v", got)
	}
	start := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	finish := start.Add(time.Hour)
	doc := probeJobsDoc{Jobs: []probeJob{
		{ID: "old", State: jobDone, CreatedAt: start, Items: []probeJobItem{{Evidence: "kept in detail"}}},
		{ID: "new", State: jobCancelled, CreatedAt: start, FinishedAt: &finish, Error: "cancelled"},
	}}
	if err := s.saveJobs(doc); err != nil {
		t.Fatal(err)
	}
	want := statusUnlockJob{statusJob: statusJob{
		ID: "new", State: jobCancelled, StartedAt: start.Format(time.RFC3339), FinishedAt: finish.Format(time.RFC3339), Error: "cancelled",
	}, HasDone: true}
	if got := status(); got != want {
		t.Fatalf("latest cancelled: got %+v, want %+v", got, want)
	}
	s.job = &jobHandle{id: "new"}
	want.State, want.Running = jobRunning, true
	if got := status(); got != want {
		t.Fatalf("running override: got %+v, want %+v", got, want)
	}
	s.job = &jobHandle{id: "different"}
	want.statusJob = statusJob{ID: "different", State: jobRunning, Running: true}
	if got := status(); got != want {
		t.Fatalf("different running job: got %+v, want %+v", got, want)
	}
	s.job = nil

	rr := do(s, http.MethodGet, "/api/unlock/jobs/old", nil)
	var detail struct {
		Job probeJob `json:"job"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil || rr.Code != http.StatusOK ||
		len(detail.Job.Items) != 1 || detail.Job.Items[0].Evidence != "kept in detail" {
		t.Fatalf("detail: %d %s", rr.Code, rr.Body.String())
	}
	for i := 0; i < maxProbeJobs-1; i++ {
		doc.Jobs = append(doc.Jobs, probeJob{ID: fmt.Sprintf("later-%d", i), State: jobRunning, CreatedAt: start})
	}
	if err := s.saveJobs(doc); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.markInterrupted("")
	s.mu.Unlock()
	if got := status(); got.State != jobInterrupted || got.ID != "later-8" || got.HasDone || got.Running {
		t.Fatalf("truncated history and restart cleanup: %+v", got)
	}
	if rr := do(s, http.MethodGet, "/api/unlock/jobs/old", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("evicted detail: %d %s", rr.Code, rr.Body.String())
	}
	if err := s.saveJobs(probeJobsDoc{}); err != nil {
		t.Fatal(err)
	}
	if got := status(); got.State != "none" || got.HasDone {
		t.Fatalf("cleared history: %+v", got)
	}
}

func TestUnlockHistoryLegacyAndOtherWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meridian.db")
	external, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer external.Close()
	external.SetMaxOpenConns(1)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := external.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const complete = `{"jobs":[{"id":"legacy","state":"done","items":[{"state":"done"}]}]}`
	const cancelled = `{"jobs":[{"id":"replacement","state":"cancelled","items":[{"state":"done"}]}]}`
	exec(`CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
	exec(`INSERT INTO kv VALUES (?, ?)`, probeJobsKey, complete)
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &Server{Store: st, DataDir: dir}
	assert := func(wantID string, wantDone bool) {
		t.Helper()
		got := s.unlockJobStatus()
		if got.ID != wantID || got.HasDone != wantDone {
			t.Fatalf("got %+v, want job %q with has_done=%t", got, wantID, wantDone)
		}
	}
	dataVersion := func() int64 {
		t.Helper()
		var n int64
		if err := external.QueryRow(`PRAGMA data_version`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := dataVersion()
	for i := 0; i < 2; i++ {
		if rr := do(s, http.MethodGet, "/api/status", nil); rr.Code != http.StatusOK {
			t.Fatalf("status: %d %s", rr.Code, rr.Body.String())
		}
		assert("legacy", true)
	}
	if got := dataVersion(); got != before {
		t.Fatalf("status changed the legacy database: version %d -> %d", before, got)
	}
	if err := st.Put(probeJobsKey, cancelled); err != nil {
		t.Fatal(err)
	}
	assert("replacement", false)
	exec(`INSERT OR REPLACE INTO kv VALUES (?, ?)`, probeJobsKey, complete)
	assert("legacy", true)
	exec(`UPDATE kv SET key = 'renamed' WHERE key = ?`, probeJobsKey)
	assert("", false)
	exec(`UPDATE kv SET key = ? WHERE key = 'renamed'`, probeJobsKey)
	assert("legacy", true)
	for _, damaged := range []string{
		`{"jobs":[{"id":"broken","state":"done","items":7}]}`,
		`{"jobs":[{"id":"broken","state":"done","created_at":"invalid"}]}`,
		`{"jobs":[{"state":"done"}],`,
	} {
		exec(`UPDATE kv SET value = ? WHERE key = ?`, damaged, probeJobsKey)
		assert("", false)
	}
	exec(`UPDATE kv SET value = ? WHERE key = ?`, complete, probeJobsKey)
	assert("legacy", true)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	s = &Server{Store: reopened, DataDir: dir}
	assert("legacy", true)
	exec(`DELETE FROM kv WHERE key = ?`, probeJobsKey)
	assert("", false)
}

func TestUnlockHistoryFailedWriteAndConcurrentReads(t *testing.T) {
	s := newTest(t)
	done := probeJobsDoc{Jobs: []probeJob{{ID: "done", State: jobDone}}}
	cancelled := probeJobsDoc{Jobs: []probeJob{{ID: "cancelled", State: jobCancelled}}}
	if err := s.saveJobs(done); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(s.DataDir, "meridian.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Force the otherwise successful history update and revision bump to
	// roll back when PutUnlockJobs cannot read the revision in its transaction.
	if _, err := db.Exec(`CREATE TRIGGER reject_revision AFTER UPDATE OF revision ON unlock_jobs_revision
		BEGIN DELETE FROM unlock_jobs_revision; END`); err != nil {
		t.Fatal(err)
	}
	if err := s.saveJobs(cancelled); err == nil {
		t.Fatal("expected a rolled-back save")
	}
	if got := s.unlockJobStatus(); got.ID != "done" || !got.HasDone {
		t.Fatalf("failed write published: %+v", got)
	}
	if doc := s.loadJobs(); len(doc.Jobs) != 1 || doc.Jobs[0].ID != "done" {
		t.Fatalf("failed write changed history: %+v", doc)
	}
	if _, err := db.Exec(`DROP TRIGGER reject_revision`); err != nil {
		t.Fatal(err)
	}

	// A second store instance writes the same row without touching the API
	// cache. Each reader must see a complete projection from either version.
	writer, err := store.Open(filepath.Join(s.DataDir, "meridian.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	rawDone, err := json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			if err := s.saveJobs(cancelled); err != nil {
				t.Error(err)
				return
			}
			if err := writer.Put(probeJobsKey, string(rawDone)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			got := s.unlockJobStatus()
			switch {
			case got.ID == "done" && got.State == jobDone && got.HasDone:
			case got.ID == "cancelled" && got.State == jobCancelled && !got.HasDone:
			default:
				t.Errorf("inconsistent summary: %+v", got)
				return
			}
		}
	}()
	wg.Wait()
	if err := s.saveJobs(cancelled); err != nil {
		t.Fatal(err)
	}
	if got := s.unlockJobStatus(); got.ID != "cancelled" || got.HasDone {
		t.Fatalf("retry after failed save: %+v", got)
	}
}
