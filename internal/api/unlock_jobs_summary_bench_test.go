package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/defaults"
	"github.com/radowitz/meridian/internal/probe"
	"github.com/radowitz/meridian/internal/store"
	"github.com/radowitz/meridian/internal/unlock"
)

func BenchmarkStatusUnlockHistory(b *testing.B) {
	dir := b.TempDir()
	st, err := store.Open(filepath.Join(dir, "meridian.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	if err := st.Save(defaults.Example()); err != nil {
		b.Fatal(err)
	}
	s := &Server{Store: st, DataDir: dir}
	start := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	finish := start.Add(time.Second)
	doc := probeJobsDoc{Seq: 10}
	for i := 0; i < 10; i++ {
		job := probeJob{ID: fmt.Sprintf("job-%d", i), Kind: unlock.KindScheduled, State: jobDone, CreatedAt: start, FinishedAt: &finish}
		if i == 9 {
			job.State = jobCancelled
		}
		items := 33
		if i < 2 {
			items++
		}
		for j := 0; j < items; j++ {
			item := probeJobItem{
				Service: "netflix", ServiceName: "Netflix", ExitID: fmt.Sprintf("exit-%d", j%16), ExitRegion: "HK",
				Family: unlock.FamilyIPv4, State: itemDone, StartedAt: &start, FinishedAt: &finish,
				Category: probe.CatUnlocked, Grade: probe.GradeOf(probe.CatUnlocked), Validation: probe.Validation,
				Region: "HK", Status: 200, Egress: "confirmed", EgressIP: "192.0.2.17", EgressBasis: "trace",
				EgressIface: "wg-hk", Group: "global-video", GroupMode: "auto", InGroup: true,
				ActiveExit: "exit-0", Ingest: "accepted", Owners: []string{"netflix"},
				IngestBy: map[string]string{"netflix": "accepted"}, Identity: strings.Repeat("a", 64), Seq: int64(i + 1),
				Parts: []probe.Part{{Platform: "main", Primary: true, Category: probe.CatUnlocked, Grade: probe.GradeOf(probe.CatUnlocked)}},
			}
			job.Items = append(job.Items, item)
		}
		doc.Jobs = append(doc.Jobs, job)
	}
	// Scale the evidence strings to the observed production payload size.
	raw, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	evidence := strings.Repeat("x", (277000-len(raw))/332-len(`,"evidence":""`))
	for i := range doc.Jobs {
		for j := range doc.Jobs[i].Items {
			doc.Jobs[i].Items[j].Evidence = evidence
		}
	}
	raw, err = json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	if err := st.Put("unlock_jobs", string(raw)); err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	poll := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		s.getStatus(rr, req)
		if rr.Code != 200 {
			b.Fatalf("status poll: %d %s", rr.Code, rr.Body.String())
		}
		return rr
	}
	var v statusView
	if err := json.Unmarshal(poll().Body.Bytes(), &v); err != nil || v.Jobs.Unlock.ID != "job-9" || v.Jobs.Unlock.State != jobCancelled {
		b.Fatalf("status poll: %+v %v", v.Jobs.Unlock, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		poll()
	}
	b.ReportMetric(float64(len(raw)), "history-B")
}
