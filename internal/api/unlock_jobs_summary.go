package api

import (
	"sync"
	"time"

	"github.com/radowitz/meridian/internal/store"
)

type statusUnlockJob struct {
	statusJob
	HasDone bool `json:"has_done"`
}

type probeJobsSummaryCache struct {
	mu       sync.Mutex
	store    *store.Store
	revision int64
	status   statusUnlockJob
}

func summarizeProbeJobs(doc probeJobsDoc) statusUnlockJob {
	out := statusUnlockJob{statusJob: statusJob{State: "none"}}
	if len(doc.Jobs) == 0 {
		return out
	}
	latest := doc.Jobs[len(doc.Jobs)-1]
	out.statusJob = statusJob{
		State: latest.State, ID: latest.ID, StartedAt: latest.CreatedAt.Format(time.RFC3339), Error: latest.Error,
	}
	if latest.FinishedAt != nil {
		out.FinishedAt = latest.FinishedAt.Format(time.RFC3339)
	}
	for _, job := range doc.Jobs {
		if job.State == jobDone {
			out.HasDone = true
			break
		}
	}
	return out
}

func (s *Server) storedUnlockJobStatus() statusUnlockJob {
	cache := &s.probeJobsSummary
	cache.mu.Lock()
	defer cache.mu.Unlock()
	known := int64(-1)
	if cache.store == s.Store {
		known = cache.revision
	}
	revision, raw, err := s.Store.UnlockJobsSince(known)
	if err != nil {
		return summarizeProbeJobs(probeJobsDoc{})
	}
	if revision != known {
		cache.store, cache.revision, cache.status = s.Store, revision, summarizeProbeJobs(decodeProbeJobs(raw))
	}
	return cache.status
}

func (s *Server) unlockJobStatus() statusUnlockJob {
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	out := s.storedUnlockJobStatus()
	if s.job != nil && s.job.id != "" {
		if out.ID != s.job.id {
			out.statusJob = statusJob{ID: s.job.id}
		}
		out.State = jobRunning
		out.Running = true
	}
	return out
}
