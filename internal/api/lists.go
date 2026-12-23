package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/model"
)

// List sources and "update now". The policy is part of the topology
// settings (list_source); an update runs on the host through the agent's
// fixed list action (hostexec /v1/lists): the panel sends the policy, the
// kinds and the category / keyword names compiled from the topology, never
// a URL or path. See docs/architecture.md「名单源」.

// ListsRuntime is the host agent's list action (hostexec.Client in main).
type ListsRuntime interface {
	UpdateLists(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error)
	ListsStatus(ctx context.Context) (lists.Status, error)
}

const (
	listsJobKey      = "lists_last_job"
	listsScheduleKey = "lists_schedule"

	codeUpdateRunning   = "update_running"
	codeHostUnavailable = "host_unavailable"
	codeInvalidLists    = "invalid_lists"
	codeInvalidField    = "invalid_field"
)

// listsJob is one "update now". State: running, done (the agent ran the
// update; see Report for each list) or failed (the agent was unreachable,
// busy or refused; nothing was changed by this job).
type listsJob struct {
	ID         string        `json:"id"`
	State      string        `json:"state"`
	Scheduled  bool          `json:"scheduled,omitempty"`
	Policy     lists.Policy  `json:"policy"`
	Lists      []string      `json:"lists"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt *time.Time    `json:"finished_at,omitempty"`
	Report     *lists.Report `json:"report,omitempty"`
	Error      string        `json:"error,omitempty"`
}

func (s *Server) registerLists(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/lists", s.getLists)
	mux.HandleFunc("PUT /api/lists/policy", s.putListsPolicy)
	mux.HandleFunc("PUT /api/lists/schedule", s.putListsSchedule)
	mux.HandleFunc("POST /api/lists/update", s.postListsUpdate)
	mux.HandleFunc("POST /api/lists/force-update", s.postListsForceUpdate)
	mux.HandleFunc("GET /api/lists/job", s.getListsJob)
	mux.HandleFunc("GET /api/lists/status", s.getListsStatus)
}

func writeListsErr(w http.ResponseWriter, status int, code, field, msg string) {
	body := map[string]any{"error": msg, "code": code}
	if field != "" {
		body["field"] = field
	}
	writeJSON(w, status, body)
}

func (s *Server) listsView(t model.Topology) map[string]any {
	p := lists.Effective(t.Settings.ListSource)
	var order []string
	for _, src := range lists.Order(p) {
		order = append(order, src.Name)
	}
	kws := compile.KeywordSpecs(t)
	if kws == nil {
		kws = []lists.Keyword{}
	}
	return map[string]any{
		"policy":   p,
		"saved":    t.Settings.ListSource != "",
		"policies": lists.Policies,
		"order":    order,
		// Compiled-in defaults; the host may override the domestic bases
		// (MERIDIAN_*_BASE_URL on meridian-host). Attempts in a report
		// carry the URLs actually used.
		"sources": []lists.Source{lists.Domestic, lists.Overseas},
		"lists": map[string]any{
			"geosite":  compile.GeositeNames(t),
			"keywords": kws,
			"chnroute": []string{"chnroute4", "chnroute6"},
		},
		"host_available": s.Lists != nil,
		"job":            s.currentListsJob(),
		"schedule":       s.readListsSchedule(),
	}
}

func (s *Server) getLists(w http.ResponseWriter, r *http.Request) {
	t, err := s.topology()
	if err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.listsView(t))
}

func (s *Server) putListsPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Policy string `json:"policy"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeListsErr(w, http.StatusBadRequest, codeBadRequest, "", "请求格式错误")
		return
	}
	p, ok := lists.ParsePolicy(body.Policy)
	if !ok {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidField, "policy", "policy 只能是 domestic、overseas 或 automatic")
		return
	}
	if _, err := s.topology(); err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	if _, err := s.Store.Update(func(t *model.Topology) (bool, error) {
		if t.Settings.ListSource == string(p) {
			return false, nil
		}
		t.Settings.ListSource = string(p)
		return true, nil
	}); err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	t, err := s.topology()
	if err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.listsView(t))
}

// postListsUpdate starts one update on the host and answers 202 with the
// job; poll GET /api/lists/job until state is not "running".
func (s *Server) postListsUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Lists  []string `json:"lists"`
		Policy string   `json:"policy"`
	}
	// An empty body means: both kinds, the saved policy.
	if err := decodeOptional(r, &body); err != nil {
		writeListsErr(w, http.StatusBadRequest, codeBadRequest, "", "请求格式错误")
		return
	}
	seen := map[string]bool{}
	for _, k := range body.Lists {
		if (k != lists.KindGeosite && k != lists.KindChnroute) || seen[k] {
			writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidField, "lists", "lists 只能是 geosite、chnroute，且不能重复")
			return
		}
		seen[k] = true
	}
	if s.Lists == nil {
		writeListsErr(w, http.StatusServiceUnavailable, codeHostUnavailable, "", hostexec.ErrUnavailable.Error())
		return
	}
	t, err := s.topology()
	if err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	policy := lists.Effective(t.Settings.ListSource)
	if body.Policy != "" {
		p, ok := lists.ParsePolicy(body.Policy)
		if !ok {
			writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidField, "policy", "policy 只能是 domestic、overseas 或 automatic")
			return
		}
		policy = p
	}
	kinds := body.Lists
	if len(kinds) == 0 {
		kinds = []string{lists.KindGeosite, lists.KindChnroute}
	}
	req, err := prepareListsRequest(t, policy, kinds)
	if err != nil {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidLists, "", "拓扑里的名单无法提交给宿主："+err.Error())
		return
	}
	s.listsMu.Lock()
	if s.listsJob != nil && s.listsJob.State == "running" {
		job := *s.listsJob
		s.listsMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "名单更新已在进行", "code": codeUpdateRunning, "job": job})
		return
	}
	job := s.startListsJobLocked(req, false, time.Now().UTC())
	s.listsMu.Unlock()
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

// Decode exactly five unique fields. A client cannot supply an evidence
// digest, a URL, a policy, or a second target.
func decodeListsForce(w http.ResponseWriter, r *http.Request) (string, lists.ForceShrink, bool) {
	var id string
	var f lists.ForceShrink
	fields := map[string]any{"job_id": &id, "list": &f.List, "source": &f.Source, "previous": &f.Previous, "candidate": &f.Candidate}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", f, false
	}
	for d.More() {
		tok, err := d.Token()
		key, _ := tok.(string)
		if err != nil || fields[key] == nil || d.Decode(fields[key]) != nil {
			return "", f, false
		}
		delete(fields, key)
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return "", f, false
	}
	return id, f, d.Decode(new(any)) == io.EOF && len(fields) == 0 && id != "" && f.Valid()
}

func (s *Server) postListsForceUpdate(w http.ResponseWriter, r *http.Request) {
	id, f, ok := decodeListsForce(w, r)
	if !ok {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidField, "", "请指定上次更新任务、一份名单、一个来源和确认的条数")
		return
	}
	if s.Lists == nil {
		writeListsErr(w, http.StatusServiceUnavailable, codeHostUnavailable, "", hostexec.ErrUnavailable.Error())
		return
	}
	s.listsMu.Lock()
	defer s.listsMu.Unlock()
	last := s.currentListsJobLocked()
	if last != nil && last.State == "running" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "名单更新已在进行", "code": codeUpdateRunning, "job": last})
		return
	}
	if last == nil || last.State != "done" || last.ID != id || last.Report == nil {
		writeListsErr(w, http.StatusConflict, "stale_job", "", "上次更新记录已失效，请刷新后重新确认")
		return
	}
	confirmed, ok := last.Report.Confirmation(f)
	if !ok || !slices.Contains(last.Lists, f.Kind()) {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidLists, "", "名单、来源或条数与上次拦截的记录不符，请刷新后重新确认")
		return
	}
	t, err := s.topology()
	if err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	req, err := prepareListsRequest(t, lists.Policy(f.Source), []string{f.Kind()})
	if err != nil {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidLists, "", err.Error())
		return
	}
	if f.Kind() == lists.KindGeosite {
		name := strings.TrimPrefix(f.List, "geosite:")
		if !slices.Contains(req.Geosite, name) {
			writeListsErr(w, http.StatusConflict, "stale_job", "", "该名单已不在当前配置中，请先正常更新名单")
			return
		}
		req.Geosite = []string{name}
	}
	req.Force = &confirmed
	// Consume the confirmation before dispatch, even across a panel restart.
	if err := s.Store.Put(listsJobKey, "null"); err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	job := s.startListsJobLocked(req, false, time.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func prepareListsRequest(t model.Topology, policy lists.Policy, kinds []string) (hostexec.ListsRequest, error) {
	req := hostexec.ListsRequest{RequestID: "lists-" + randHex(8), Policy: string(policy), Lists: kinds}
	for _, k := range kinds {
		if k == lists.KindGeosite {
			req.Geosite = compile.GeositeNames(t)
			req.Keywords = compile.KeywordSpecs(t)
		}
	}
	return req, hostexec.ValidateLists(req)
}

func (s *Server) startListsJobLocked(req hostexec.ListsRequest, scheduled bool, now time.Time) listsJob {
	job := &listsJob{ID: req.RequestID, State: "running", Scheduled: scheduled, Policy: lists.Policy(req.Policy), Lists: req.Lists, StartedAt: now}
	s.listsJob = job
	snapshot := *job
	go s.runListsJob(job, req)
	return snapshot
}

type listsSchedule struct {
	IntervalHours int        `json:"interval_hours"`
	NextAt        *time.Time `json:"next_at,omitempty"`
}

func (s *Server) readListsSchedule() listsSchedule {
	raw, ok, err := s.Store.Get(listsScheduleKey)
	var schedule listsSchedule
	if err != nil || !ok || json.Unmarshal([]byte(raw), &schedule) != nil {
		return listsSchedule{}
	}
	return schedule
}

func (s *Server) saveListsSchedule(schedule listsSchedule) error {
	raw, err := json.Marshal(schedule)
	if err != nil {
		return err
	}
	return s.Store.Put(listsScheduleKey, string(raw))
}

func (s *Server) putListsSchedule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IntervalHours *int `json:"interval_hours"`
	}
	if err := decodeStrict(w, r, &body, []string{"interval_hours"}, nil, false); err != nil {
		writeResErr(w, err)
		return
	}
	if body.IntervalHours == nil || *body.IntervalHours < 0 || *body.IntervalHours > 168 {
		writeListsErr(w, http.StatusUnprocessableEntity, codeInvalidField, "interval_hours", "更新间隔须为 1 至 168 小时，填 0 表示关闭")
		return
	}
	s.listsMu.Lock()
	schedule := s.readListsSchedule()
	var err error
	if schedule.IntervalHours != *body.IntervalHours {
		schedule = listsSchedule{IntervalHours: *body.IntervalHours}
		if schedule.IntervalHours > 0 {
			next := time.Now().UTC().Add(time.Duration(schedule.IntervalHours) * time.Hour)
			schedule.NextAt = &next
		}
		err = s.saveListsSchedule(schedule)
	}
	s.listsMu.Unlock()
	if err != nil {
		writeListsErr(w, http.StatusInternalServerError, "storage_error", "", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": schedule})
}

func (s *Server) RunListsScheduler(ctx context.Context) {
	if s.Lists == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		default:
			s.runDueLists(time.Now().UTC())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) runDueLists(now time.Time) {
	s.listsMu.Lock()
	defer s.listsMu.Unlock()
	schedule := s.readListsSchedule()
	if schedule.IntervalHours <= 0 || schedule.NextAt == nil || now.Before(*schedule.NextAt) ||
		(s.listsJob != nil && s.listsJob.State == "running") {
		return
	}
	t, err := s.topology()
	if err != nil {
		return
	}
	req, err := prepareListsRequest(t, lists.Effective(t.Settings.ListSource), []string{lists.KindGeosite, lists.KindChnroute})
	if err != nil {
		return
	}
	next := now.Add(time.Duration(schedule.IntervalHours) * time.Hour)
	schedule.NextAt = &next
	if s.saveListsSchedule(schedule) == nil {
		s.startListsJobLocked(req, true, now)
	}
}

func (s *Server) runListsJob(job *listsJob, req hostexec.ListsRequest) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	rep, err := s.Lists.UpdateLists(ctx, req)
	now := time.Now().UTC()
	s.listsMu.Lock()
	done := *job
	s.listsMu.Unlock()
	done.FinishedAt = &now
	switch {
	case err != nil && rep.StartedAt.IsZero():
		done.State, done.Error = "failed", err.Error()
	default:
		r := rep
		done.State, done.Report = "done", &r
		if err != nil {
			done.Error = err.Error()
		}
	}
	// Persist before the job reads as finished, so a poller that sees
	// "done" and acts next never races this write.
	if b, err := json.Marshal(done); err == nil {
		_ = s.Store.Put(listsJobKey, string(b))
	}
	s.listsMu.Lock()
	*job = done
	s.listsMu.Unlock()
}

// currentListsJob is the running or last finished job (nil if none).
func (s *Server) currentListsJob() *listsJob {
	s.listsMu.Lock()
	defer s.listsMu.Unlock()
	return s.currentListsJobLocked()
}

func (s *Server) currentListsJobLocked() *listsJob {
	var j listsJob
	if s.listsJob != nil {
		j = *s.listsJob
	} else {
		raw, ok, err := s.Store.Get(listsJobKey)
		if err != nil || !ok || json.Unmarshal([]byte(raw), &j) != nil || j.ID == "" {
			return nil
		}
	}
	if j.State == "done" && j.Report != nil {
		rep := j.Report.WithShrinks()
		j.Report = &rep
	}
	return &j
}

func (s *Server) getListsJob(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"job": s.currentListsJob()})
}

// getListsStatus is the host's own record: the live version of every list
// (source, URL, time, count) and the last update, whoever started it.
func (s *Server) getListsStatus(w http.ResponseWriter, r *http.Request) {
	if s.Lists == nil {
		writeListsErr(w, http.StatusServiceUnavailable, codeHostUnavailable, "", hostexec.ErrUnavailable.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st, err := s.Lists.ListsStatus(ctx)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, hostexec.ErrUnavailable) {
			code = http.StatusServiceUnavailable
		}
		writeListsErr(w, code, codeHostUnavailable, "", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": st})
}
