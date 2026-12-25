package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/model"
)

type ruleSetTestHost struct {
	calls  atomic.Int32
	run    func(context.Context, hostexec.ListsRequest) (lists.Report, error)
	status func() (lists.Status, error)
}

func (h *ruleSetTestHost) UpdateLists(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
	h.calls.Add(1)
	return h.run(ctx, req)
}

func (h *ruleSetTestHost) ListsStatus(context.Context) (lists.Status, error) {
	if h.status != nil {
		return h.status()
	}
	return lists.Status{}, nil
}

func confirmedRuleSetTestDNS() (lists.Status, error) {
	return lists.Status{DNSReload: &lists.DNSReload{LoadedDigest: "confirmed", Last: &lists.DNSReloadResult{
		At: time.Now().UTC(), OK: true, SmartDNSOK: true,
	}}}, nil
}

func ruleSetApplyFixture(t *testing.T, referenced, other []string) (*Server, *lists.Updater) {
	t.Helper()
	s, root, _ := installTest(t)
	dir := filepath.Join(root, "var/lib/meridian")
	s.RuleSetDir = filepath.Join(dir, lists.RuleSetSubdir)
	addRuleSets(t, s, append(append([]string{}, referenced...), other...)...)
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		for _, id := range referenced {
			tp.Rules = append(tp.Rules, model.Rule{ID: "reject-" + id, Name: id, Manual: true, Enabled: true,
				MatchType: model.MatchRuleSet, RuleSet: id, TargetAction: model.ActionReject})
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range append(append([]string{}, referenced...), other...) {
		if err := s.activateContent(id, []byte("suffix "+id+".example.net\n"), "text", nil, nil, nil, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	return s, &lists.Updater{Dir: dir, Manifest: filepath.Join(root, lists.ManifestPath),
		LoadNFT: func(context.Context, string) error { return nil }}
}

func waitRuleSetApply(t *testing.T, s *Server) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		st := s.rs()
		st.mu.Lock()
		busy := st.applying || st.confirming > 0 || len(st.fetching) > 0 || st.bulk != nil && st.bulk.State == "running"
		st.mu.Unlock()
		if !busy {
			return
		}
	}
	t.Fatal("rule set update did not finish")
}

func requestRuleSetUpdate(t *testing.T, s *Server, id string) {
	t.Helper()
	rr := do(s, http.MethodPost, "/api/rule-sets/"+id+"/update", nil)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("update %s: %d %s", id, rr.Code, rr.Body)
	}
}

func TestRuleSetApplyRepairsOtherSubscriptions(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"trigger", "busy", "missing", "failed"}, []string{"unused"})
	s.updateRSStatus("busy", func(st *RuleSetStatus) {
		st.Applied = "宿主没有执行（名单更新已在进行，本次没有执行）：下次安装或名单更新时生效"
	})
	s.updateRSStatus("failed", func(st *RuleSetStatus) { st.LastError, st.Failures = "HTTP 404", 1 })
	if err := os.Remove(filepath.Join(s.RuleSetDir, "missing.txt")); err != nil {
		t.Fatal(err)
	}
	host := &ruleSetTestHost{status: confirmedRuleSetTestDNS, run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
		return updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)}), nil
	}}
	s.Lists = host
	s.RuleSetFetch = func(RuleSetFetchOptions) RuleSetFetcher {
		return &fakeFetch{body: map[string]string{"https://rules.example.org/trigger.list": "DOMAIN-SUFFIX,trigger.example.net\n"}}
	}

	requestRuleSetUpdate(t, s, "trigger")
	waitRuleSetApply(t, s)
	if st := s.loadRSStatus()["trigger"]; !strings.Contains(st.Applied, "先安装") {
		t.Fatalf("no installed manifest: %+v", st)
	}
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
		t.Fatalf("install: %d %s", rr.Code, rr.Body)
	}
	tp, _ := s.topology()
	rs, _ := tp.RuleSetByID("trigger")
	s.startFetch(tp, rs, true, false) // identical scheduled download
	waitRuleSetApply(t, s)
	if host.calls.Load() != 1 {
		t.Fatalf("scheduled no-op caused a reload: %d requests", host.calls.Load())
	}

	requestRuleSetUpdate(t, s, "trigger") // same bytes, explicit retry
	waitRuleSetApply(t, s)
	requestRuleSetUpdate(t, s, "trigger") // successful identical content
	waitRuleSetApply(t, s)
	if host.calls.Load() != 2 {
		t.Fatalf("want exactly one manual retry: %d requests", host.calls.Load())
	}
	rr := do(s, http.MethodGet, "/api/rule-sets", nil)
	var result struct {
		Rows []struct {
			Set    model.RuleSet `json:"rule_set"`
			Status RuleSetStatus
		} `json:"rule_sets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &result); rr.Code != http.StatusOK || err != nil || len(result.Rows) != 5 {
		t.Fatalf("rule set list: %d %s (%v)", rr.Code, rr.Body, err)
	}
	for _, row := range result.Rows {
		want := row.Set.ID == "trigger" || row.Set.ID == "busy"
		if got := row.Status.Applied == rsApplied; got != want {
			t.Errorf("%s: applied %q, want success=%v", row.Set.ID, row.Status.Applied, want)
		}
	}
}

func TestRuleSetApplyPreservesConcurrentChanges(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"trigger", "changed", "edited", "stable"}, nil)
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
		t.Fatalf("install: %d %s", rr.Code, rr.Body)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	defer close(resume)
	host := &ruleSetTestHost{status: confirmedRuleSetTestDNS, run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
		close(entered)
		<-resume
		return updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)}), nil
	}}
	s.Lists = host
	s.RuleSetFetch = func(RuleSetFetchOptions) RuleSetFetcher {
		return &fakeFetch{body: map[string]string{"https://rules.example.org/trigger.list": "DOMAIN-SUFFIX,trigger.example.net\n"}}
	}
	requestRuleSetUpdate(t, s, "trigger")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("derive never started")
	}
	// Replace even identical bytes while the host call is in flight.
	if err := writeFileAtomic(filepath.Join(s.RuleSetDir, "changed.txt"), []byte("suffix changed.example.net\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		for i := range tp.RuleSets {
			if tp.RuleSets[i].ID == "edited" {
				tp.RuleSets[i].URL = "https://other.example.net/new.list"
			}
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	resume <- struct{}{}
	waitRuleSetApply(t, s)
	for id, st := range s.loadRSStatus() {
		if got, want := st.Applied == rsApplied, id == "trigger" || id == "stable"; got != want {
			t.Errorf("%s: applied %q, want success=%v", id, st.Applied, want)
		}
	}
}

func TestRuleSetApplyRejectsUnconfirmedReports(t *testing.T) {
	for _, tc := range []struct {
		name string
		rep  lists.Report
		err  error
	}{
		{name: "busy", err: hostexec.ErrListsBusy},
		{name: "bare ok", rep: lists.Report{OK: true}},
		{name: "nft failed", rep: lists.Report{Lists: []lists.ListResult{{List: "rules", Kind: lists.KindRules, Error: "nft rejected"}}}},
		{name: "transport failed", rep: lists.Report{OK: true}, err: errors.New("response interrupted")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := ruleSetApplyFixture(t, []string{"trigger", "other"}, nil)
			if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
				t.Fatalf("install: %d %s", rr.Code, rr.Body)
			}
			host := &ruleSetTestHost{run: func(context.Context, hostexec.ListsRequest) (lists.Report, error) {
				return tc.rep, tc.err
			}}
			s.Lists = host
			before := s.loadRSStatus()["other"].Applied
			if err := s.activateContent("trigger", []byte("suffix next.example.net\n"), "text", nil, nil, nil, "", ""); err != nil {
				t.Fatal(err)
			}
			waitRuleSetApply(t, s)
			m := s.loadRSStatus()
			if host.calls.Load() != 1 || m["trigger"].Applied == rsApplied || m["trigger"].Applied == rsApplyPending || m["other"].Applied != before {
				t.Fatalf("calls=%d trigger=%+v other=%+v", host.calls.Load(), m["trigger"], m["other"])
			}
		})
	}
}

func TestRuleSetApplyBulkUsesOneHostRound(t *testing.T) {
	ids := []string{"one", "two", "three", "four", "five"}
	s, updater := ruleSetApplyFixture(t, ids, nil)
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
		t.Fatalf("install: %d %s", rr.Code, rr.Body)
	}
	host := &ruleSetTestHost{status: confirmedRuleSetTestDNS, run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
		return updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)}), nil
	}}
	s.Lists = host
	fetch := &fakeFetch{body: map[string]string{}}
	for _, id := range ids {
		fetch.body["https://rules.example.org/"+id+".list"] = "DOMAIN-SUFFIX,new-" + id + ".example.net\n"
	}
	s.RuleSetFetch = func(RuleSetFetchOptions) RuleSetFetcher { return fetch }
	if rr := do(s, http.MethodPost, "/api/rule-sets/update-all", nil); rr.Code != http.StatusAccepted {
		t.Fatalf("bulk update: %d %s", rr.Code, rr.Body)
	}
	waitRuleSetApply(t, s)
	if host.calls.Load() != 1 {
		t.Fatalf("want one derive for five subscriptions, got %d", host.calls.Load())
	}
	for id, st := range s.loadRSStatus() {
		if st.Applied != rsApplied {
			t.Errorf("%s: %+v", id, st)
		}
	}
}

func TestRuleSetApplyWaitsForDNSWithoutBlockingAnotherDerive(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"first", "second"}, nil)
	if rr := do(s, http.MethodPost, "/api/apply", []byte(`{"install":true}`)); rr.Code != http.StatusOK {
		t.Fatalf("install: %d %s", rr.Code, rr.Body)
	}
	var ready atomic.Bool
	pending, derived := make(chan struct{}, 2), make(chan struct{}, 2)
	host := &ruleSetTestHost{
		status: func() (lists.Status, error) {
			if ready.Load() {
				return confirmedRuleSetTestDNS()
			}
			select {
			case pending <- struct{}{}:
			default:
			}
			return lists.Status{DNSReload: &lists.DNSReload{Pending: true}}, nil
		},
		run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
			rep := updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)})
			rep.DNSRestart = "scheduled"
			derived <- struct{}{}
			return rep, nil
		},
	}
	s.Lists = host
	activate := func(id string) {
		t.Helper()
		if err := s.activateContent(id, []byte("suffix new-"+id+".example.net\n"), "text", nil, nil, nil, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for host activity")
		}
	}
	defer ready.Store(true)
	activate("first")
	wait(derived)
	wait(pending)
	activate("second")
	wait(derived)
	wait(pending)
	for id, st := range s.loadRSStatus() {
		if st.Applied == rsApplied {
			t.Errorf("%s confirmed before SmartDNS: %+v", id, st)
		}
	}
	ready.Store(true)
	waitRuleSetApply(t, s)
	for id, st := range s.loadRSStatus() {
		if st.Applied != rsApplied {
			t.Errorf("%s did not confirm: %+v", id, st)
		}
	}
}

func TestRuleSetApplyDNSRejectsUnconfirmedReload(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		status lists.Status
		err    error
	}{
		{name: "missing"},
		{name: "unreadable", err: errors.New("read failed")},
		{name: "stale", status: lists.Status{DNSReload: &lists.DNSReload{LoadedDigest: "old", Last: &lists.DNSReloadResult{
			At: now.Add(-time.Minute), OK: true, SmartDNSOK: true}}}},
		{name: "failed", status: lists.Status{DNSReload: &lists.DNSReload{Last: &lists.DNSReloadResult{At: now, Error: "restart failed"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTest(t)
			s.Lists = &ruleSetTestHost{status: func() (lists.Status, error) { return tc.status, tc.err }}
			if got := s.confirmRuleSetDNS(lists.Report{StartedAt: now, DNSRestart: "scheduled"}); got == "" {
				t.Fatal("unconfirmed reload accepted")
			}
		})
	}
}

func TestRuleSetApplyDoesNotConfuseRedactedSourceURLs(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"source"}, nil)
	s.Host = ruleSetInstallTestHost{updater}
	s.HostPreflight = &fakeHostPreflight{}
	setURL := func(query string) model.Topology {
		t.Helper()
		if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
			tp.RuleSets[0].URL = "https://rules.example.org/source.list?" + query
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
		topo, err := s.topology()
		if err != nil {
			t.Fatal(err)
		}
		return topo
	}
	topo := setURL("edition=first")
	if err := s.activateContent("source", []byte("suffix source.example.net\n"), "text", nil, nil, nil, "url", topo.RuleSets[0].URL); err != nil {
		t.Fatal(err)
	}
	opInstall(t, s)
	if !s.ruleSetAppliedCurrent(topo, "source") {
		t.Fatal("original source was not confirmed")
	}
	topo = setURL("edition=second")
	if s.ruleSetAppliedCurrent(topo, "source") {
		t.Fatal("an identical redacted URL confirmed the wrong subscription")
	}
	s.updateRSStatus("source", func(st *RuleSetStatus) { st.Subscription = "" })
	if s.ruleSetAppliedCurrent(topo, "source") {
		t.Fatal("legacy redacted source was accepted as evidence of a changed URL")
	}
	s.RuleSetFetch = func(RuleSetFetchOptions) RuleSetFetcher {
		return &fakeFetch{body: map[string]string{topo.RuleSets[0].URL: "DOMAIN-SUFFIX,source.example.net\n"}}
	}
	host := &ruleSetTestHost{status: confirmedRuleSetTestDNS, run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
		return updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)}), nil
	}}
	s.Lists = host
	requestRuleSetUpdate(t, s, "source")
	waitRuleSetApply(t, s)
	if !s.ruleSetAppliedCurrent(topo, "source") {
		t.Fatal("new source was not confirmed after its own verified download")
	}
}

type ruleSetInstallTestHost struct {
	updater *lists.Updater
}

func (h ruleSetInstallTestHost) Do(ctx context.Context, req hostexec.Request) (hostexec.Result, error) {
	result := hostexec.Result{OK: true}
	if req.Action == hostexec.ActionActivate {
		rep := h.updater.Run(ctx, lists.Request{Rules: true, Policy: lists.PolicyAutomatic})
		if !rep.OK {
			return hostexec.Result{Error: "derive failed"}, nil
		}
		result.Steps = append(result.Steps, hostexec.Step{Name: "restart meridian.service（meridian-up.sh）", OK: true})
		if req.Resources.DNS {
			result.Steps = append(result.Steps, hostexec.Step{Name: "restart smartdns.service", OK: true})
		}
	}
	return result, nil
}

func TestRuleSetApplyAfterGatewayInstall(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"installed"}, []string{"unused"})
	s.Host = ruleSetInstallTestHost{updater}
	s.HostPreflight = &fakeHostPreflight{}
	host := &ruleSetTestHost{run: func(context.Context, hostexec.ListsRequest) (lists.Report, error) {
		return lists.Report{}, errors.New("unexpected lists request from install")
	}}
	s.Lists = host
	opInstall(t, s)
	m := s.loadRSStatus()
	if m["installed"].Applied != rsApplied || m["unused"].Applied == rsApplied || host.calls.Load() != 0 {
		t.Fatalf("install reconciliation: calls=%d installed=%+v unused=%+v", host.calls.Load(), m["installed"], m["unused"])
	}
	topo, err := s.topology()
	if err != nil || !s.ruleSetAppliedCurrent(topo, "installed") || s.ruleSetAppliedCurrent(topo, "unused") {
		t.Fatalf("installed rule-set proof unavailable: %v", err)
	}

	if inst, err := s.applier(true).Installed(); err != nil || !inst.DNS {
		t.Fatalf("want DNS enabled in install fixture: %+v %v", inst, err)
	}
	s.updateRSStatus("installed", func(st *RuleSetStatus) { st.Applied = rsApplyUnknown })
	opInstall(t, s) // same config does not request a SmartDNS restart
	if m := s.loadRSStatus(); m["installed"].Applied != rsApplyUnknown || host.calls.Load() != 0 {
		t.Fatalf("unconfirmed resolver reload: calls=%d installed=%+v", host.calls.Load(), m["installed"])
	}
	s.updateRSStatus("installed", func(st *RuleSetStatus) { st.Applied = rsApplied })
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		for i := range tp.Rules {
			if tp.Rules[i].RuleSet == "installed" {
				tp.Rules[i].Enabled = false
			}
		}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	opInstall(t, s)
	if st := s.loadRSStatus()["installed"]; st.Applied != "" || st.AppliedManifest != "" || host.calls.Load() != 0 {
		t.Fatalf("obsolete success not cleared: %+v calls=%d", st, host.calls.Load())
	}
}

func TestRuleSetAdBlockExclusionPreview(t *testing.T) {
	s, _ := importServer(t)
	s.RuleSetFetch = func(RuleSetFetchOptions) RuleSetFetcher { return noFetch{} }
	rr := do(s, http.MethodPost, "/api/rule-sets", []byte(`{"name":"AdBlock","url":"https://raw.githubusercontent.com/dler-io/Rules/main/Clash/Provider/AdBlock.yaml"}`))
	var created struct {
		Set model.RuleSet `json:"rule_set"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); rr.Code != http.StatusCreated || err != nil ||
		created.Set.AdBlock == nil || !created.Set.AdBlock.SkipPCDN {
		t.Fatalf("create default AdBlock policy: %d %s (%v)", rr.Code, rr.Body, err)
	}
	waitRuleSetApply(t, s)
	id := created.Set.ID
	if err := s.activateContent(id, []byte("suffix alphawebzzz.com\nexact tracker.example\nexact staying.example\n"),
		"text", nil, nil, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Update(func(tp *model.Topology) (bool, error) {
		tp.Rules = append(tp.Rules, model.Rule{ID: "adblock-preview", Name: "AdBlock", Enabled: true, Manual: true,
			MatchType: model.MatchRuleSet, RuleSet: id, TargetAction: model.ActionReject})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	view := func() ExclusionPreview {
		rr := do(s, http.MethodGet, "/api/rule-sets", nil)
		var result struct {
			Rows []struct{ Exclusions ExclusionPreview } `json:"rule_sets"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &result); rr.Code != http.StatusOK || err != nil || len(result.Rows) != 1 {
			t.Fatalf("exclusion preview: %d %s (%v)", rr.Code, rr.Body, err)
		}
		return result.Rows[0].Exclusions
	}
	if got := view(); !got.Checked || got.Fetched != 3 || got.Effective != 2 || got.Removed != 1 || len(got.Items) != 0 {
		t.Fatalf("AdBlock only: %+v", got)
	}
	rr = do(s, http.MethodPatch, "/api/rule-sets/"+id, []byte(`{"exclude":["DOMAIN,tracker.example"]}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("manual exclusion: %d %s", rr.Code, rr.Body)
	}
	if got := view(); !got.Checked || got.Effective != 1 || got.Removed != 2 || len(got.Items) != 1 || got.Items[0].Line != "DOMAIN,tracker.example" {
		t.Fatalf("combined sources: %+v", got)
	}
}

func TestRuleSetApplyAfterInterruptedWrite(t *testing.T) {
	s, updater := ruleSetApplyFixture(t, []string{"installed"}, nil)
	s.Host = ruleSetInstallTestHost{updater}
	s.HostPreflight = &fakeHostPreflight{}
	opInstall(t, s)
	host := &ruleSetTestHost{status: confirmedRuleSetTestDNS, run: func(ctx context.Context, req hostexec.ListsRequest) (lists.Report, error) {
		return updater.Run(ctx, lists.Request{Rules: true, Policy: lists.Policy(req.Policy)}), nil
	}}
	s.Lists = host
	// The file reached disk, but the status write was interrupted.
	b := []byte("suffix changed.example\n")
	if err := writeFileAtomic(filepath.Join(s.RuleSetDir, "installed.txt"), b, 0644); err != nil {
		t.Fatal(err)
	}
	tp, _ := s.topology()
	if s.ruleSetAppliedCurrent(tp, "installed") {
		t.Fatal("trusted stale receipt")
	}
	if err := s.activateContent("installed", b, "text", nil, nil, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	waitRuleSetApply(t, s)
	if host.calls.Load() != 1 || !s.ruleSetAppliedCurrent(tp, "installed") {
		t.Fatal("changed digest was not re-derived")
	}
}
