package api

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/radowitz/meridian/internal/apply"
	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/ruleset"
)

const (
	rsApplied      = "已在网关上生效"
	rsApplyPending = "等待宿主派生规则集"
	rsApplyUnknown = "尚未核实网关生效状态，请确认已安装当前规则"
)

type rsFileVersion struct {
	digest string
	info   os.FileInfo
}

func rsRegularFile(path string) os.FileInfo {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	return fi
}

func rsSameFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

type rsGatewayVersion struct {
	installed apply.Manifest
	body      string
	file      os.FileInfo
}

// ruleSetGateway checks both the committed install and the exact manifest
// the host derives. A saved topology or an applied preview is insufficient.
func (s *Server) ruleSetGateway(t model.Topology) (rsGatewayVersion, bool) {
	ap := s.applier(true)
	inst, err := ap.Installed()
	if err != nil || inst.Empty() || inst.Withdrawn() || inst.Canonical == "" || inst.Node != localNodeID {
		return rsGatewayVersion{}, false
	}
	built, err := s.compileStatus(t)
	if err != nil || built.gateway.Empty() || !apply.DiffManifests(inst, built.gateway).Empty() {
		return rsGatewayVersion{}, false
	}
	rel := strings.TrimPrefix(lists.ManifestPath, "/")
	path := filepath.Join(s.HostRoot, lists.ManifestPath)
	fi := rsRegularFile(path)
	if fi == nil {
		return rsGatewayVersion{}, false
	}
	body, err := os.ReadFile(path)
	if err != nil || !rsSameFile(fi, rsRegularFile(path)) {
		return rsGatewayVersion{}, false
	}
	hash := apply.FileHash(string(body))
	for _, f := range inst.Files {
		if f.Path == rel && f.SHA256 == hash {
			busy, err := ap.Busy()
			return rsGatewayVersion{inst, string(body), fi}, err == nil && !busy
		}
	}
	return rsGatewayVersion{}, false
}

type rsApplyCandidate struct {
	definition model.RuleSet
	version    rsFileVersion
}

func ruleSetManifestRefs(manifest string) map[string]bool {
	parsed, err := ordered.ParseManifest([]byte(manifest))
	if err != nil {
		return nil
	}
	referenced := map[string]bool{}
	for _, set := range parsed.Sets {
		for _, src := range set.Sources() {
			if src.Kind == ordered.SrcRuleSet {
				referenced[src.Value] = true
			}
		}
	}
	return referenced
}

func ruleSetSubscription(t model.Topology, rs model.RuleSet) string {
	policy := lists.Policy("")
	if sourceMode(rs) == ruleset.SourcePolicy {
		policy = lists.Effective(t.Settings.ListSource)
	}
	body, _ := json.Marshal([]any{rs.URL, rs.Format, rs.Behavior, sourceMode(rs), policy, rs.AllowLAN})
	return digestOf(body)
}

func ruleSetSubscriptionMatches(t model.Topology, rs model.RuleSet, st *RuleSetStatus) bool {
	if st.Subscription != "" {
		if st.Subscription != ruleSetSubscription(t, rs) {
			return false
		}
		if st.URL == "" {
			return true
		}
		for _, c := range ruleset.Candidates(rs.URL, sourceMode(rs), lists.Effective(t.Settings.ListSource)) {
			if c.Source == st.Source && ruleset.Redact(c.URL) == st.URL {
				return true
			}
		}
		return false
	}
	// Old statuses stored only a redacted candidate. A URL with a query
	// cannot be matched safely against that legacy record.
	u, err := url.Parse(rs.URL)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.User != nil || st.URL == "" {
		return false
	}
	for _, c := range ruleset.Candidates(rs.URL, sourceMode(rs), lists.Effective(t.Settings.ListSource)) {
		if c.URL == st.URL && c.Source == st.Source {
			return true
		}
	}
	return false
}

func (s *Server) ruleSetCandidates(t model.Topology, manifest string, m map[string]*RuleSetStatus, includeApplied bool) map[string]rsApplyCandidate {
	referenced := ruleSetManifestRefs(manifest)
	hash := apply.FileHash(manifest)
	out := map[string]rsApplyCandidate{}
	for _, rs := range t.RuleSets {
		st := m[rs.ID]
		if !referenced[rs.ID] || !ordered.RuleSetIDOK(rs.ID) || st == nil || st.State != "ok" || st.LastError != "" || st.Digest == "" ||
			!includeApplied && st.Applied == rsApplied && st.AppliedManifest == hash || !ruleSetSubscriptionMatches(t, rs, st) {
			continue
		}
		p := filepath.Join(s.ruleSetDir(), rs.ID+".txt")
		fi := rsRegularFile(p)
		if fi == nil {
			continue
		}
		body, err := os.ReadFile(p)
		if err != nil || digestOf(body) != st.Digest || !rsSameFile(fi, rsRegularFile(p)) {
			continue
		}
		entries, err := ordered.UnmarshalEntries(body)
		if err == nil && len(entries) > 0 {
			out[rs.ID] = rsApplyCandidate{rs, rsFileVersion{st.Digest, fi}}
		}
	}
	return out
}

// markRuleSetApplyLocked matches current evidence against the pre-run
// snapshot. A full derive can repair other stale rows in the same write.
func (s *Server) markRuleSetApplyLocked(before, after map[string]rsApplyCandidate, m map[string]*RuleSetStatus, manifest string) bool {
	changed := false
	hash := apply.FileHash(manifest)
	for id, prev := range before {
		cur, ok := after[id]
		if !ok || cur.version.digest != prev.version.digest || !rsSameFile(cur.version.info, prev.version.info) ||
			!reflect.DeepEqual(cur.definition, prev.definition) {
			continue
		}
		m[id].Applied, m[id].AppliedManifest = rsApplied, hash
		if queued, ok := s.rs().pending[id]; ok && queued.digest == cur.version.digest && rsSameFile(queued.info, cur.version.info) {
			delete(s.rs().pending, id)
		}
		changed = true
	}
	return changed
}

// startRuleSetApplyLocked sends only one request at a time. Changes during
// a pass may need another pass. A failed pass never resubmits itself.
func (s *Server) startRuleSetApplyLocked() {
	st := s.rs()
	if st.applying || len(st.pending) == 0 || st.bulk != nil && st.bulk.State == "running" {
		return
	}
	st.applying = true
	go s.runRuleSetApply()
}

func (s *Server) runRuleSetApply() {
	st := s.rs()
	st.mu.Lock()
	if len(st.pending) == 0 || st.bulk != nil && st.bulk.State == "running" {
		st.applying = false
		st.mu.Unlock()
		return
	}
	requested := st.pending
	st.pending = nil
	t, topoErr := s.topology()
	m, statusErr := s.loadRSStatusErr()
	var before map[string]rsApplyCandidate
	var gateway rsGatewayVersion
	if topoErr == nil && statusErr == nil {
		if g, ok := s.ruleSetGateway(t); ok {
			gateway = g
			before = s.ruleSetCandidates(t, g.body, m, false)
		}
	}
	st.mu.Unlock()

	var rep lists.Report
	msg := rsApplyUnknown
	if topoErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		var err error
		rep, err = s.Lists.UpdateLists(ctx, hostexec.ListsRequest{
			RequestID: "rules-" + randHex(8),
			Policy:    string(lists.Effective(t.Settings.ListSource)),
			Lists:     []string{lists.KindRules},
		})
		cancel()
		msg = ruleSetApplyError(rep, err)
	}

	st.mu.Lock()
	st.applying = false
	st.confirming++
	s.startRuleSetApplyLocked()
	st.mu.Unlock()

	// SmartDNS may coalesce this re-read for several minutes. The host is
	// free to derive other content while this round waits for confirmation.
	if msg == "" && len(before) > 0 {
		msg = s.confirmRuleSetDNS(rep)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	defer func() { st.confirming-- }()
	m, err := s.loadRSStatusErr()
	if err != nil {
		return
	}
	changed := false
	if msg == "" {
		if len(before) > 0 {
			if current, err := s.topology(); err == nil {
				if g, ok := s.ruleSetGateway(current); ok && reflect.DeepEqual(gateway.installed, g.installed) && rsSameFile(gateway.file, g.file) {
					changed = s.markRuleSetApplyLocked(before, s.ruleSetCandidates(current, g.body, m, true), m, g.body)
				}
			}
		}
		msg = rsApplyUnknown
	}
	for id, v := range requested {
		if cur := m[id]; cur != nil && cur.Applied == rsApplyPending && cur.Digest == v.digest &&
			rsSameFile(v.info, rsRegularFile(filepath.Join(s.ruleSetDir(), id+".txt"))) {
			cur.Applied = msg
			changed = true
		}
	}
	if changed {
		s.saveRSStatus(m)
	}
}

func rsNeedsInstallReconciliation(m map[string]*RuleSetStatus, body string) bool {
	hash := apply.FileHash(body)
	for _, st := range m {
		if st != nil && (st.Applied == rsApplied && st.AppliedManifest != hash ||
			st.Applied != rsApplied && st.Digest != "") {
			return true
		}
	}
	return false
}

// ruleSetAppliedCurrent checks a confirmed status against the current
// definition, committed gateway manifest and bytes on disk. It issues no
// mutation or host reload.
func (s *Server) ruleSetAppliedCurrent(t model.Topology, id string) bool {
	st := s.rs()
	st.mu.Lock()
	defer st.mu.Unlock()
	m, err := s.loadRSStatusErr()
	if err != nil || m[id] == nil || m[id].Applied != rsApplied {
		return false
	}
	g, ok := s.ruleSetGateway(t)
	if !ok || m[id].AppliedManifest != apply.FileHash(g.body) {
		return false
	}
	_, ok = s.ruleSetCandidates(t, g.body, map[string]*RuleSetStatus{id: m[id]}, true)[id]
	return ok
}

func (s *Server) confirmRuleSetDNS(rep lists.Report) string {
	requiresReload := rep.DNSChanged || rep.DNSRestart != ""
	if requiresReload && rep.StartedAt.IsZero() {
		return rsApplyUnknown
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	for {
		readCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		status, err := s.Lists.ListsStatus(readCtx)
		stop()
		if err != nil {
			return rsApplyUnknown
		}
		reload := status.DNSReload
		switch {
		case reload == nil:
			if !requiresReload {
				return ""
			}
			return rsApplyUnknown
		case reload.Pending:
			requiresReload = true
		case reload.Last != nil && (!reload.Last.OK || reload.Last.Error != "" || reload.Last.SplitError != ""):
			return "宿主未确认 SmartDNS 读入规则集：" + reload.Last.Error
		case !requiresReload && reload.LoadedDigest != "" && (reload.Last == nil || reload.Last.SmartDNSOK):
			return ""
		case reload.Last != nil && reload.Last.SmartDNSOK && reload.LoadedDigest != "" && !rep.StartedAt.IsZero() && !reload.Last.At.Before(rep.StartedAt):
			return ""
		default:
			return rsApplyUnknown
		}
		select {
		case <-ctx.Done():
			return rsApplyUnknown
		case <-time.After(min(15*time.Second, max(time.Second, time.Until(reload.DueAt)))):
		}
	}
}

func ruleSetApplyError(rep lists.Report, err error) string {
	if err != nil {
		return "宿主没有执行（" + err.Error() + "）：下次安装或名单更新时生效"
	}
	if len(rep.Lists) == 1 {
		r := rep.Lists[0]
		if rep.OK && !rep.Partial && rep.Error == "" && r.List == "rules" && r.Kind == lists.KindRules && r.Updated && !r.Kept && r.Source == "derived" && r.Error == "" {
			for _, warning := range rep.Warnings {
				if strings.Contains(warning, hostexec.SniffUnit) {
					return "宿主没有核实生效：" + warning
				}
			}
			return ""
		}
		if r.Error != "" {
			return "宿主没有生效：" + r.Error
		}
	}
	if rep.Error != "" {
		return "宿主没有生效：" + rep.Error
	}
	return rsApplyUnknown
}

// captureRuleSetsBeforeInstall returns a reconciliation callback for a full
// gateway install. Capture immediately before Apply and call the callback
// with the real HostReport after Apply succeeds. No extra reload is needed.
func (s *Server) captureRuleSetsBeforeInstall(b *compile.Bundle) func(*apply.HostReport) {
	st := s.rs()
	st.mu.Lock()
	m, statusErr := s.loadRSStatusErr()
	body := b.Files["nodes/"+localNodeID+lists.ManifestPath]
	needs := statusErr == nil && body != "" && rsNeedsInstallReconciliation(m, body)
	var before map[string]rsApplyCandidate
	if needs {
		if t, err := s.topology(); err == nil {
			before = s.ruleSetCandidates(t, body, m, false)
		}
	}
	st.mu.Unlock()
	return func(rep *apply.HostReport) {
		if !needs || rep == nil || rep.Kind != "apply" || !rep.Committed || rep.Compensated || rep.PeerSync {
			return
		}
		derived, resolverRestarted := false, false
		for _, step := range rep.Steps {
			if !step.OK || step.Skipped {
				continue
			}
			switch step.Name {
			case "restart meridian.service（meridian-up.sh）":
				derived = true
			case "restart smartdns.service", "restart " + hostexec.SmartDNSContainer:
				resolverRestarted = true
			}
		}
		if !derived {
			return
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		t, err := s.topology()
		if err != nil {
			return
		}
		g, ok := s.ruleSetGateway(t)
		if !ok || g.installed.Version != rep.ToVersion || g.body != body {
			return
		}
		reloadConfirmed := !g.installed.DNS || resolverRestarted
		for _, warning := range rep.Warnings {
			if strings.Contains(warning, "名单读入未确认") {
				reloadConfirmed = false
			}
		}
		m, err := s.loadRSStatusErr()
		if err != nil {
			return
		}
		changed := false
		refs := ruleSetManifestRefs(g.body)
		hash := apply.FileHash(g.body)
		for id, status := range m {
			if status == nil || status.Applied != rsApplied || refs == nil {
				continue
			}
			switch {
			case !refs[id]:
				status.Applied = ""
			case status.AppliedManifest != hash || resolverRestarted && !reloadConfirmed:
				status.Applied = rsApplyUnknown
			default:
				continue
			}
			status.AppliedManifest = ""
			changed = true
		}
		if reloadConfirmed && len(before) > 0 {
			changed = s.markRuleSetApplyLocked(before, s.ruleSetCandidates(t, g.body, m, true), m, g.body) || changed
		}
		if changed {
			s.saveRSStatus(m)
		}
	}
}
