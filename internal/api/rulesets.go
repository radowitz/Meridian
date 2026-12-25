package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/ruleset"
)

// Subscribed rule-sets (docs/architecture.md「规则集」). Definitions are part
// of the topology (model.RuleSet, owned by these endpoints); the fetch
// status lives in the panel store (key rulesets_status); the active content
// is written, normalized (ordered.MarshalEntries), to
// <RuleSetDir>/<id>.txt, where the gateway's derive step reads it.
//
// The panel fetches (ruleset.Fetcher: size limit, timeout, no proxy, no
// redirect or connection to loopback, link-local, private or own addresses
// unless the set allows a LAN source), parses, and activates atomically:
// the file is replaced only when parsing succeeded; on any failure the
// previous version stays. A new version that executes fewer of its entries
// in list order than the active one (more keyword or unsupported entries)
// is held back with a warning until the operator activates it.

const rsStatusKey = "rulesets_status"

// RuleSetFetcher downloads one URL (ruleset.Fetcher in production).
type RuleSetFetcher interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

// RuleSetStatus is the fetch state of one rule-set.
type RuleSetStatus struct {
	State     string `json:"state"` // never, fetching, ok, failed, held
	FetchedAt string `json:"fetched_at,omitempty"`
	// The active version.
	Digest      string         `json:"digest,omitempty"`
	Format      string         `json:"format,omitempty"`
	Source      string         `json:"source,omitempty"`
	URL         string         `json:"url,omitempty"`
	Counts      map[string]int `json:"counts,omitempty"`
	Unsupported map[string]int `json:"unsupported,omitempty"`
	Notes       []string       `json:"notes,omitempty"`
	// Last attempt.
	LastAttempt string              `json:"last_attempt,omitempty"`
	LastError   string              `json:"last_error,omitempty"`
	Attempts    []ruleset.Candidate `json:"attempts,omitempty"`
	Held        *heldVersion        `json:"held,omitempty"`
	// Failures counts consecutive failed attempts (reset by a success); the
	// scheduler retries sooner while it is small (retryBackoff).
	Failures int    `json:"failures,omitempty"`
	Applied  string `json:"applied,omitempty"`
	// Store-only evidence for the definition and installed manifest.
	Subscription    string `json:"subscription,omitempty"`
	AppliedManifest string `json:"applied_manifest,omitempty"`
}

type heldVersion struct {
	Digest       string         `json:"digest"`
	Format       string         `json:"format"`
	Counts       map[string]int `json:"counts"`
	Unsupported  map[string]int `json:"unsupported,omitempty"`
	Reason       string         `json:"reason"`
	FetchedAt    string         `json:"fetched_at"`
	Subscription string         `json:"subscription,omitempty"`
}

type ruleSetState struct {
	mu       sync.Mutex
	fetching map[string]bool
	// prefetch: content fetched for an import preview, by URL (not secret;
	// kept in memory until confirmed or the panel restarts).
	prefetch   map[string]prefetched
	bulk       *rsBulkJob
	applying   bool
	confirming int
	pending    map[string]rsFileVersion
}

type prefetched struct {
	state   string
	err     string
	parsed  ruleset.Parsed
	content []byte
	at      time.Time
}

func (s *Server) rs() *ruleSetState {
	s.rsOnce.Do(func() {
		s.rsState = &ruleSetState{fetching: map[string]bool{}, prefetch: map[string]prefetched{}}
	})
	return s.rsState
}

func (s *Server) ruleSetDir() string {
	if s.RuleSetDir != "" {
		return s.RuleSetDir
	}
	return filepath.Join(hostexec.DefaultListsDir, lists.RuleSetSubdir)
}

// RuleSetFetchOptions configure one download (see ruleset.Fetcher).
type RuleSetFetchOptions struct {
	AllowLAN bool
	// Deny: the gateway's own and internal ranges (gatewayDeny), refused
	// even with AllowLAN.
	Deny []netip.Prefix
	// Auth is sent to AuthOrigin only (nil: none).
	Auth       *ruleset.Auth
	AuthOrigin string
}

func (s *Server) fetcher(o RuleSetFetchOptions) RuleSetFetcher {
	if s.RuleSetFetch != nil {
		return s.RuleSetFetch(o)
	}
	return &ruleset.Fetcher{AllowLAN: o.AllowLAN, Deny: o.Deny, Auth: o.Auth, AuthOrigin: o.AuthOrigin}
}

func sameRuleSetOrigin(a, b string) bool {
	origin := ruleset.Origin(a)
	return origin != "" && origin == ruleset.Origin(b)
}

// fetchOptions are the download options of a rule-set.
func (s *Server) fetchOptions(t model.Topology, id, url string, allowLAN bool) (RuleSetFetchOptions, error) {
	o := RuleSetFetchOptions{AllowLAN: allowLAN, Deny: gatewayDeny(t)}
	if id == "" {
		return o, nil
	}
	// A queued job holds an old URL but reads today's credential by ID.
	// Pair the two under the same lock as PATCH and both import paths.
	// Release before doing any network I/O.
	s.raMu.Lock()
	defer s.raMu.Unlock()
	current, err := s.topology()
	if err != nil {
		return o, errors.New("无法核对规则集订阅来源")
	}
	rs, ok := current.RuleSetByID(id)
	if !ok || !sameRuleSetOrigin(rs.URL, url) {
		return o, errRuleSetSourceChanged
	}
	a, err := s.ruleSetAuthForURL(id, url)
	if err != nil {
		return o, errors.New("读不到这个规则集的订阅认证（凭据存储不可用或文件损坏）")
	}
	if a != nil {
		o.Auth, o.AuthOrigin = a, ruleset.Origin(rs.URL)
	}
	return o, nil
}

func (s *Server) registerRuleSets(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/rule-sets", s.listRuleSets)
	mux.HandleFunc("POST /api/rule-sets", s.createRuleSet)
	mux.HandleFunc("POST /api/rule-sets/update-all", s.updateAllRuleSets)
	mux.HandleFunc("GET /api/rule-sets/update-all", s.getUpdateAllRuleSets)
	mux.HandleFunc("PATCH /api/rule-sets/{id}", s.patchRuleSet)
	mux.HandleFunc("DELETE /api/rule-sets/{id}", s.deleteRuleSet)
	mux.HandleFunc("POST /api/rule-sets/{id}/update", s.updateRuleSet)
	mux.HandleFunc("POST /api/rule-sets/{id}/activate-held", s.activateHeld)
	mux.HandleFunc("PUT /api/rule-sets/{id}/auth", s.putRuleSetAuth)
	mux.HandleFunc("DELETE /api/rule-sets/{id}/auth", s.deleteRuleSetAuth)
}

func (s *Server) loadRSStatus() map[string]*RuleSetStatus {
	m, _ := s.loadRSStatusErr()
	return m
}

// loadRSStatusErr retries a busy read: an update must never start from an
// empty map it only got because the read failed.
func (s *Server) loadRSStatusErr() (map[string]*RuleSetStatus, error) {
	var err error
	for i := 0; i < 20; i++ {
		var v string
		var ok bool
		if v, ok, err = s.Store.Get(rsStatusKey); err == nil {
			out := map[string]*RuleSetStatus{}
			if ok {
				if err := json.Unmarshal([]byte(v), &out); err != nil {
					return out, err
				}
				if out == nil {
					out = map[string]*RuleSetStatus{}
				}
			}
			return out, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return map[string]*RuleSetStatus{}, err
}

func (s *Server) saveRSStatus(m map[string]*RuleSetStatus) {
	b, _ := json.Marshal(m)
	// A write can meet a busy database while a topology save runs; retry
	// briefly rather than lose a status.
	for i := 0; i < 20; i++ {
		if err := s.Store.Put(rsStatusKey, string(b)); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *Server) updateRSStatus(id string, fn func(st *RuleSetStatus)) {
	s.rs().mu.Lock()
	defer s.rs().mu.Unlock()
	m, err := s.loadRSStatusErr()
	if err != nil {
		return
	}
	st := m[id]
	if st == nil {
		st = &RuleSetStatus{State: "never"}
		m[id] = st
	}
	fn(st)
	s.saveRSStatus(m)
}

func ruleSetUsers(t model.Topology, id string) []map[string]any {
	var out []map[string]any
	for i, r := range t.EvalOrder() {
		if r.MatchType == model.MatchRuleSet && r.RuleSet == id {
			out = append(out, map[string]any{"rule_id": r.ID, "name": r.Name, "position": i + 1, "enabled": r.Enabled})
		}
	}
	return out
}

func (s *Server) ruleSetView(kw func() string, t model.Topology, rs model.RuleSet, st map[string]*RuleSetStatus) map[string]any {
	status := st[rs.ID]
	if status == nil {
		status = &RuleSetStatus{State: "never"}
	}
	cp := *status
	status = &cp
	if cp.Applied == rsApplied && (cp.AppliedManifest == "" || !ruleSetSubscriptionMatches(t, rs, &cp)) {
		cp.Applied = rsApplyUnknown
	}
	cp.Subscription, cp.AppliedManifest = "", ""
	if cp.Held != nil && cp.Held.Subscription != "" {
		held := *cp.Held
		held.Subscription = ""
		cp.Held = &held
	}
	s.rs().mu.Lock()
	if s.rs().fetching[rs.ID] {
		cp.State = "fetching"
	}
	s.rs().mu.Unlock()
	// Nothing about a download is shown with its query string or user
	// information (a status written by an older version may have them).
	if cp.URL != "" {
		cp.URL = ruleset.Redact(cp.URL)
	}
	cp.LastError = redactText(cp.LastError)
	if n := cp.Counts["keyword"]; n > 0 {
		// The stored note is written for sniffing off; show the current one.
		state := kw()
		notes := make([]string, 0, len(cp.Notes))
		for _, x := range cp.Notes {
			if strings.HasPrefix(x, ordered.KeywordEntriesPrefix(n)) {
				x = ordered.KeywordEntriesNote(n, state)
			}
			notes = append(notes, x)
		}
		cp.Notes = notes
	}
	if h := cp.Held; h != nil && h.Counts["keyword"] > cp.Counts["keyword"] && strings.HasPrefix(h.Reason, "新版本的 DOMAIN-KEYWORD") {
		hh := *h
		hh.Reason = keywordHeldReason(cp.Counts["keyword"], h.Counts["keyword"], kw())
		cp.Held = &hh
	}
	users := ruleSetUsers(t, rs.ID)
	if users == nil {
		users = []map[string]any{}
	}
	cands := ruleset.Candidates(rs.URL, sourceMode(rs), lists.Effective(t.Settings.ListSource))
	for i := range cands {
		cands[i].URL = ruleset.Redact(cands[i].URL)
	}
	if ruleset.HasSecret(rs.URL) {
		rs.URL = ruleset.Redact(rs.URL)
	}
	v := map[string]any{
		"rule_set":   rs,
		"status":     status,
		"used_by":    users,
		"candidates": cands,
		// Metadata of the subscription credential (never the material).
		"auth": s.ruleSetAuthView(rs.ID),
	}
	if len(rs.Exclude) > 0 || rs.AdBlock != nil {
		if excl := compile.RuleSetExclusions(t, rs.ID); len(excl) > 0 {
			v["exclusions"] = s.exclusionPreview(rs, excl)
		}
	}
	return v
}

// ExclusionItem is one exclusion in a rule-set's view.
type ExclusionItem struct {
	Line string `json:"line"`
	// Removed entries of the active content, Trimmed CIDR entries cut.
	Removed int `json:"removed"`
	Trimmed int `json:"trimmed,omitempty"`
	// Inside: a remaining entry still covers the exclusion (its names keep
	// matching the set); Stale: nothing in the active content corresponds
	// to it (a notice, not an error).
	Inside string `json:"inside,omitempty"`
	Stale  bool   `json:"stale,omitempty"`
	Notice string `json:"notice,omitempty"`
}

// ExclusionPreview is the effect of a rule-set's exclusions on its active
// content, computed with the same function the gateway uses
// (ordered.ApplyExclusions via compile.RuleSetExclusions).
type ExclusionPreview struct {
	// Checked: the active content was read (false before the first
	// download; then the counts are absent).
	Checked bool `json:"checked"`
	// Fetched entries of the active content, Effective after the
	// exclusions (a cut CIDR entry can become several prefixes).
	Fetched   int             `json:"fetched,omitempty"`
	Effective int             `json:"effective,omitempty"`
	Removed   int             `json:"removed,omitempty"`
	Items     []ExclusionItem `json:"items"`
	// Stale counts exclusions without a counterpart; Inside those a wider
	// entry still covers.
	Stale  int `json:"stale,omitempty"`
	Inside int `json:"inside,omitempty"`
}

func insideNotice(in ordered.Entry) string {
	return "仍被规则集里的「" + ruleset.ExclusionLine(in) + "」覆盖：这些名字照样命中这条规则。网关的解析器按最长后缀选规则，不能在一个后缀条目里挖掉一部分；请排除整个「" + ruleset.ExclusionLine(in) + "」，或在这条规则之前加一条规则指定这些名字的去向"
}

const staleNotice = "规则集里已经没有与它对应的条目（更新后不再起作用；可以删掉，留着也无害）"

func (s *Server) exclusionPreview(rs model.RuleSet, excl []ordered.Entry) ExclusionPreview {
	manual := ruleset.ExclusionEntries(rs.Exclude)
	p := ExclusionPreview{Items: []ExclusionItem{}}
	es, ok := s.activeEntries(rs.ID)
	if !ok {
		for _, x := range manual {
			p.Items = append(p.Items, ExclusionItem{Line: ruleset.ExclusionLine(x)})
		}
		return p
	}
	res := ordered.ApplyExclusions(es, excl)
	p.Checked, p.Fetched, p.Effective, p.Removed = true, len(es), len(res.Entries), res.Removed
	// The compiler puts manual exclusions first, followed by AdBlock entries.
	for _, st := range res.Stats[:len(manual)] {
		it := ExclusionItem{Line: ruleset.ExclusionLine(st.Exclusion), Removed: st.Removed, Trimmed: st.Trimmed}
		switch {
		case st.Inside != nil:
			it.Inside = ruleset.ExclusionLine(*st.Inside)
			it.Notice = insideNotice(*st.Inside)
			p.Inside++
		case st.Stale():
			it.Stale, it.Notice = true, staleNotice
			p.Stale++
		}
		p.Items = append(p.Items, it)
	}
	return p
}

func sourceMode(rs model.RuleSet) string {
	if rs.Source == "" {
		if _, _, _, _, ok := ruleset.GitHubRaw(rs.URL); ok {
			return ruleset.SourcePolicy
		}
		return ruleset.SourceURL
	}
	return rs.Source
}

func (s *Server) listRuleSets(w http.ResponseWriter, r *http.Request) {
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	st := s.loadRSStatus()
	out := []map[string]any{}
	kw := s.lazyKeywordState(r.Context(), t) // once for the whole list
	for _, rs := range t.RuleSets {
		out = append(out, s.ruleSetView(kw, t, rs, st))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule_sets": out, "formats": ruleset.Formats})
}

type ruleSetBody struct {
	Name        *string `json:"name"`
	URL         *string `json:"url"`
	Format      *string `json:"format"`
	Source      *string `json:"source"`
	IntervalSec *int    `json:"interval_sec"`
	AllowLAN    *bool   `json:"allow_lan"`
	// Auth (write-only) stores or rotates the subscription credential.
	Auth *authBody `json:"auth,omitempty"`
	// Exclude replaces the exclusions (one entry per line, written as the
	// set's entries are; stored in the classical form).
	Exclude *[]string `json:"exclude,omitempty"`
}

// exclusions parses b.Exclude for rs (after b's other fields are applied)
// with the set's format (explicit, else detected by the last download, else
// unknown). An exclusion that is new and that a remaining entry of the
// active content still covers is refused: it would remove nothing (see
// ordered.ApplyExclusions). It writes the 422 itself and returns false.
func (s *Server) exclusions(w http.ResponseWriter, t model.Topology, rs model.RuleSet, lines []string) ([]string, bool) {
	prev, existing := t.RuleSetByID(rs.ID)
	// The active content (and the format detected from it) is this set's
	// only while its URL stays the same.
	same := existing && prev.URL == rs.URL
	format := rs.Format
	if format == "" && same {
		if st := s.loadRSStatus()[rs.ID]; st != nil && st.Digest != "" {
			format = st.Format
		}
	}
	if len(lines) > 2*ordered.MaxExclusions {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": fmt.Sprintf("排除条目最多 %d 条", ordered.MaxExclusions), "code": "bad_exclude", "field": "exclude"})
		return nil, false
	}
	var errs []ruleset.ExclusionError
	var es []ordered.Entry
	lineOf := map[ordered.Entry]int{}
	for i, l := range lines {
		e, bad := ruleset.ParseExclusions([]string{l}, format)
		for _, x := range bad {
			x.Line = i + 1
			errs = append(errs, x)
		}
		if len(e) == 1 {
			if _, dup := lineOf[e[0]]; !dup {
				lineOf[e[0]] = i + 1
				es = append(es, e[0])
			}
		}
	}
	if len(es) > ordered.MaxExclusions {
		errs = append(errs, ruleset.ExclusionError{Line: len(lines), Error: fmt.Sprintf("排除条目最多 %d 条", ordered.MaxExclusions)})
	}
	old := map[string]bool{}
	for _, l := range prev.Exclude {
		old[l] = true
	}
	if content, ok := s.activeEntries(rs.ID); ok && same && len(errs) == 0 {
		res := ordered.ApplyExclusions(content, es)
		for _, st := range res.Stats {
			if st.Inside != nil && !old[ruleset.ExclusionLine(st.Exclusion)] {
				errs = append(errs, ruleset.ExclusionError{Line: lineOf[st.Exclusion], Text: strings.TrimSpace(lines[lineOf[st.Exclusion]-1]), Error: insideNotice(*st.Inside)})
			}
		}
	}
	if len(errs) > 0 {
		sort.SliceStable(errs, func(i, j int) bool { return errs[i].Line < errs[j].Line })
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": fmt.Sprintf("排除条目有 %d 行不能用，没有保存", len(errs)), "code": "bad_exclude", "field": "exclude", "lines": errs})
		return nil, false
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, ruleset.ExclusionLine(e))
	}
	if len(out) == 0 {
		out = nil
	}
	return out, true
}

// checkBody refuses a URL that carries a credential (it belongs in auth)
// and an invalid credential, without quoting either.
func (b ruleSetBody) check(w http.ResponseWriter) bool {
	if b.URL != nil && ruleset.HasSecret(strings.TrimSpace(*b.URL)) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": ruleset.ErrURLSecret.Error(), "code": "url_has_secret", "field": "url"})
		return false
	}
	if b.Auth != nil {
		if err := b.Auth.auth().Check(); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "code": "bad_auth", "field": "auth"})
			return false
		}
	}
	return true
}

func (b ruleSetBody) apply(rs *model.RuleSet) {
	if b.Name != nil {
		rs.Name = strings.TrimSpace(*b.Name)
	}
	if b.URL != nil {
		rs.URL = strings.TrimSpace(*b.URL)
	}
	if b.Format != nil {
		rs.Format = *b.Format
	}
	if b.Source != nil {
		rs.Source = *b.Source
	}
	if b.IntervalSec != nil {
		rs.IntervalSec = *b.IntervalSec
	}
	if b.AllowLAN != nil {
		rs.AllowLAN = *b.AllowLAN
	}
}

// saveTopologyChecked runs fn on the stored topology and keeps the result
// only when it has no validation error that the previous document did not
// have.
func (s *Server) saveTopologyChecked(fn func(t *model.Topology) error) (model.Topology, []any, error) {
	var issues []any
	var out model.Topology
	if _, err := s.topology(); err != nil { // seeds the store on first use
		return out, nil, err
	}
	_, err := s.Store.Update(func(t *model.Topology) (bool, error) {
		before := map[string]bool{}
		for _, is := range validateIssues(*t) {
			before[is.Code+"|"+is.RuleID+"|"+is.Message] = true
		}
		if err := fn(t); err != nil {
			return false, err
		}
		for _, is := range validateIssues(*t) {
			if !before[is.Code+"|"+is.RuleID+"|"+is.Message] {
				issues = append(issues, is)
			}
		}
		if len(issues) > 0 {
			return false, errValidation
		}
		out = *t
		return true, nil
	})
	return out, issues, err
}

var errValidation = errors.New("validation")
var errRuleSetSourceChanged = errors.New("规则集订阅已变更")

func (s *Server) createRuleSet(w http.ResponseWriter, r *http.Request) {
	var b ruleSetBody
	if err := decodeBody(w, r, &b); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
		return
	}
	if !b.check(w) {
		return
	}
	var rs model.RuleSet
	b.apply(&rs)
	rs.AdBlock = ruleset.DefaultAdBlock(rs)
	if rs.Source == "" {
		rs.Source = sourceMode(rs)
	}
	if b.Exclude != nil {
		cur, err := s.topology()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		ex, ok := s.exclusions(w, cur, rs, *b.Exclude)
		if !ok {
			return
		}
		rs.Exclude = ex
	}
	rs.ID = "rs-" + randHex(5)
	// Serialize publishing the URL with attaching the credential, just
	// like PATCH. Never hold raMu through download or auto-install.
	s.raMu.Lock()
	unlock := sync.OnceFunc(s.raMu.Unlock)
	defer unlock()
	t, before, issues, err := s.saveRulesChecked(func(t *model.Topology) error {
		t.RuleSets = append(t.RuleSets, rs)
		return nil
	})
	if s.writeSaveErr(w, issues, err) {
		return
	}
	if b.Auth != nil {
		a := b.Auth.auth()
		if err := s.storeRuleSetAuth(rs.ID, a); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "规则集已添加，但订阅认证没有保存：" + ruleset.Scrub(err.Error(), a.Secrets()...) + "。请在规则集上重新设置认证。", "code": "auth_not_stored"})
			return
		}
	}
	unlock()
	s.startFetch(t, rs, false, false)
	writeJSON(w, http.StatusCreated, withRulesAuto(s.ruleSetView(s.lazyKeywordState(r.Context(), t), t, rs, s.loadRSStatus()), s.rulesAutoAfterSave(before, "rule_set")))
}

func (s *Server) writeSaveErr(w http.ResponseWriter, issues []any, err error) bool {
	switch {
	case errors.Is(err, errValidation):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "校验未通过，没有保存", "issues": issues})
	case err != nil && strings.HasPrefix(err.Error(), "404:"):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": strings.TrimPrefix(err.Error(), "404:")})
	case err != nil && strings.HasPrefix(err.Error(), "409:"):
		writeJSON(w, http.StatusConflict, map[string]any{"error": strings.TrimPrefix(err.Error(), "409:")})
	case err != nil && strings.HasPrefix(err.Error(), "400:"):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": strings.TrimPrefix(err.Error(), "400:")})
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err)
	default:
		return false
	}
	return true
}

func (s *Server) patchRuleSet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var b ruleSetBody
	if err := decodeBody(w, r, &b); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("请求格式错误"))
		return
	}
	if !b.check(w) {
		return
	}
	var exclude []string
	if b.Exclude != nil {
		cur, err := s.topology()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		rs, ok := cur.RuleSetByID(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "规则集不存在"})
			return
		}
		b.apply(&rs)
		ex, ok := s.exclusions(w, cur, rs, *b.Exclude)
		if !ok {
			return
		}
		exclude = ex
	}
	// A download must see the URL and credential on the same side of
	// this edit. As in the import handlers, unlock before auto-apply.
	s.raMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.raMu.Unlock()
		}
	}()
	cs, credErr := s.credStore()
	var dropOldAuth bool
	var out model.RuleSet
	t, before, issues, err := s.saveRulesChecked(func(t *model.Topology) error {
		for i := range t.RuleSets {
			if t.RuleSets[i].ID == id {
				oldURL := t.RuleSets[i].URL
				b.apply(&t.RuleSets[i])
				if b.Exclude != nil {
					t.RuleSets[i].Exclude = exclude
				}
				out = t.RuleSets[i]
				if oldURL != out.URL && !sameRuleSetOrigin(oldURL, out.URL) {
					// Pin, but do not delete before the topology commits.
					if credErr != nil {
						return errors.New("无法核对旧订阅认证，未更换来源")
					}
					var err error
					dropOldAuth, err = cs.BindRuleSetOrigin(id, digestOf([]byte(ruleset.Origin(oldURL))))
					if err != nil {
						return errors.New("无法锁定旧订阅认证的来源，未更换来源")
					}
				}
				return nil
			}
		}
		return errors.New("404:规则集不存在")
	})
	if s.writeSaveErr(w, issues, err) {
		return
	}
	if dropOldAuth && b.Auth == nil {
		if err := cs.DeleteRuleSetAuth(id); err != nil {
			writeJSON(w, 500, map[string]any{"error": "来源已更换，旧认证已隔离但未清除，请在规则集页面重试清除", "code": "auth_not_stored"})
			return
		}
	}
	if b.Auth != nil {
		a := b.Auth.auth()
		if err := s.storeRuleSetAuth(id, a); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "订阅认证没有保存：" + ruleset.Scrub(err.Error(), a.Secrets()...), "code": "auth_not_stored"})
			return
		}
	}
	s.raMu.Unlock()
	locked = false
	writeJSON(w, http.StatusOK, withRulesAuto(s.ruleSetView(s.lazyKeywordState(r.Context(), t), t, out, s.loadRSStatus()), s.rulesAutoAfterSave(before, "rule_set")))
}

func (s *Server) deleteRuleSet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.raMu.Lock()
	unlock := sync.OnceFunc(s.raMu.Unlock)
	defer unlock()
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if users := ruleSetUsers(t, id); len(users) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "还有规则在用这个规则集，先删除或改掉这些规则", "code": "in_use", "used_by": users})
		return
	}
	_, before, issues, err := s.saveRulesChecked(func(t *model.Topology) error {
		for i := range t.RuleSets {
			if t.RuleSets[i].ID == id {
				t.RuleSets = append(t.RuleSets[:i], t.RuleSets[i+1:]...)
				return nil
			}
		}
		return errors.New("404:规则集不存在")
	})
	if s.writeSaveErr(w, issues, err) {
		return
	}
	s.rs().mu.Lock()
	_ = os.Remove(filepath.Join(s.ruleSetDir(), id+".txt"))
	delete(s.rs().pending, id)
	if m, err := s.loadRSStatusErr(); err == nil {
		delete(m, id)
		s.saveRSStatus(m)
	}
	s.rs().mu.Unlock()
	if cs, err := s.credStore(); err == nil {
		_ = cs.DeleteRuleSetAuth(id)
	}
	unlock()
	writeJSON(w, http.StatusOK, withRulesAuto(map[string]any{"deleted": id}, s.rulesAutoAfterSave(before, "rule_set")))
}

func (s *Server) updateRuleSet(w http.ResponseWriter, r *http.Request) {
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	rs, ok := t.RuleSetByID(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "规则集不存在"})
		return
	}
	if !s.startFetch(t, rs, false, true) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "这个规则集正在下载", "code": "update_running"})
		return
	}
	writeJSON(w, http.StatusAccepted, s.ruleSetView(s.lazyKeywordState(r.Context(), t), t, rs, s.loadRSStatus()))
}

func (s *Server) activateHeld(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Accept bool `json:"accept"`
	}
	if err := decodeBody(w, r, &body); err != nil || !body.Accept {
		writeErr(w, http.StatusBadRequest, errors.New("需要 {\"accept\": true}：确认接受被暂缓版本的说明"))
		return
	}
	p := filepath.Join(s.heldDir(), id+".txt")
	b, err := os.ReadFile(p)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "没有被暂缓的版本"})
		return
	}
	var held *heldVersion
	if x := s.loadRSStatus()[id]; x != nil {
		held = x.Held
	}
	if held == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "没有被暂缓的版本"})
		return
	}
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	rs, ok := t.RuleSetByID(id)
	if !ok || held.Digest != digestOf(b) || held.Subscription == "" || held.Subscription != ruleSetSubscription(t, rs) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "暂缓版本或订阅已变更，请重新更新这个规则集"})
		return
	}
	if err := s.activateRuleSetContent(id, b, held.Format, held.Counts, held.Unsupported, nil, "", "", ruleSetSubscription(t, rs), false); err != nil {
		if errors.Is(err, errRuleSetSourceChanged) {
			writeErr(w, http.StatusConflict, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = os.Remove(p)
	writeJSON(w, http.StatusOK, s.ruleSetView(s.lazyKeywordState(r.Context(), t), t, rs, s.loadRSStatus()))
}

func (s *Server) heldDir() string { return filepath.Join(s.DataDir, "rulesets-held") }

// startFetch runs one fetch in the background; false when one is running.
func (s *Server) startFetch(t model.Topology, rs model.RuleSet, wait, retryApply bool) bool {
	st := s.rs()
	st.mu.Lock()
	if st.fetching[rs.ID] {
		st.mu.Unlock()
		return false
	}
	st.fetching[rs.ID] = true
	st.mu.Unlock()
	policy := lists.Effective(t.Settings.ListSource)
	run := func() {
		defer func() {
			st.mu.Lock()
			delete(st.fetching, rs.ID)
			st.mu.Unlock()
		}()
		s.fetchOnce(t, rs, policy, retryApply)
	}
	if wait {
		run()
	} else {
		go run()
	}
	return true
}

// fetchCandidates downloads and parses the first candidate that works.
// Error text never carries a query string or a credential.
func (s *Server) fetchCandidates(ctx context.Context, url, mode, format, behavior string, o RuleSetFetchOptions, p lists.Policy) (ruleset.Parsed, []byte, ruleset.Candidate, []string) {
	var errs []string
	f := s.fetcher(o)
	for _, c := range ruleset.Candidates(url, mode, p) {
		b, err := f.Get(ctx, c.URL)
		if err != nil {
			errs = append(errs, c.Source+": "+redactText(ruleset.Scrub(err.Error(), o.Auth.Secrets()...)))
			continue
		}
		parsed, err := ruleset.Parse(b, format, behavior, c.URL)
		if err != nil {
			errs = append(errs, c.Source+": "+err.Error())
			if errors.Is(err, ruleset.ErrMRS) {
				break
			}
			continue
		}
		return parsed, ordered.MarshalEntries(parsed.Entries), c, nil
	}
	return ruleset.Parsed{}, nil, ruleset.Candidate{}, errs
}

func (s *Server) fetchOnce(t model.Topology, rs model.RuleSet, p lists.Policy, retryApply bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	now := time.Now().UTC().Format(time.RFC3339)
	o, err := s.fetchOptions(t, rs.ID, rs.URL, rs.AllowLAN)
	if err != nil {
		s.updateRSStatus(rs.ID, func(st *RuleSetStatus) {
			st.LastAttempt, st.LastError = now, err.Error()
			st.Failures++
			if st.Digest == "" {
				st.State = "failed"
			}
		})
		return
	}
	parsed, content, cand, errs := s.fetchCandidates(ctx, rs.URL, sourceMode(rs), rs.Format, rs.Behavior, o, p)
	// A local refusal (EPERM from the host firewall, e.g. the share-switch
	// fence of share_txn.go dropping DNS for a few seconds) is transient:
	// try again shortly instead of waiting for the next schedule.
	for i := 0; content == nil && i < transientRetries && transientFetchErr(errs); i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(transientRetryDelay):
		}
		parsed, content, cand, errs = s.fetchCandidates(ctx, rs.URL, sourceMode(rs), rs.Format, rs.Behavior, o, p)
	}
	if content == nil {
		s.updateRSStatus(rs.ID, func(st *RuleSetStatus) {
			st.LastAttempt, st.LastError = now, strings.Join(errs, "；")
			st.Failures++
			if st.Digest == "" {
				st.State = "failed"
			}
		})
		return
	}
	cur := s.loadRSStatus()[rs.ID]
	if cur != nil && cur.Digest != "" {
		if reason := lessExact(cur, parsed, ordered.KeywordSniffOff); reason != "" {
			_ = os.MkdirAll(s.heldDir(), 0o700)
			_ = writeFileAtomic(filepath.Join(s.heldDir(), rs.ID+".txt"), content, 0o600)
			s.updateRSStatus(rs.ID, func(st *RuleSetStatus) {
				st.LastAttempt, st.LastError, st.State, st.Failures = now, "", "held", 0
				st.Held = &heldVersion{Digest: digestOf(content), Format: parsed.Format, Counts: parsed.Counts, Unsupported: parsed.Unsupported, Reason: reason, FetchedAt: now, Subscription: ruleSetSubscription(t, rs)}
			})
			return
		}
	}
	if err := s.activateRuleSetContent(rs.ID, content, parsed.Format, parsed.Counts, parsed.Unsupported, parsed.Notes, cand.Source, cand.URL, ruleSetSubscription(t, rs), retryApply); err != nil && !errors.Is(err, errRuleSetSourceChanged) {
		s.updateRSStatus(rs.ID, func(st *RuleSetStatus) {
			st.LastAttempt, st.LastError = now, "写入失败，旧版本保留："+err.Error()
			st.Failures++
		})
	}
}

// keywordHeldReason: the held-version reason for more keyword entries; the
// stored one is written for sniffing off and rewritten for the current state
// when shown (ruleSetView).
func keywordHeldReason(from, to int, state string) string {
	return fmt.Sprintf("新版本的 DOMAIN-KEYWORD 从 %d 条变成 %d 条。", from, to) + ordered.KeywordEntriesText(state)
}

// lessExact: the new version executes fewer of its entries in list order
// than the active one (more keyword or unsupported entries).
func lessExact(cur *RuleSetStatus, p ruleset.Parsed, kwState string) string {
	sum := func(m map[string]int) int {
		n := 0
		for _, v := range m {
			n += v
		}
		return n
	}
	if p.Counts["keyword"] > cur.Counts["keyword"] {
		return keywordHeldReason(cur.Counts["keyword"], p.Counts["keyword"], kwState)
	}
	if sum(p.Unsupported) > sum(cur.Unsupported) {
		return fmt.Sprintf("新版本不能执行的条目从 %d 条变成 %d 条", sum(cur.Unsupported), sum(p.Unsupported))
	}
	return ""
}

func digestOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// activateContent replaces the active content atomically, records it and
// asks the host to re-derive the rule domain-sets (best effort: without a
// host the next install does it).
func (s *Server) activateContent(id string, content []byte, format string, counts, unsupported map[string]int, notes []string, source, url string) error {
	return s.activateRuleSetContent(id, content, format, counts, unsupported, notes, source, url, "", false)
}

func (s *Server) activateRuleSetContent(id string, content []byte, format string, counts, unsupported map[string]int, notes []string, source, url, expected string, retryApply bool) error {
	rs := s.rs()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	t, topoErr := s.topology()
	current, found := t.RuleSetByID(id)
	if expected != "" {
		if topoErr != nil {
			return topoErr
		}
		if !found || ruleSetSubscription(t, current) != expected {
			return errRuleSetSourceChanged
		}
	}
	m, err := s.loadRSStatusErr()
	if err != nil {
		return err
	}
	st := m[id]
	if st == nil {
		st = &RuleSetStatus{}
		m[id] = st
	}
	unknownSource := found && st.Applied == rsApplied && !ruleSetSubscriptionMatches(t, current, st)
	if err := os.MkdirAll(s.ruleSetDir(), 0o755); err != nil {
		return err
	}
	p := filepath.Join(s.ruleSetDir(), id+".txt")
	old, readErr := os.ReadFile(p)
	changed := readErr != nil || string(old) != string(content)
	// A crash between atomic file replacement and status persistence can
	// leave the new file alongside the previous successful receipt.
	digest := digestOf(content)
	receiptChanged := st.Digest != digest
	if changed {
		if err := writeFileAtomic(p, content, 0o644); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	st.State, st.FetchedAt, st.LastAttempt, st.LastError, st.Failures = "ok", now, now, "", 0
	st.Digest, st.Format, st.Counts, st.Unsupported, st.Notes, st.Held = digest, format, counts, unsupported, notes, nil
	sourceChanged := false
	if found {
		subscription := ruleSetSubscription(t, current)
		sourceChanged = st.Subscription != "" && st.Subscription != subscription
		st.Subscription = subscription
	}
	if source != "" {
		st.Source, st.URL = source, ruleset.Redact(url)
	}
	if changed || receiptChanged || sourceChanged || retryApply && st.Applied != "" && (st.Applied != rsApplied || st.AppliedManifest == "" || unknownSource) {
		st.AppliedManifest = ""
		fi := rsRegularFile(p)
		switch {
		case s.Lists == nil:
			st.Applied = "宿主执行器不可用：下次安装时生效"
		case fi == nil:
			st.Applied = rsApplyUnknown
		default:
			st.Applied = rsApplyPending
			if rs.pending == nil {
				rs.pending = map[string]rsFileVersion{}
			}
			rs.pending[id] = rsFileVersion{digest: st.Digest, info: fi}
		}
	} else if unknownSource {
		st.Applied, st.AppliedManifest = rsApplyUnknown, ""
	}
	s.saveRSStatus(m)
	s.startRuleSetApplyLocked()
	return nil
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// activeEntries reads a rule-set's active content.
func (s *Server) activeEntries(id string) ([]ordered.Entry, bool) {
	b, err := os.ReadFile(filepath.Join(s.ruleSetDir(), id+".txt"))
	if err != nil {
		return nil, false
	}
	es, err := ordered.UnmarshalEntries(b)
	return es, err == nil
}

// RunRuleSetScheduler fetches every rule-set whose interval elapsed (default
// 24 h) or whose retry after a failure is due, checking every 5 minutes, until ctx ends.
func (s *Server) RunRuleSetScheduler(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		t, err := s.topology()
		if err != nil {
			continue
		}
		for _, rs := range dueRuleSets(t, s.loadRSStatus(), time.Now()) {
			s.startFetch(t, rs, true, false)
		}
	}
}

// retryBackoff: the delay after the 1st, 2nd and 3rd consecutive failure.
// Later failures (likely permanent) wait for the full interval again.
var retryBackoff = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour}

// Transient local refusals are retried within one attempt.
var (
	transientRetries    = 3
	transientRetryDelay = 15 * time.Second
)

// transientFetchErr: every candidate failed with a local EPERM.
func transientFetchErr(errs []string) bool {
	if len(errs) == 0 {
		return false
	}
	for _, e := range errs {
		if !strings.Contains(e, "operation not permitted") {
			return false
		}
	}
	return true
}

// ruleSetInterval is a rule-set's schedule (default 24 h).
func ruleSetInterval(rs model.RuleSet) time.Duration {
	if rs.IntervalSec > 0 {
		return time.Duration(rs.IntervalSec) * time.Second
	}
	return 24 * time.Hour
}

// nextDelay is the wait after the last attempt: a short backoff after a
// failure (never longer than the interval), the interval otherwise.
func nextDelay(rs model.RuleSet, st *RuleSetStatus) time.Duration {
	iv := ruleSetInterval(rs)
	if st != nil && st.LastError != "" && st.Failures > 0 && st.Failures <= len(retryBackoff) {
		if d := retryBackoff[st.Failures-1]; d < iv {
			return d
		}
	}
	return iv
}

// dueRuleSets are the rule-sets whose interval (default 24 h), or retry
// backoff after a failure, elapsed since their last attempt, by ID. A
// rule-set never tried is due at once.
func dueRuleSets(t model.Topology, st map[string]*RuleSetStatus, now time.Time) []model.RuleSet {
	var out []model.RuleSet
	for _, rs := range t.RuleSets {
		x := st[rs.ID]
		last := time.Time{}
		if x != nil {
			last, _ = time.Parse(time.RFC3339, x.LastAttempt)
		}
		if now.Sub(last) >= nextDelay(rs, x) {
			out = append(out, rs)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
