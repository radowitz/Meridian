package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/sniff"
)

const adBlockStatsIDScope = "计数按历史规则 ID 汇总，可能包含同 ID 的旧规则拒绝。"

type adBlockStatsView struct {
	Available bool      `json:"available"`
	Reason    string    `json:"reason,omitempty"`
	Since     time.Time `json:"since"`
	Until     time.Time `json:"until"`
	sniff.JournalRejectedDomains
}

func (s *Server) getAdBlockStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	window := query["window"]
	if err != nil || (len(query) > 0 && (len(query) != 1 || len(window) != 1 || window[0] != "24h")) {
		writeErr(w, http.StatusBadRequest, errors.New("只支持 window=24h"))
		return
	}
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	until := time.Now().UTC()
	out := adBlockStatsView{Since: until.Add(-24 * time.Hour), Until: until}
	out.Domains = []sniff.JournalRejectedDomain{}
	rs, ruleID, err := adBlockTarget(t)
	rt := s.sniffJournalRT()
	switch {
	case err != nil || ruleID == "":
		out.Reason = "当前拓扑没有唯一的广告拒绝规则"
	case !t.SniffOn():
		out.Reason = "连接嗅探未开启"
	case rt == nil:
		out.Reason = "宿主代理的连接日志不可用"
	default:
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		recordNames := t.Settings.Sniff.RecordNames
		ans, err := rt.SniffJournal(ctx, sniff.JournalQuery{
			Result: sniff.ClassRejected, RejectRuleID: ruleID, OmitNames: !recordNames,
			From: out.Since.Format(time.RFC3339Nano), To: out.Until.Format(time.RFC3339Nano),
		})
		var page struct {
			RecordNames     bool                          `json:"record_names"`
			RejectedDomains *sniff.JournalRejectedDomains `json:"rejected_domains"`
		}
		switch {
		case errors.Is(err, hostexec.ErrUnavailable):
			out.Reason = "宿主代理的连接日志不可用"
		case err != nil:
			out.Reason = "无法读取广告拦截统计"
		case ans.Code == "no_socket" || ans.Code == "no_journal":
			out.Reason = "网关的嗅探连接日志不可用"
		case ans.Code == "bad_request":
			out.Reason = "当前网关版本不支持广告拦截统计"
		case ans.Code != "" || json.Unmarshal(ans.Body, &page) != nil:
			out.Reason = "无法读取广告拦截统计"
		case page.RejectedDomains == nil:
			out.Reason = "当前网关版本不支持广告拦截统计"
		default:
			s.finishAdBlockStats(&out, t, rs, ruleID, recordNames && page.RecordNames, *page.RejectedDomains)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) finishAdBlockStats(out *adBlockStatsView, t model.Topology, rs model.RuleSet, ruleID string, names bool, stats sniff.JournalRejectedDomains) {
	ranked := []sniff.JournalRejectedDomain{}
	listVerified := len(stats.Domains) == 0
	if names && !listVerified {
		if entries, ok := s.adBlockStatsEntries(t, rs); ok {
			listVerified = true
			// A current exception does not erase an earlier block.
			matcher := ordered.Compile([]ordered.Rule{{ID: ruleID, Entries: entries}}, ordered.Tail{}, -1)
			for _, row := range stats.Domains {
				if matcher.Decide(ordered.Request{Name: row.Domain}).By == ordered.ByName {
					ranked = append(ranked, row)
				}
			}
		}
	}

	// A journal read may outlive a privacy or rule change. Check stored
	// state immediately before using any result that could disclose names.
	current, found, err := s.Store.Load()
	if err != nil {
		out.Reason = "无法确认当前嗅探隐私设置"
		return
	}
	currentSource, currentRule, err := adBlockTarget(current)
	if !found || !current.SniffOn() || err != nil || currentRule != ruleID || currentSource.ID != rs.ID || ruleSetSubscription(current, currentSource) != ruleSetSubscription(t, rs) {
		out.Reason = "统计期间嗅探或广告规则已变更，请重新查询"
		return
	}
	out.Available = true
	if !names || !current.Settings.Sniff.RecordNames {
		out.Total, out.Unattributed = stats.Total, stats.Total
		out.Reason = "域名记录未开启。" + adBlockStatsIDScope
		return
	}
	out.JournalRejectedDomains = stats
	out.Domains = ranked
	switch {
	case !listVerified:
		out.Reason = "无法核实当前广告名单的来源。" + adBlockStatsIDScope
	case stats.Total > 0:
		out.Reason = "排行仅展示前 20 个候选中匹配当前广告订阅原始名单的域名。" + adBlockStatsIDScope
	}
}

func (s *Server) adBlockStatsEntries(t model.Topology, rs model.RuleSet) ([]ordered.Entry, bool) {
	// A changed subscription can leave its old active file on disk until
	// the next fetch. Require evidence about both the source and the bytes.
	status := s.loadRSStatus()[rs.ID]
	if status == nil || status.Digest == "" || !ruleSetSubscriptionMatches(t, rs, status) {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.ruleSetDir(), rs.ID+".txt"))
	if err != nil || digestOf(data) != status.Digest {
		return nil, false
	}
	entries, err := ordered.UnmarshalEntries(data)
	return entries, err == nil
}
