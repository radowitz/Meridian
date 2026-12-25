package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
	"github.com/radowitz/meridian/internal/ruleset"
)

func adBlockTarget(t model.Topology) (model.RuleSet, string, error) {
	for _, rs := range t.RuleSets {
		if id := ruleset.AdBlockRule(t, rs); id != "" {
			return rs, id, nil
		}
	}
	return model.RuleSet{}, "", errors.New("需要单独用于一条全局拒绝规则的 Dler AdBlock 订阅")
}

func (s *Server) adBlockSynced(t model.Topology) bool {
	c, err := s.compileStatus(t)
	if err != nil {
		return false
	}
	ap := s.applier(true)
	inst, err := ap.Installed()
	return c.installState(ap, inst, err).State == "in_sync"
}

func (s *Server) getAdBlock(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	t, err := s.topology()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	rs, id, err := adBlockTarget(t)
	if err != nil {
		writeJSON(w, 200, map[string]any{"available": false, "reason": err.Error()})
		return
	}
	es, ok := s.activeEntries(rs.ID)
	if !ok {
		writeJSON(w, 200, map[string]any{"available": false, "reason": "广告规则集尚未下载或无法读取"})
		return
	}
	// Count only present, independently switchable entries.
	p := model.AdBlockPolicy{}
	if rs.AdBlock != nil {
		p = *rs.AdBlock
	}
	p.SkipPCDN = false
	other := append(ruleset.ExclusionEntries(rs.Exclude), ruleset.AdBlockExclusions(&p)...)
	active := ordered.ApplyExclusions(es, other).Entries
	n := ordered.ApplyExclusions(active, ruleset.AdBlockExclusions(&model.AdBlockPolicy{SkipPCDN: true})).Removed
	synced := s.ruleSetAppliedCurrent(t, rs.ID)
	shown := []model.AdBlockException{}
	pending := !synced
	now := s.now()
	for _, x := range p.Exceptions {
		if at, err := time.Parse(time.RFC3339, x.ExpiresAt); !x.Retiring && err == nil && !at.After(now) {
			x.Retiring = true
			pending = true
			shown = append(shown, x)
			continue
		}
		if !x.Retiring || !synced {
			shown = append(shown, x)
		}
	}
	writeJSON(w, 200, map[string]any{"available": true, "rule_id": id, "rule_set_id": rs.ID, "pcdn_count": n,
		"pcdn_enabled": rs.AdBlock == nil || !rs.AdBlock.SkipPCDN, "exceptions": shown, "apply_pending": pending})
}

type adBlockEdit struct {
	ID      string `json:"rule_set_id"`
	Action  string `json:"action"`
	Domain  string `json:"domain"`
	Scope   string `json:"scope"`
	TTL     *int   `json:"ttl_seconds"`
	Enabled *bool  `json:"enabled"`
}

// A resolver suffix cannot have a hole for one child. Show the actual
// coverage before confirmation, and re-check it against the current file.
func (s *Server) adBlockPreview(t model.Topology, id, domain string) (model.AdBlockException, error) {
	var x model.AdBlockException
	name, ok := ordered.NormDomain(domain)
	_, ipErr := netip.ParseAddr(name)
	if !ok || !strings.Contains(name, ".") || ipErr == nil {
		return x, errors.New("请输入有效域名")
	}
	es, ok := s.activeEntries(id)
	if !ok {
		return x, errors.New("无法读取广告订阅")
	}
	for _, e := range ordered.ApplyExclusions(es, compile.RuleSetExclusions(t, id)).Entries {
		if !e.Matches(ordered.Query{Name: name}) {
			continue
		}
		switch e.Kind {
		case ordered.Exact:
			if x.Domain == "" {
				x.Domain, x.Scope = name, "exact"
			}
		case ordered.Suffix:
			if x.Domain == "" || len(e.Value) <= len(x.Domain) {
				x.Domain, x.Scope = e.Value, "suffix"
			}
		default:
			return x, errors.New("命中关键词或通配符，请在规则集内核对覆盖范围")
		}
	}
	if !strings.Contains(x.Domain, ".") {
		return x, errors.New("没有可放行的广告域名条目，可能已排除或仅命中 IP 规则")
	}
	return x, nil
}

func (s *Server) postAdBlock(w http.ResponseWriter, r *http.Request) {
	var b adBlockEdit
	if decodeBody(w, r, &b) != nil || b.ID == "" {
		writeErr(w, 400, errors.New("请指定广告订阅和操作"))
		return
	}
	if b.Action == "preview" {
		t, err := s.topology()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		rs, _, err := adBlockTarget(t)
		if err != nil || b.ID != rs.ID {
			writeErr(w, 409, errors.New("广告规则已变化，请刷新"))
			return
		}
		x, err := s.adBlockPreview(t, b.ID, b.Domain)
		if err != nil {
			writeErr(w, 422, err)
			return
		}
		writeJSON(w, 200, x)
		return
	}
	_, before, issues, err := s.saveRulesChecked(func(t *model.Topology) error {
		rs, _, err := adBlockTarget(*t)
		if err != nil || rs.ID != b.ID {
			return errors.New("409:广告规则已变化，请刷新")
		}
		p := rs.AdBlock
		if p == nil {
			p = &model.AdBlockPolicy{}
		}
		switch b.Action {
		case "pcdn":
			if b.Enabled == nil {
				return errors.New("400:请指定 PCDN 开关状态")
			}
			p.SkipPCDN = !*b.Enabled
		case "allow":
			if b.TTL == nil || !slices.Contains([]int{0, 900, 3600, 86400}, *b.TTL) {
				return errors.New("400:请选择放行时长")
			}
			x, err := s.adBlockPreview(*t, b.ID, b.Domain)
			if err != nil || x.Domain != b.Domain || x.Scope != b.Scope {
				return errors.New("409:放行范围已变化，请重新确认")
			}
			if *b.TTL > 0 {
				if !t.Settings.RulesAutoApplyOn() {
					return errors.New("409:临时放行需要先启用规则自动生效")
				}
				x.ExpiresAt = s.now().Add(time.Duration(*b.TTL) * time.Second).Format(time.RFC3339)
			}
			for _, old := range p.Exceptions {
				if old.Domain == x.Domain {
					return errors.New("409:域名已有放行或等待回收，请刷新")
				}
			}
			p.Exceptions = append(p.Exceptions, x)
		case "revoke":
			i := slices.IndexFunc(p.Exceptions, func(x model.AdBlockException) bool {
				return !x.Retiring && x.Domain == b.Domain && (b.Scope == "" || x.Scope == b.Scope)
			})
			if i < 0 {
				return errors.New("409:放行条目不存在，请刷新")
			}
			// A failed install must not discard the only evidence needed to
			// retry a revocation. The worker also collects committed removals.
			p.Exceptions[i].Retiring = true
		default:
			return errors.New("400:未知的广告拦截操作")
		}
		for i := range t.RuleSets {
			if t.RuleSets[i].ID == rs.ID {
				t.RuleSets[i].AdBlock = p
			}
		}
		return nil
	})
	if s.writeSaveErr(w, issues, err) {
		return
	}
	writeJSON(w, 200, withRulesAuto(map[string]any{}, s.rulesAutoAfterSave(before, "adblock")))
}

// Keep compilation independent of wall time. Mark due leases for removal in
// storage first. On restart or failed activation retry only if re-inserting
// just those leases exactly reproduces the installed configuration.
func (s *Server) expireAdBlock() {
	t, err := s.topology()
	if err != nil {
		return
	}
	now := s.now()
	due := func(x model.AdBlockException) bool {
		at, err := time.Parse(time.RFC3339, x.ExpiresAt)
		return !x.Retiring && err == nil && !now.Before(at)
	}
	retiring := func(x model.AdBlockException) bool { return x.Retiring }
	hasDue, hasOld := false, false
	for _, rs := range t.RuleSets {
		if p := rs.AdBlock; p != nil {
			hasDue = hasDue || slices.ContainsFunc(p.Exceptions, due)
			hasOld = hasOld || slices.ContainsFunc(p.Exceptions, retiring)
		}
	}
	if !hasDue && !hasOld {
		return
	}
	synced := hasOld && s.adBlockSynced(t)
	if synced {
		for _, rs := range t.RuleSets {
			if rs.AdBlock != nil && slices.ContainsFunc(rs.AdBlock.Exceptions, retiring) && ruleset.AdBlockRule(t, rs) != "" && !s.ruleSetAppliedCurrent(t, rs.ID) {
				synced = false
				break
			}
		}
	}
	// Compare the read snapshot under Store.Update. Never discard a marker
	// based on the status of a different topology.
	if hasDue || synced {
		next, before, _, err := s.saveRulesChecked(func(cur *model.Topology) error {
			if canonJSON(*cur) != canonJSON(t) {
				return errors.New("topology changed")
			}
			for _, rs := range cur.RuleSets {
				p := rs.AdBlock
				if p == nil {
					continue
				}
				if synced {
					p.Exceptions = slices.DeleteFunc(p.Exceptions, retiring)
				}
				for i, x := range p.Exceptions {
					if due(x) {
						p.Exceptions[i].Retiring = true
					}
				}
			}
			return nil
		})
		if err != nil || !hasDue {
			return
		}
		if !hasOld || synced {
			s.rulesAutoAfterSave(before, "adblock_expiry")
			return
		}
		t = next
	}
	before := rulePartsOf(t)
	for _, rs := range before.RuleSets {
		if p := rs.AdBlock; p != nil {
			for i := range p.Exceptions {
				p.Exceptions[i].Retiring = false
			}
		}
	}
	s.rulesAuto.mu.Lock()
	idle := s.rulesAuto.active == 0 && s.rulesAuto.timer == nil
	s.rulesAuto.mu.Unlock()
	if idle && t.Settings.RulesAutoApplyOn() {
		if _, reason := s.rulesInSync(before); reason == "" {
			s.rulesAutoAfterSave(before, "adblock_expiry")
		}
	}
}

func (s *Server) RunAdBlockExpiry(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		s.expireAdBlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
