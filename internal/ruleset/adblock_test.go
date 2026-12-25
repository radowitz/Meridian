package ruleset

import (
	"strings"
	"testing"

	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
)

func TestAdBlockScopeAndLimits(t *testing.T) {
	rs := model.RuleSet{ID: "ad-check", Name: "AdBlock", URL: "https://raw.githubusercontent.com/dler-io/Rules/main/Clash/Provider/AdBlock.yaml"}
	rs.AdBlock = DefaultAdBlock(rs)
	if rs.AdBlock == nil || !rs.AdBlock.SkipPCDN {
		t.Fatal("new subscription did not separate PCDN")
	}
	rule := model.Rule{ID: "ads", RuleSet: rs.ID, MatchType: model.MatchRuleSet, TargetAction: model.ActionReject, Enabled: true}
	tp := model.Topology{Rules: []model.Rule{rule}}
	if AdBlockRule(tp, rs) != rule.ID {
		t.Fatal("not recognized")
	}
	other := rs
	other.URL = "https://other.example/dler-io/Rules/main/Clash/Provider/AdBlock.yaml"
	if DefaultAdBlock(other) != nil || AdBlockRule(tp, other) != "" {
		t.Fatal("other feed")
	}
	for _, edit := range []func(*model.Rule){
		func(r *model.Rule) { r.SourceIPv6 = "2001:db8::2" },
		func(r *model.Rule) { r.Enabled = false },
		func(r *model.Rule) { r.TargetAction = model.ActionDirect },
		func(r *model.Rule) { r.Domains = []string{"shared.example"} },
	} {
		tp.Rules[0] = rule
		edit(&tp.Rules[0])
		if AdBlockRule(tp, rs) != "" {
			t.Fatal("ambiguous scope")
		}
	}
	tp.Rules = []model.Rule{rule, rule}
	if AdBlockRule(tp, rs) != "" {
		t.Fatal("shared provider")
	}
	ex := AdBlockExclusions(rs.AdBlock)
	for _, e := range ex {
		if e.Kind != ordered.OnlySuffix || strings.HasSuffix(e.Value, "bilibili.com") || strings.HasSuffix(e.Value, "biliapi.com") {
			t.Fatalf("%+v", e)
		}
	}
	rs.Exclude = make([]string, ordered.MaxExclusions-len(ex))
	if err := ValidateAdBlock(rs); err != nil {
		t.Fatal(err)
	}
	rs.AdBlock.Exceptions = []model.AdBlockException{{Domain: "ads.example", Scope: "exact"}}
	if ValidateAdBlock(rs) == nil {
		t.Fatal("combined limit")
	}
	rs.Exclude = nil
	rs.AdBlock.Exceptions[0].ExpiresAt = "invalid"
	if ValidateAdBlock(rs) == nil {
		t.Fatal("invalid expiry")
	}
}
