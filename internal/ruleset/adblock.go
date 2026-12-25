package ruleset

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/ordered"
)

// The normalized subscription no longer carries comments. Pin just the
// audited suffixes from dler-io/Rules 43ba14bc, Clash/Provider/AdBlock.yaml.
// Three exact Bilibili ad domains share the section and must not be exempt.
// Unknown additions stay subject to normal blocking pending review.
var pcdnSuffixes = []string{
	"abcdefgaijkl.com",
	"abcdegghijkl.com",
	"alphawebzzz.com",
	"clipspacexyy.com",
	"datapixelzzx.com",
	"dddfe.com",
	"demoforge.site",
	"dooquuequezi.com",
	"eeeam.com",
	"flexcloudyz.com",
	"gaetausohyei.com",
	"gliderboxxyy.com",
	"gncrr.live",
	"ijklmnopqrst.com",
	"kaiwaijaicai.com",
	"lmnopqrstuvw.com",
	"netvisorhub.com",
	"opqrsduvwxyz.com",
	"ourdvsss.com",
	"qrstuvwxyzab.com",
	"quantazoomz.com",
	"roongeimahwo.com",
	"scwl.cn",
	"solseed.cn",
	"solseedr.cn",
	"stormfluxixx.com",
	"taishoopecei.com",
	"techvortexz1.com",
	"thefirstchain.com",
	"wiebaijitamo.com",
	"xionguamaqui.com",
	"xyxyzz.com",
	"zeicaefiegoh.com",
	"zhenidc.cn",
	"zhenxcloud.cn",
	"zhenxuancdn.cn",
	"zhenxuancloud.com",
	"zhenxuanidc.cn",
	"zhenxyun.cn",
	"zonerushappz.com",
	"zxycdn.cn",
	"zyxwvutsrqpo.com",
}

func isDlerAdBlock(rs model.RuleSet) bool {
	org, repo, _, file, ok := GitHubRaw(rs.URL)
	return ok && strings.EqualFold(rs.Name, "AdBlock") && strings.EqualFold(org, "dler-io") &&
		strings.EqualFold(repo, "Rules") && file == "Clash/Provider/AdBlock.yaml"
}

// DefaultAdBlock applies only to new subscriptions. Existing deployments
// keep their compiled output until the operator changes the setting.
func DefaultAdBlock(rs model.RuleSet) *model.AdBlockPolicy {
	if isDlerAdBlock(rs) {
		return &model.AdBlockPolicy{SkipPCDN: true}
	}
	return nil
}

// Never apply exceptions to a provider also used by another policy.
func AdBlockRule(t model.Topology, rs model.RuleSet) string {
	if !ordered.RuleSetIDOK(rs.ID) || !isDlerAdBlock(rs) {
		return ""
	}
	id := ""
	for _, r := range t.Rules {
		if r.RuleSet != rs.ID {
			continue
		}
		if id != "" || !r.Enabled || r.Overridden || r.MatchType != model.MatchRuleSet || r.TargetAction != model.ActionReject || len(r.Domains) != 0 || r.SourceMAC != "" || r.SourceIPv4 != "" || r.SourceIPv6 != "" {
			return ""
		}
		id = r.ID
	}
	return id
}

func AdBlockExclusions(p *model.AdBlockPolicy) []ordered.Entry {
	var out []ordered.Entry
	if p.SkipPCDN {
		for _, d := range pcdnSuffixes {
			out = append(out, ordered.Entry{Kind: ordered.OnlySuffix, Value: d})
		}
	}
	for _, x := range p.Exceptions {
		if x.Retiring {
			continue
		}
		e := ordered.Entry{Kind: ordered.Exact, Value: x.Domain}
		if x.Scope == "suffix" {
			e.Kind = ordered.Suffix
		}
		if x.ExpiresAt != "" {
			at, err := time.Parse(time.RFC3339, x.ExpiresAt)
			if err != nil {
				continue
			}
			e = ordered.Until(e, at)
		}
		out = append(out, e)
	}
	return out
}

func ValidateAdBlock(rs model.RuleSet) error {
	p := rs.AdBlock
	if p == nil {
		return nil
	}
	n := len(p.Exceptions) + len(rs.Exclude)
	if p.SkipPCDN {
		n += len(pcdnSuffixes)
	}
	if n > ordered.MaxExclusions {
		return errors.New("广告放行、PCDN 和手动排除条目合计超过上限")
	}
	seen := map[string]bool{}
	for _, x := range p.Exceptions {
		d, ok := ordered.NormDomain(x.Domain)
		_, ipErr := netip.ParseAddr(d)
		if !ok || d != x.Domain || !strings.Contains(d, ".") || ipErr == nil || seen[d] || (x.Scope != "exact" && x.Scope != "suffix") {
			return errors.New("广告放行域名或范围不合法，或条目重复")
		}
		seen[d] = true
		if x.ExpiresAt != "" {
			if _, err := time.Parse(time.RFC3339, x.ExpiresAt); err != nil {
				return errors.New("广告放行到期时间无效")
			}
		}
	}
	return nil
}
