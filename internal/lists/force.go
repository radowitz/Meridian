package lists

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Shrink describes only the relative size guard, never a minimum or parse failure.
type Shrink struct {
	Previous  int `json:"previous"`
	Candidate int `json:"candidate"`
}

func (s Shrink) blocked() bool {
	return s.Previous >= 200 && s.Candidate <= (s.Previous-1)/2
}

const shrinkMessage = "only %d entries where the published list has %d: refusing a shrink by more than half"

// ForceShrink identifies one failed attempt. Evidence binds the host's original
// report and URL without accepting a download address in a request.
type ForceShrink struct {
	List   string `json:"list"`
	Source string `json:"source"`
	Shrink
	Evidence string `json:"evidence"`
}

func (f ForceShrink) Kind() string {
	switch {
	case f.List == "chnroute4" || f.List == "chnroute6":
		return KindChnroute
	case strings.HasPrefix(f.List, "geosite:") && CategoryRe.MatchString(strings.TrimPrefix(f.List, "geosite:")):
		return KindGeosite
	}
	return ""
}

func (f ForceShrink) Valid() bool {
	return f.Kind() != "" && (f.Source == SourceDomestic || f.Source == SourceOverseas) && f.Candidate > 0 && f.Shrink.blocked()
}

func (f ForceShrink) Matches(policy Policy, geo []string, chn, rules bool) bool {
	if !f.Valid() || f.Evidence == "" || string(policy) != f.Source || rules {
		return false
	}
	if f.Kind() == KindChnroute {
		return chn && len(geo) == 0
	}
	return !chn && len(geo) == 1 && f.List == "geosite:"+geo[0]
}

// WithShrinks also handles reports written before the guard was structured.
// Always rebuild on a copy, never trust a cached hint or a row's joined error.
func (r Report) WithShrinks() Report {
	r.Lists = slices.Clone(r.Lists)
	for i := range r.Lists {
		l := &r.Lists[i]
		l.Attempts = slices.Clone(l.Attempts)
		for j := range l.Attempts {
			a := &l.Attempts[j]
			a.Shrink = nil
			if l.Updated || !l.Kept || l.Current == nil || a.OK || a.URL == "" {
				continue
			}
			f := ForceShrink{List: l.List, Source: a.Source}
			if _, err := fmt.Sscanf(a.Error, shrinkMessage, &f.Candidate, &f.Previous); err != nil ||
				!f.Valid() || f.Kind() != l.Kind || f.Previous != l.Current.Count ||
				a.Error != fmt.Sprintf(shrinkMessage, f.Candidate, f.Previous) {
				continue
			}
			a.Shrink = &f.Shrink
		}
	}
	return r
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (r Report) evidence(url string) string {
	return digest([]byte(r.StartedAt.UTC().String() + "\n" + url))
}

func (r Report) Confirmation(f ForceShrink) (ForceShrink, bool) {
	for _, l := range r.Lists {
		if l.List != f.List {
			continue
		}
		for _, a := range l.Attempts {
			if a.Source == f.Source && a.Shrink != nil && *a.Shrink == f.Shrink {
				f.Evidence = r.evidence(a.URL)
				return f, true
			}
		}
	}
	return ForceShrink{}, false
}

type baseline struct {
	count int
	hash  string
}

func (u *Updater) baseline(list string) baseline {
	if name, ok := strings.CutPrefix(list, "geosite:"); ok {
		return readBaseline(filepath.Join(u.geoDir(), FileName(name)+".txt"))
	}
	return readBaseline(filepath.Join(u.stateDir(), fileOf(list)))
}

// Bindings stay in the host status file. Old reports lack hashes and are
// checked against their source URL, version and counts.
type binding struct {
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
}

type storedStatus struct {
	Status
	Bindings map[string]binding `json:"shrink_bindings,omitempty"`
}

var errStale = errors.New("上次更新记录、来源或当前名单已变化，请先正常更新名单，再重新确认")

func (u *Updater) confirm(req Request, srcs []Source, st storedStatus) (binding, error) {
	f := *req.Force
	if !f.Matches(req.Policy, req.Geosite, req.Chnroute, req.Rules) || req.Chnroute && len(req.Keywords) != 0 ||
		len(srcs) != 1 || srcs[0].Name != f.Source || st.Last == nil {
		return binding{}, errStale
	}
	old, ok := st.Last.WithShrinks().Confirmation(f)
	url := srcs[0].listURL(f.List)
	if !ok || old != f || f.Evidence != st.Last.evidence(url) || st.Published[f.List].Count != f.Previous {
		return binding{}, errStale
	}
	prev := u.baseline(f.List)
	b := st.Bindings[f.List+"/"+f.Source]
	if prev.count != f.Previous || b.Baseline != "" && b.Baseline != prev.hash {
		return binding{}, errStale
	}
	b.Baseline = prev.hash
	return b, nil
}

// Run this only AFTER all shape, address and minimum checks pass.
func (st *storedStatus) checkSize(force *ForceShrink, expected binding, list, source string, prev baseline, count int, content func() []byte) error {
	if force != nil {
		if count != force.Candidate || expected.Candidate != "" && digest(content()) != expected.Candidate {
			return errors.New("重新下载的名单条数或内容已变化，请先正常更新名单，再重新确认")
		}
		return nil
	}
	if (Shrink{Previous: prev.count, Candidate: count}).blocked() {
		if st.Bindings == nil {
			st.Bindings = map[string]binding{}
		}
		st.Bindings[list+"/"+source] = binding{Baseline: prev.hash, Candidate: digest(content())}
		return fmt.Errorf(shrinkMessage, count, prev.count)
	}
	return nil
}

func forceFailure(ctx context.Context, err error) error {
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("重新下载超时，已保留原名单，请先正常更新名单，再重新确认")
	}
	return fmt.Errorf("重新下载或校验失败，已保留原名单：%w", err)
}
