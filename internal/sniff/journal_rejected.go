package sniff

import (
	"net/netip"
	"sort"
	"time"

	"github.com/radowitz/meridian/internal/ordered"
)

const journalRejectedDomainLimit = 20

type JournalRejectedDomain struct {
	Domain string    `json:"domain"`
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
}

type JournalRejectedDomains struct {
	Total         int                     `json:"total"`
	UniqueDomains int                     `json:"unique_domains"`
	Unattributed  int                     `json:"unattributed"`
	Domains       []JournalRejectedDomain `json:"domains"`
}

func (j *Journal) rejectedDomains(q parsedQuery, recordNames bool) *JournalRejectedDomains {
	out := &JournalRejectedDomains{Domains: make([]JournalRejectedDomain, 0, journalRejectedDomainLimit)}
	// Exact counts need one entry per distinct matched name. The journal
	// streams records and the reply retains only the twenty ranked entries.
	byName := make(map[string]JournalRejectedDomain)
	j.each(netip.Addr{}, func(r *JournalRecord) bool {
		if r.Result != ClassRejected || r.RuleID != q.RejectRuleID {
			return true
		}
		at := r.EndTime()
		if at.Before(q.from) || !at.Before(q.to) {
			return true
		}
		out.Total++
		if !recordNames || r.By == ordered.ByAddr || r.Name == "" {
			out.Unattributed++
			return true
		}
		name, ok, _ := normHost(r.Name)
		if !ok {
			out.Unattributed++
			return true
		}
		domain := byName[name]
		domain.Domain = name
		domain.Count++
		if at.After(domain.LastAt) {
			domain.LastAt = at.UTC()
		}
		byName[name] = domain
		return true
	})
	out.UniqueDomains = len(byName)
	for _, domain := range byName {
		i := sort.Search(len(out.Domains), func(i int) bool {
			other := out.Domains[i]
			return domain.Count > other.Count || (domain.Count == other.Count && domain.Domain < other.Domain)
		})
		if i == journalRejectedDomainLimit {
			continue
		}
		if len(out.Domains) < journalRejectedDomainLimit {
			out.Domains = append(out.Domains, JournalRejectedDomain{})
		}
		copy(out.Domains[i+1:], out.Domains[i:])
		out.Domains[i] = domain
	}
	return out
}
