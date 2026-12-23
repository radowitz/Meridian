package api

import (
	"net/http"

	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/model"
)

// Only facts the overview needs. Keep editor documents, server identities,
// public keys and job history out of the landing page.
type overviewNode struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Role      model.Role `json:"role"`
	Managed   bool       `json:"managed"`
	External  bool       `json:"external"`
	HasServer bool       `json:"has_server"`
	HasKey    bool       `json:"has_key"`
}

type overviewResources struct {
	Credentials int `json:"credentials"`
	Servers     int `json:"servers"`
	Unready     int `json:"unready"`
}

type overviewGroup struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Region string     `json:"region,omitempty"`
	Target string     `json:"target"`
	Actual actualView `json:"actual"`
	Model  modelView  `json:"model"`
}

func (s *Server) getOverview(w http.ResponseWriter, r *http.Request) {
	// Open before loading the topology, as resCtx does. A missing credential
	// store should leave its counts unknown, not hide the other cards.
	cs, credErr := s.credStore()
	t, err := s.topology()
	if err != nil {
		writeResErr(w, err)
		return
	}
	var resources *overviewResources
	if credErr == nil {
		servers := cs.Servers()
		resources = &overviewResources{Credentials: len(cs.SSHCredentials()), Servers: len(servers)}
		for _, sv := range servers {
			if !s.serverView(cs, sv, t).Ready {
				resources.Unready++
			}
		}
	}
	nodes := make([]overviewNode, 0, len(t.Nodes))
	for _, n := range t.Nodes {
		nodes = append(nodes, overviewNode{ID: n.ID, Name: n.Name, Role: n.Role, Managed: n.Managed, External: n.External != nil, HasServer: n.ServerID != "", HasKey: n.PublicKey != ""})
	}
	// Only stale, no longer observed objects are historical. A fresh alarm
	// is always current. Avoid asking the host to check the journal unit.
	inactive := []string{}
	if info, e := compile.LinkJournalFor(t, s.unlockDecisions(t)); e == nil {
		for _, o := range info.Objects {
			if !o.Observed && (o.Class == "sniff_target" || o.Class == "external_exit") {
				inactive = append(inactive, o.Kind+"|"+o.ID)
			}
		}
	}
	plans, rt, hs := plansOf(t), s.groupRuntime(), s.hubSet(r.Context(), t)
	groups := make([]overviewGroup, 0, len(t.Groups))
	for _, g := range sortedGroups(t) {
		x := viewGroup(t, g, plans, rt, hs)
		x.Actual.ServerName = ""
		groups = append(groups, overviewGroup{ID: g.ID, Name: g.Name, Region: g.Region, Target: x.Target, Model: x.Model, Actual: x.Actual})
	}
	// Preserve the same per-hub read eligibility and freshness as the exits page.
	hints := []map[string]any{}
	for _, h := range hs.views(t) {
		hint := map[string]any{"readable": h.Readable, "refreshing": h.Refreshing}
		if l := h.LastRead; l != nil {
			hint["last_read"] = map[string]any{"read_at": l.ReadAt, "current_hub": l.CurrentHub}
		}
		hints = append(hints, hint)
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "resources": resources, "groups": groups, "inactive": inactive, "hubs": hints})
}
