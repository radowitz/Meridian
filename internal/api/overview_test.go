package api

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestOverviewProjection(t *testing.T) {
	s := newTest(t)
	do(s, "GET", "/api/topology", nil)
	rr := do(s, http.MethodPost, "/api/ssh-credentials", []byte(`{"name":"not-on-overview","kind":"private_key","generate":true}`))
	if rr.Code != 201 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	var key struct{ Credential credView }
	decode(t, rr, &key)
	rr = do(s, "POST", "/api/servers", mustJSON(map[string]any{"name": "private-server-name", "address": "198.51.100.20", "auth": "key", "credential_id": key.Credential.ID}))
	if rr.Code != 201 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	rr = do(s, "GET", "/api/overview", nil)
	if rr.Code != 200 {
		t.Fatalf("overview %d", rr.Code)
	}
	for _, bad := range []string{"private-server-name", "not-on-overview", "198.51.100.20", "private_key", "public_key", "credential_id", "server_name", "member_status", "in_use_by"} {
		if strings.Contains(rr.Body.String(), bad) {
			t.Fatalf("detail leaked %s", bad)
		}
	}
	var v struct {
		Nodes     []struct{ ID, Name string }
		Resources struct{ Servers, Credentials, Unready int }
		Groups    []struct {
			ID, Name, Target string
			Actual           actualView
			Model            modelView
		}
		Inactive []string
	}
	decode(t, rr, &v)
	topo, err := s.topology()
	if err != nil || len(v.Nodes) != len(topo.Nodes) || len(v.Groups) != len(topo.Groups) || v.Inactive == nil {
		t.Fatalf("incomplete projection: %v", err)
	}
	if v.Resources.Servers != 1 || v.Resources.Unready != 1 || v.Resources.Credentials != 1 {
		t.Fatalf("resources %+v", v.Resources)
	}
	for i, n := range topo.Nodes {
		if n.ID != v.Nodes[i].ID || n.Name != v.Nodes[i].Name {
			t.Fatal(n.ID)
		}
	}
	var g struct{ Groups []groupView }
	decode(t, do(s, "GET", "/api/region-groups", nil), &g)
	for i, x := range g.Groups {
		y := v.Groups[i]
		if x.ID != y.ID || x.Name != y.Name || x.Target != y.Target || !reflect.DeepEqual(x.Model, y.Model) || x.Actual.State != y.Actual.State || x.Actual.Active != y.Actual.Active {
			t.Fatalf("group %s differs", x.ID)
		}
	}
}
