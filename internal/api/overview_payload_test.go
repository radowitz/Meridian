package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/model"
)

type overviewRemoteRead func(context.Context) (hostexec.WGStatus, error)

func (f overviewRemoteRead) RemoteAccessStatus(ctx context.Context) (hostexec.WGStatus, error) {
	return f(ctx)
}

func TestOverviewRemoteAccessPayload(t *testing.T) {
	s := newTest(t)
	topo, err := s.topology()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	status := hostexec.WGStatus{Present: true, ReadAt: now.Format(time.RFC3339)}
	publicKey := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	topo.RemoteAccess = &model.RemoteAccess{
		Enabled: true, Endpoint: "vpn.example.net", ListenPort: 51999,
		IPv6Prefix: model.RecommendedRemoteV6Prefix, KeyID: "overview-test", PublicKey: publicKey(1),
	}
	for i, tc := range []struct {
		name    string
		enabled bool
		age     time.Duration
	}{
		{"手机", true, time.Minute},
		{"平板", true, remoteOnlineWindow},
		{"笔记本", true, remoteOnlineWindow + time.Second},
		{"停用设备", false, time.Minute},
		{"未握手", true, 0},
		{"未应用", true, -1},
	} {
		device := model.RemoteDevice{
			ID: fmt.Sprintf("device-%d", i+1), Name: tc.name, Enabled: tc.enabled, PublicKey: publicKey(byte(i + 2)),
			Mode: model.RemoteModeFull, IPv4: fmt.Sprintf("10.67.0.%d", i+2), IPv6: fmt.Sprintf("2001:db8:67::%d", i+2),
			Notes: "detail only", CreatedAt: status.ReadAt, UpdatedAt: status.ReadAt, KeyCreatedAt: status.ReadAt,
		}
		topo.RemoteAccess.Devices = append(topo.RemoteAccess.Devices, device)
		if tc.age >= 0 {
			p := hostexec.WGPeer{PublicKey: device.PublicKey, RxBytes: 31000, TxBytes: 98000}
			if tc.age > 0 {
				p.LatestHandshake = now.Add(-tc.age).Unix()
			}
			status.Peers = append(status.Peers, p)
		}
	}
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	if issues := remoteIssues(topo); len(issues) > 0 {
		t.Fatalf("invalid remote-access fixture: %+v", issues)
	}
	calls := 0
	var readErr error
	s.RemoteStatus = overviewRemoteRead(func(context.Context) (hostexec.WGStatus, error) {
		calls++
		return status, readErr
	})
	const path = "/api/remote-access"
	full := do(s, http.MethodGet, path, nil)
	slim := do(s, http.MethodGet, path+"?view=overview", nil)
	if full.Code != 200 || slim.Code != 200 || calls != 2 {
		t.Fatalf("detail status %d, overview status %d, host reads %d", full.Code, slim.Code, calls)
	}
	assertOverviewJSON(t, slim.Body.Bytes(), `{
		"enabled":true,"device_count":6,"online_names":["手机","平板"],
		"runtime":{"available":true,"state":"ok"}
	}`)
	var detail struct {
		Devices []remoteDeviceView `json:"devices"`
	}
	decode(t, full, &detail)
	names := []string{}
	for _, d := range detail.Devices {
		if d.Runtime != nil && d.Runtime.Online {
			names = append(names, d.Name)
		}
	}
	if !reflect.DeepEqual(names, []string{"手机", "平板"}) || len(detail.Devices) != 6 || detail.Devices[0].Notes != "detail only" {
		t.Fatalf("detail: %+v", detail)
	}
	logOverviewSizes(t, full.Body.Bytes(), slim.Body.Bytes())

	for _, tc := range []struct {
		present bool
		err     error
		state   string
	}{
		{false, nil, "interface_absent"},
		{true, hostexec.ErrUnavailable, "agent_unavailable"},
		{true, errors.New("host read failed"), "error"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			status.Present, readErr = tc.present, tc.err
			slim := do(s, http.MethodGet, path+"?view=overview", nil)
			var d struct {
				Enabled     bool              `json:"enabled"`
				DeviceCount int               `json:"device_count"`
				OnlineNames []string          `json:"online_names"`
				Runtime     remoteRuntimeView `json:"runtime"`
			}
			decode(t, slim, &d)
			if slim.Code != 200 || !d.Enabled || d.DeviceCount != 6 || d.OnlineNames == nil || len(d.OnlineNames) != 0 ||
				d.Runtime.Available || d.Runtime.State != tc.state || d.Runtime.Reason == "" {
				t.Fatalf("%d %s", slim.Code, slim.Body.String())
			}
		})
	}
	topo.RemoteAccess.Enabled = false
	if err := s.Store.Save(topo); err != nil {
		t.Fatal(err)
	}
	before := calls
	slim = do(s, http.MethodGet, path+"?view=overview", nil)
	if slim.Code != 200 || calls != before {
		t.Fatalf("disabled status %d, host reads %d -> %d", slim.Code, before, calls)
	}
	assertOverviewJSON(t, slim.Body.Bytes(), `{
		"enabled":false,"device_count":6,"online_names":[],
		"runtime":{"available":false,"state":"disabled","reason":"远程接入未启用"}
	}`)
}

type overviewMalformedLink struct{ fakeLinkLog }

func (overviewMalformedLink) LinkJournalCurrent(context.Context) (hostexec.LinkJournalAnswer, error) {
	return hostexec.LinkJournalAnswer{Body: json.RawMessage(`{"objects":"invalid"}`)}, nil
}

func TestOverviewLinkLogPayload(t *testing.T) {
	s, _, _ := linkRig(t)
	const path = "/api/link-log/current"
	full := do(s, http.MethodGet, path, nil)
	slim := do(s, http.MethodGet, path+"?view=overview", nil)
	if full.Code != 200 || slim.Code != 200 {
		t.Fatalf("detail status %d, overview status %d", full.Code, slim.Code)
	}
	var detail linkLogAnswerView
	decode(t, full, &detail)
	if detail.Summary == nil || len(detail.Current) == 0 || detail.Summary.Carrying == nil || detail.Summary.Health == nil {
		t.Fatalf("detail: %s", full.Body.String())
	}
	var overview struct {
		Available bool `json:"available"`
		Summary   struct {
			Objects  int                  `json:"objects"`
			Abnormal []linkOverviewObject `json:"abnormal"`
			Unknown  []linkOverviewObject `json:"unknown"`
		} `json:"summary"`
	}
	decode(t, slim, &overview)
	if !overview.Available || overview.Summary.Objects != 5 ||
		!reflect.DeepEqual(overview.Summary.Abnormal, linkOverviewObjects(detail.Summary.Abnormal, true)) ||
		!reflect.DeepEqual(overview.Summary.Unknown, linkOverviewObjects(detail.Summary.Unknown, false)) {
		t.Fatalf("overview: %s", slim.Body.String())
	}
	for _, field := range []string{`"current"`, `"carrying"`, `"health"`, `"flapping"`, `"since"`, `"last_pass"`, `"last_seen"`, `"source"`, `"level"`} {
		if bytes.Contains(slim.Body.Bytes(), []byte(field)) {
			t.Errorf("unexpected field %s in %s", field, slim.Body.String())
		}
	}
	logOverviewSizes(t, full.Body.Bytes(), slim.Body.Bytes())

	for _, tc := range []struct {
		rt   LinkLogRuntime
		code string
	}{
		{nil, codeLinkLogAgentUnavailable},
		{&fakeLinkLog{err: hostexec.ErrLinkJournalUnsupported}, codeLinkLogAgentOld},
		{&fakeLinkLog{}, codeLinkLogNotRunning},
		{&overviewMalformedLink{}, codeLinkLogReadFailed},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s.LinkLog = tc.rt
			slim := do(s, http.MethodGet, path+"?view=overview", nil)
			var v linkLogAnswerView
			decode(t, slim, &v)
			if slim.Code != 200 || v.Available || v.Code != tc.code || v.Message == "" || v.Summary != nil {
				t.Fatalf("%d %s", slim.Code, slim.Body.String())
			}
		})
	}
	for _, q := range []string{"?unknown=1", "?view=invalid", "?view=overview&view=overview", "?view=overview&id=test"} {
		if rr := do(s, http.MethodGet, path+q, nil); rr.Code != http.StatusBadRequest {
			t.Errorf("accepted %s: %d %s", q, rr.Code, rr.Body.String())
		}
	}
}

func assertOverviewJSON(t *testing.T, raw []byte, expected string) {
	t.Helper()
	var got, want any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(expected), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s, want %s", raw, expected)
	}
}

func logOverviewSizes(t *testing.T, full, slim []byte) {
	t.Helper()
	zipped := func(data []byte) int {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Len()
	}
	t.Logf("response bytes %d -> %d (gzip %d -> %d)", len(full), len(slim), zipped(full), zipped(slim))
	if len(slim) >= len(full) {
		t.Fatal("overview payload did not shrink")
	}
}
