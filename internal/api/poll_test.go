package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"testing"
)

func TestPollTrafficWire(t *testing.T) {
	v := trafficView{Available: true, ReadAt: "2026-12-23T09:00:00Z", Windows: map[string]trafficWindow{}}
	for _, k := range []string{"24h", "7d", "live"} {
		v.Windows[k] = trafficWindow{Since: v.ReadAt, Until: v.ReadAt, CoveredSec: 123, Proto: protocolWindow{Available: true, Since: v.ReadAt, CoveredSec: 123}}
	}
	for _, header := range []string{"gzip", "gzip;q=0, *;q=1", "br, gzip", "identity, gzip;q=0.5", "gzip"} {
		req := httptest.NewRequest("GET", "/api/traffic", nil)
		req.Header.Set("Accept-Encoding", header)
		a, b := httptest.NewRecorder(), httptest.NewRecorder()
		writeJSON(a, 200, v)
		writeTraffic(b, req, v)
		var data io.Reader = b.Body
		if header == "gzip" || header == "br, gzip" {
			if b.Header().Get("Content-Encoding") != "gzip" || b.Body.Len() >= a.Body.Len() {
				t.Fatal(header)
			}
			z, err := gzip.NewReader(b.Body)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			data = z
		}
		raw, err := io.ReadAll(data)
		if err != nil || !bytes.Equal(raw, a.Body.Bytes()) || b.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(header, err)
		}
	}
}

func TestPollCarryingOptIn(t *testing.T) {
	s := newTest(t)
	do(s, "GET", "/api/topology", nil)
	for _, suffix := range []string{"", "?carrying=1", ""} {
		var v statusView
		decode(t, do(s, "GET", "/api/status"+suffix, nil), &v)
		if (v.Carrying != nil) != (suffix != "") {
			t.Fatal(suffix)
		}
		if v.Carrying != nil {
			var want carryingView
			decode(t, do(s, "GET", "/api/upstream", nil), &want)
			if v.Carrying.Mode != want.Mode || v.Carrying.HubNode != want.HubNode || v.Carrying.Known != want.Known {
				t.Fatal("different carrying snapshot")
			}
		}
	}
}
