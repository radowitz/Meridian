package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"sync"
)

// Only the numeric traffic snapshot is compressed here. Don't wrap arbitrary
// API responses: they may contain credentials and user-controlled strings.
var trafficWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

func writeTraffic(w http.ResponseWriter, r *http.Request, v trafficView) {
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Set("Cache-Control", "no-store")
	_, gz, identity := staticEncodings(r.Header)
	if gz <= 0 || gz < identity || !v.Available || v.Message != "" || (v.Connections != nil && v.Connections.Message != "") {
		writeJSON(w, http.StatusOK, v)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Encoding", "gzip")
	z := trafficWriters.Get().(*gzip.Writer)
	z.Reset(w)
	enc := json.NewEncoder(z)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	_ = z.Close()
	z.Reset(io.Discard)
	trafficWriters.Put(z)
}
