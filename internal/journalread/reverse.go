// Package journalread reads append-only JSONL snapshots newest first.
package journalread

import (
	"bytes"
	"net/netip"
	"os"
)

// Segment is copied under the journal lock. Reads stop at Size even if
// the writer appends another batch. Count covers complete, valid rows.
type Segment struct {
	Path  string
	Size  int64
	Count int
	Slow  bool
}

// PlainAddress allows a cheap negative test before decoding JSON. Only
// unescaped, canonical, unmapped address strings have a unique spelling.
// For recovered segments verify that spelling also occurs in the raw row.
func PlainAddress(s string, raw []byte) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return false
	}
	var b [48]byte
	key := a.Unmap().AppendTo(b[:0])
	return bytes.Equal(key, []byte(s)) && (raw == nil || bytes.Contains(raw, []byte(`"`+s+`"`)))
}

// Walk reuses one buffer across files. A source prefilter must not hide
// rows that consume the record budget, so disable it for overfull snapshots.
// The caller still validates every candidate, including the address.
// onGap, if set, invalidates metadata totals before visiting any more
// records after an open failure, short read or other I/O error.
func Walk(segs []Segment, maxRecords int, device netip.Addr, onGap func(), visit func([]byte) bool) {
	if onGap == nil {
		onGap = func() {}
	}
	var needle []byte
	if device.IsValid() {
		eligible := true
		total := 0
		for _, s := range segs {
			// A legacy segment can include an unterminated last row
			// that was not included in the recovered count.
			if s.Slow {
				eligible = false
				break
			}
			total += s.Count
		}
		if eligible && total <= maxRecords {
			needle = []byte(`"` + device.String() + `"`)
		}
	}
	var buf []byte
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		if s.Size <= 0 {
			continue
		}
		f, err := os.Open(s.Path)
		if err != nil {
			onGap()
			continue
		}
		more := reverse(f, s.Size, &buf, needle, onGap, visit)
		f.Close()
		if !more {
			return
		}
	}
}

// End each block on a line boundary, rereading the incomplete prefix in
// the next block. Only an unusually long legacy line needs a larger buffer.
func reverse(f *os.File, end int64, buf *[]byte, needle []byte, onGap func(), visit func([]byte) bool) bool {
	const block = 64 << 10
	for end > 0 {
		n := min(end, max(block, int64(len(*buf))))
		if int64(len(*buf)) < n {
			*buf = make([]byte, n)
		}
		data := (*buf)[:n]
		start := end - n
		if _, err := f.ReadAt(data, start); err != nil {
			onGap()
			if st, statErr := f.Stat(); statErr == nil && st.Size() < end {
				end = st.Size()
				continue
			}
			return true
		}
		if start > 0 {
			first := bytes.IndexByte(data, '\n')
			if first < 0 || first == len(data)-1 {
				*buf = make([]byte, min(end, 2*n))
				continue
			}
			start += int64(first + 1)
			data = data[first+1:]
		}
		end = start
		if len(needle) > 0 && !bytes.Contains(data, needle) {
			continue
		}
		for len(data) > 0 {
			k := bytes.LastIndexByte(data, '\n')
			line := data[k+1:]
			if len(line) > 0 && (len(needle) == 0 || bytes.Contains(line, needle)) && !visit(line) {
				return false
			}
			if k < 0 {
				break
			}
			data = data[:k]
		}
	}
	return true
}
