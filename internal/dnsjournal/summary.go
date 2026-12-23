package dnsjournal

import (
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/radowitz/meridian/internal/journalread"
)

// A single, bounded, in-memory aggregate. No extra copies of the journal
// on disk. Only successful, complete, unfiltered snapshots qualify.
// A range, a partial retention window or an untrusted segment uses a scan.
type summaryIndex struct {
	by        map[string]*DeviceSummary
	count     int
	newestID  uint64
	keys      int
	textBytes int
}

func newSummaryIndex() *summaryIndex { return &summaryIndex{by: map[string]*DeviceSummary{}} }

func (idx *summaryIndex) fits() bool {
	return len(idx.by) <= SummaryDevices && idx.keys <= 16384 && idx.textBytes <= 768<<10
}

func (j *Journal) allDevices() Summary {
	j.summaryMu.Lock()
	defer j.summaryMu.Unlock()
	cutoff := j.now().Add(-j.cfg.MaxAge)
	j.mu.Lock()
	segs, total := j.snapshotLocked(cutoff)
	idx := j.summary
	j.summary = nil
	var first *segment
	if total > 0 {
		first = j.segs[0]
	}
	j.mu.Unlock()

	if idx == nil || total < idx.count || !readable(segs) || !j.extendSummary(idx, segs, cutoff, total-idx.count) {
		idx = newSummaryIndex()
		j.eachSnapshot(segs, cutoff, netip.Addr{}, func() { total = -1 }, func(r *Record) bool {
			idx.add(r, false)
			return true
		})
	}
	result := idx.result(j.Stats())
	if first != nil && total == idx.count && idx.fits() {
		j.mu.Lock()
		// Clear or eviction while reading must not resurrect old names.
		if len(j.segs) > 0 && first == j.segs[0] && len(j.stuck) == 0 {
			j.summary = idx
		}
		j.mu.Unlock()
	}
	return result
}

// Read only the new suffix. Reverse its record order before incorporating
// it so the most recent MAC still wins even if the wall clock went back.
func (j *Journal) extendSummary(idx *summaryIndex, segs []journalread.Segment, cutoff time.Time, n int) bool {
	if n == 0 {
		return true
	}
	if n > 512 {
		return false
	}
	added := make([]Record, 0, n)
	ok := true
	j.eachSnapshot(segs, cutoff, netip.Addr{}, func() { ok = false }, func(r *Record) bool {
		// A malformed new row is skipped by the reader. Do not fill the
		// gap with an older, already aggregated record.
		if r.ID <= idx.newestID || (len(added) > 0 && r.ID >= added[len(added)-1].ID) {
			ok = false
			return false
		}
		added = append(added, *r)
		return len(added) < n
	})
	if !ok || len(added) != n {
		return false
	}
	for i := len(added) - 1; i >= 0; i-- {
		if !idx.add(&added[i], true) {
			return false
		}
	}
	return true
}

// A full scan visits newest first. Incremental rows are newer than every
// row seen so far. An unseen name entering a full 512-name window requires
// a scan to recover the exact ordering and counts, never an approximation.
func (idx *summaryIndex) add(r *Record, newer bool) bool {
	idx.count++
	idx.newestID = max(idx.newestID, r.ID)
	d := idx.by[r.Client]
	if d == nil {
		if len(idx.by) >= 4096 {
			return true
		}
		d = &DeviceSummary{Device: r.Client, FirstSeen: r.Time, LastSeen: r.Time, ByResult: map[string]int{}, ByGroup: map[string]int{}, names: map[string]int{}}
		idx.by[r.Client] = d
	}
	d.Total++
	if r.Time.Before(d.FirstSeen) {
		d.FirstSeen = r.Time
	}
	if r.Time.After(d.LastSeen) {
		d.LastSeen = r.Time
	}
	if r.MAC == "" {
		d.NoMAC++
	} else if newer {
		d.MAC = r.MAC
		if k := slices.Index(d.MACs, r.MAC); k >= 0 {
			d.MACs = slices.Delete(d.MACs, k, k+1)
		}
		d.MACs = slices.Insert(d.MACs, 0, r.MAC)
		d.MACs = d.MACs[:min(len(d.MACs), SummaryMACs)]
	} else {
		if d.MAC == "" {
			d.MAC = r.MAC
		}
		if len(d.MACs) < SummaryMACs && !slices.Contains(d.MACs, r.MAC) {
			d.MACs = append(d.MACs, r.MAC)
		}
	}
	g := r.Group
	if g == "" {
		g = "unknown"
	}
	if d.ByResult[r.Result] == 0 {
		idx.keys++
		idx.textBytes += len(r.Result)
	}
	if d.ByGroup[g] == 0 {
		idx.keys++
		idx.textBytes += len(g)
	}
	d.ByResult[r.Result]++
	d.ByGroup[g]++
	if d.names[r.Name] == 0 {
		if len(d.names) >= summaryNameTrack {
			d.NamesTruncated = true
			return !newer
		}
		idx.keys++
		idx.textBytes += len(r.Name)
	}
	d.names[r.Name]++
	d.TopNames = nil
	return true
}

func (idx *summaryIndex) result(stats Stats) Summary {
	type kv struct {
		k string
		n int
	}
	top := func(m map[string]int) []kv {
		all := make([]kv, 0, len(m))
		for k, n := range m {
			all = append(all, kv{k, n})
		}
		sort.Slice(all, func(a, b int) bool { return all[a].n > all[b].n || all[a].n == all[b].n && all[a].k < all[b].k })
		return all
	}
	out := Summary{Devices: []DeviceSummary{}}
	for _, raw := range idx.by {
		d := *raw
		d.MACs = slices.Clone(raw.MACs)
		d.ByResult = maps.Clone(raw.ByResult)
		d.ByGroup = maps.Clone(raw.ByGroup)
		if len(d.ByGroup) > SummaryGroups {
			all := top(d.ByGroup)
			d.ByGroup = map[string]int{}
			for i, x := range all {
				if i < SummaryGroups {
					d.ByGroup[x.k] = x.n
				} else {
					d.OtherGroups += x.n
				}
			}
		}
		d.DistinctNames = len(d.names)
		if raw.TopNames == nil {
			raw.TopNames = []NameCount{}
			for i, x := range top(d.names) {
				if i >= SummaryNames {
					break
				}
				raw.TopNames = append(raw.TopNames, NameCount{Name: x.k, Count: x.n})
			}
		}
		d.TopNames = slices.Clone(raw.TopNames)
		d.names = nil
		out.Devices = append(out.Devices, d)
	}
	sort.Slice(out.Devices, func(a, b int) bool {
		da, db := out.Devices[a], out.Devices[b]
		return da.LastSeen.After(db.LastSeen) || da.LastSeen.Equal(db.LastSeen) && da.Device < db.Device
	})
	if len(out.Devices) > SummaryDevices {
		out.Devices, out.Truncated = out.Devices[:SummaryDevices], true
	}
	out.Stats = stats
	return out
}
