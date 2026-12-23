package api

import (
	"math/bits"
	"sort"
	"time"

	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/store"
)

type trafficWindow struct {
	Since      string         `json:"since,omitempty"`
	Until      string         `json:"until,omitempty"`
	CoveredSec int64          `json:"covered_sec"`
	Complete   bool           `json:"complete"`
	Domestic   *uint64        `json:"domestic_bytes,omitempty"`
	Foreign    *uint64        `json:"foreign_bytes,omitempty"`
	Proto      protocolWindow `json:"proto"`
}

type protocolWindow struct {
	Available  bool    `json:"available"`
	Code       string  `json:"code,omitempty"`
	Since      string  `json:"since,omitempty"`
	CoveredSec int64   `json:"covered_sec"`
	Complete   bool    `json:"complete"`
	IPv4       *uint64 `json:"ipv4_bytes,omitempty"`
	IPv6       *uint64 `json:"ipv6_bytes,omitempty"`
}

const (
	trafficWeek = 7 * 24 * time.Hour
	// Retain the entire minute containing the live window's left edge.
	// A rollback of up to a minute can then rebuild that bucket exactly
	// at sample boundaries. The displayed live window remains 60 seconds.
	trafficDetail = 2 * time.Minute
	// The host is sampled once a second. Do not assign a long outage's
	// entire byte delta to the interval in which the host came back.
	trafficMaxGap = 10 * time.Second
)

type trafficHistory struct {
	at                       int64
	minutes, live            []store.TrafficBucket
	minuteTotals, liveTotals trafficTotals
	clean                    int // number of leading minute buckets already checkpointed
}

func mergeTrafficSpan(dst *store.TrafficSpan, src store.TrafficSpan) {
	if src.Covered == 0 {
		return
	}
	if dst.Covered == 0 {
		dst.Since = src.Since
	}
	dst.Until = src.Until
	dst.Covered += src.Covered
	dst.First += src.First
	dst.Second += src.Second
}

// Keep whole samples in one bucket so summing the stored history always
// reproduces the measured totals. A bucket never spans more than limit.
func appendTraffic(buckets []store.TrafficBucket, sample store.TrafficBucket, limit time.Duration) []store.TrafficBucket {
	if len(buckets) == 0 || sample.End-buckets[len(buckets)-1].Start > int64(limit) {
		return append(buckets, sample)
	}
	last := &buckets[len(buckets)-1]
	last.End = sample.End
	mergeTrafficSpan(&last.Region, sample.Region)
	mergeTrafficSpan(&last.Protocol, sample.Protocol)
	return buckets
}

// A rollback can cut through one bucket. Return that bucket separately:
// only untouched buckets are still clean in the database.
func trimTraffic(buckets []store.TrafficBucket, now int64, span time.Duration) ([]store.TrafficBucket, int, store.TrafficBucket) {
	var cut store.TrafficBucket
	for len(buckets) > 0 && buckets[len(buckets)-1].End > now {
		b := buckets[len(buckets)-1]
		if b.Start < now {
			cut = b
		}
		buckets = buckets[:len(buckets)-1]
	}
	first := 0
	for first < len(buckets) && buckets[first].End <= now-int64(span) {
		first++
	}
	return buckets[first:], first, cut
}

// Retain the portion before the corrected time. Rebuild a split minute
// from its own detailed samples, including any clipped last sample. If
// that detail has already expired, estimate only the intersected bucket.
func trafficPrefix(b store.TrafficBucket, now int64, detail []store.TrafficBucket) store.TrafficBucket {
	prefix := store.TrafficBucket{Start: b.Start, End: now}
	if len(detail) > 0 && detail[0].Start <= b.Start {
		for _, sample := range detail {
			if sample.Start >= b.Start {
				mergeTrafficSpan(&prefix.Region, sample.Region)
				mergeTrafficSpan(&prefix.Protocol, sample.Protocol)
			}
		}
	} else {
		prefix.Region = clipTraffic(b.Region, b.Start, now)
		prefix.Protocol = clipTraffic(b.Protocol, b.Start, now)
	}
	return prefix
}

func (h *trafficHistory) record(now int64, d store.TrafficBucket) bool {
	before, recent := len(h.minutes), len(h.live)
	minuteRollback := before > 0 && h.minutes[before-1].End > now
	liveRollback := recent > 0 && h.live[recent-1].End > now
	var dropped, liveDropped int
	var minute, second store.TrafficBucket
	h.minutes, dropped, minute = trimTraffic(h.minutes, now, trafficWeek)
	h.clean = min(len(h.minutes), max(0, h.clean-dropped))
	h.live, liveDropped, second = trimTraffic(h.live, now, trafficDetail)
	h.at = now
	changed := before != len(h.minutes) || recent != len(h.live)
	if second.End != 0 {
		h.live = append(h.live, trafficPrefix(second, now, nil))
	}
	if minute.End != 0 {
		prefix := trafficPrefix(minute, now, h.live)
		if prefix.Region.Covered > 0 || prefix.Protocol.Covered > 0 {
			h.minutes = append(h.minutes, prefix)
		}
	}
	if d.Region.Covered != 0 || d.Protocol.Covered != 0 {
		n := len(h.minutes)
		h.minutes = appendTraffic(h.minutes, d, time.Minute)
		h.clean = min(h.clean, len(h.minutes)-1)
		if len(h.minutes) > n {
			// A detail bucket must never straddle two history buckets.
			h.live = append(h.live, d)
		} else {
			h.live = appendTraffic(h.live, d, time.Second)
		}
		changed = true
	}
	h.minuteTotals.update(h.minutes, before, dropped, minuteRollback)
	h.liveTotals.update(h.live, recent, liveDropped, liveRollback)
	return changed
}

// Interpolate only at a window edge or when the clock cuts through a
// sample without finer detail. Keep integer precision for large byte counts.
func clipTraffic(src store.TrafficSpan, start, end int64) store.TrafficSpan {
	start = max(start, src.Since)
	end = min(end, src.Until)
	if src.Covered == 0 || end <= start {
		return store.TrafficSpan{}
	}
	if start == src.Since && end == src.Until {
		return src
	}
	scale := func(n uint64) uint64 {
		hi, lo := bits.Mul64(n, uint64(end-start))
		q, _ := bits.Div64(hi, lo, uint64(src.Until-src.Since))
		return q
	}
	src.Covered = int64(scale(uint64(src.Covered)))
	src.First, src.Second = scale(src.First), scale(src.Second)
	src.Since, src.Until = start, end
	return src
}

func trafficTime(ns int64) string {
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}

// Prefix totals align with the retained buckets. Keep the total before the
// first bucket so expiration only advances the slice. A forward sample can
// replace the last bucket or append one. A rollback or load rebuilds the index.
type trafficTotals struct {
	base   store.TrafficBucket
	prefix []store.TrafficBucket
}

func (t *trafficTotals) update(buckets []store.TrafficBucket, previous, dropped int, rollback bool) {
	if rollback || len(t.prefix) != previous {
		t.base = store.TrafficBucket{}
		t.prefix = t.prefix[:0]
	} else if dropped > 0 {
		t.base = t.prefix[dropped-1]
		t.prefix = t.prefix[dropped:]
	}
	first := min(len(t.prefix), max(0, len(buckets)-1))
	t.prefix = t.prefix[:first]
	total := t.before(first)
	for _, b := range buckets[first:] {
		mergeTrafficSpan(&total.Region, b.Region)
		mergeTrafficSpan(&total.Protocol, b.Protocol)
		t.prefix = append(t.prefix, total)
	}
}

func (t *trafficTotals) before(i int) store.TrafficBucket {
	if i == 0 {
		return t.base
	}
	return t.prefix[i-1]
}

func (t *trafficTotals) summary(buckets []store.TrafficBucket, now int64, duration time.Duration, regions, protocols bool) trafficWindow {
	cut := now - int64(duration)
	first := sort.Search(len(buckets), func(i int) bool { return buckets[i].End > cut })
	var region, proto store.TrafficSpan
	if first < len(buckets) && buckets[first].Start < cut {
		mergeTrafficSpan(&region, clipTraffic(buckets[first].Region, cut, now))
		mergeTrafficSpan(&proto, clipTraffic(buckets[first].Protocol, cut, now))
		first++
	}
	if first < len(buckets) {
		base, total := t.before(first), t.before(len(buckets))
		if total.Region.Covered > base.Region.Covered {
			index := first + sort.Search(len(buckets)-first, func(i int) bool {
				return t.prefix[first+i].Region.Covered > base.Region.Covered
			})
			mergeTrafficSpan(&region, subtractTrafficSpan(total.Region, base.Region, buckets[index].Region.Since))
		}
		if total.Protocol.Covered > base.Protocol.Covered {
			index := first + sort.Search(len(buckets)-first, func(i int) bool {
				return t.prefix[first+i].Protocol.Covered > base.Protocol.Covered
			})
			mergeTrafficSpan(&proto, subtractTrafficSpan(total.Protocol, base.Protocol, buckets[index].Protocol.Since))
		}
	}
	return formatTrafficWindow(now, duration, regions, protocols, region, proto)
}

func subtractTrafficSpan(total, base store.TrafficSpan, since int64) store.TrafficSpan {
	return store.TrafficSpan{Since: since, Until: total.Until, Covered: total.Covered - base.Covered,
		First: total.First - base.First, Second: total.Second - base.Second}
}

func formatTrafficWindow(now int64, duration time.Duration, regions, protocols bool, region, proto store.TrafficSpan) trafficWindow {
	w := trafficWindow{Until: trafficTime(now)}
	if regions && region.Covered > 0 {
		w.Since = trafficTime(region.Since)
		w.CoveredSec = region.Covered / int64(time.Second)
		w.Complete = region.Covered == int64(duration)
		w.Domestic, w.Foreign = &region.First, &region.Second
	}
	switch {
	case !protocols:
		w.Proto.Code = "not_installed"
	case proto.Covered == 0:
		w.Proto.Code = "warming_up"
	default:
		w.Proto = protocolWindow{Available: true, Since: trafficTime(proto.Since), CoveredSec: proto.Covered / int64(time.Second),
			Complete: proto.Covered == int64(duration), IPv4: &proto.First, IPv6: &proto.Second}
	}
	return w
}

func trafficTimestamp(readAt string) int64 {
	stamp, err := time.Parse(time.RFC3339Nano, readAt)
	if err != nil || stamp.UnixNano() <= 0 || !stamp.Equal(time.Unix(0, stamp.UnixNano())) {
		return 0
	}
	return stamp.UnixNano()
}

func (t *trafficLast) windows(now int64, next map[string]hostexec.TrafficCounter, bootChanged bool) map[string]trafficWindow {
	h := &t.history
	if now == 0 {
		h.at = 0
		return nil
	}
	d := store.TrafficBucket{Start: h.at, End: now}
	valid := !bootChanged && h.at > 0 && now > h.at && now-h.at <= int64(trafficMaxGap)
	// Each pair must cover identical intervals. A reset or a missing
	// direction invalidates only the affected dimension.
	pair := func(dst *store.TrafficSpan, first, second []string) bool {
		available, ok := true, valid
		for i, names := range [][]string{first, second} {
			for _, name := range names {
				c, found := next[name]
				p, seen := t.seen[name]
				available = available && found
				if !found || !seen || counterReset(p, c) {
					ok = false
					continue
				}
				if i == 0 {
					dst.First += c.Bytes - p.Bytes
				} else {
					dst.Second += c.Bytes - p.Bytes
				}
			}
		}
		if ok {
			dst.Since, dst.Until, dst.Covered = h.at, now, now-h.at
		} else {
			*dst = store.TrafficSpan{}
		}
		return available
	}
	regions := pair(&d.Region, []string{"traffic_up_domestic", "traffic_down_domestic"}, []string{"traffic_up_foreign", "traffic_down_foreign"})
	protocols := pair(&d.Protocol, []string{"traffic_ipv4"}, []string{"traffic_ipv6"})
	if h.record(now, d) {
		t.dirty = true
	}
	return map[string]trafficWindow{
		"live": h.liveTotals.summary(h.live, now, time.Minute, regions, protocols),
		"24h":  h.minuteTotals.summary(h.minutes, now, 24*time.Hour, regions, protocols),
		"7d":   h.minuteTotals.summary(h.minutes, now, trafficWeek, regions, protocols),
	}
}
