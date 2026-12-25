package ordered

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// These kinds are valid only in a managed exclusion list. The subscription
// parser must never accept them as ordinary entries.
const (
	OnlySuffix  Kind = "only-suffix"
	untilExact  Kind = "until-exact"
	untilSuffix Kind = "until-suffix"
)

func Until(e Entry, at time.Time) Entry {
	kind := untilExact
	if e.Kind == Suffix {
		kind = untilSuffix
	}
	return Entry{Kind: kind, Value: strconv.FormatInt(at.Unix(), 10) + "/" + e.Value}
}

func (e Entry) deadline() (int64, Entry) {
	if e.Kind != untilExact && e.Kind != untilSuffix {
		return 0, e
	}
	stamp, d, _ := strings.Cut(e.Value, "/")
	sec, _ := strconv.ParseInt(stamp, 10, 64)
	kind := Exact
	if e.Kind == untilSuffix {
		kind = Suffix
	}
	return sec, Entry{Kind: kind, Value: d}
}

func parseExclusionEntry(k, v string) (Entry, error) {
	e := Entry{Kind: Kind(k), Value: v}
	switch e.Kind {
	case OnlySuffix:
		if _, err := ParseEntry(string(Suffix), v); err != nil {
			return Entry{}, err
		}
	case untilExact, untilSuffix:
		sec, inner := e.deadline()
		if sec <= 0 || Until(inner, time.Unix(sec, 0)) != e {
			return Entry{}, errors.New("invalid exclusion timestamp")
		}
		if _, err := ParseEntry(string(inner.Kind), inner.Value); err != nil {
			return Entry{}, err
		}
	default:
		return ParseEntry(k, v)
	}
	return e, nil
}

// LastExpired identifies the last deadline crossed in this installed file.
// Host-side re-derivation works even while the panel is down or a previous
// snapshot is restored. Compiled files do not depend on the wall clock.
func (m Manifest) LastExpired(now time.Time) int64 {
	var last int64
	for _, set := range m.Sets {
		for _, src := range set.Srcs {
			for _, e := range src.Exclude {
				if sec, _ := e.deadline(); sec > last && sec <= now.Unix() {
					last = sec
				}
			}
		}
	}
	return last
}
