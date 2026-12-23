package store

import "encoding/json"

// TrafficSpan records two counters measured over exactly the same intervals.
// Times and durations are in nanoseconds. Covered excludes gaps between reads.
type TrafficSpan struct {
	Since, Until, Covered int64
	First, Second         uint64
}

// TrafficBucket holds either a second of recent samples or up to a minute
// of history. The two dimensions can start independently after an upgrade.
type TrafficBucket struct {
	Start, End       int64
	Region, Protocol TrafficSpan
}

const trafficLiveKey = "gateway_traffic_live"
const TrafficUsageKey = "gateway_traffic_usage"

// TrafficHistory is read once at sampler startup. A restart deliberately
// does not restore the previous raw counters as a window baseline.
func (s *Store) TrafficHistory() (minutes, live []TrafficBucket, err error) {
	raw, ok, err := s.Get(trafficLiveKey)
	if err != nil {
		return nil, nil, err
	}
	if ok {
		if err := json.Unmarshal([]byte(raw), &live); err != nil {
			return nil, nil, err
		}
	}
	rows, err := s.db.Query("SELECT value FROM traffic_minutes ORDER BY start_ns")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var b TrafficBucket
		if err := rows.Scan(&raw); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, nil, err
		}
		minutes = append(minutes, b)
	}
	return minutes, live, rows.Err()
}

// SaveTraffic checkpoints the existing lifetime totals, recent samples and
// only the dirty tail of the history together. Rows outside the clean prefix
// expire on either edge (a backwards clock can invalidate the newest rows).
func (s *Store) SaveTraffic(usage string, minutes, live []TrafficBucket, clean int) error {
	recent, err := json.Marshal(live)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT INTO kv(key,value) VALUES(?,?),(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, TrafficUsageKey, usage, trafficLiveKey, string(recent)); err != nil {
		return err
	}
	if clean == 0 {
		_, err = tx.Exec("DELETE FROM traffic_minutes")
	} else {
		_, err = tx.Exec("DELETE FROM traffic_minutes WHERE start_ns < ? OR start_ns > ?", minutes[0].Start, minutes[clean-1].Start)
	}
	if err != nil {
		return err
	}
	for _, b := range minutes[clean:] {
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO traffic_minutes(start_ns,value) VALUES(?,?)", b.Start, raw); err != nil {
			return err
		}
	}
	return tx.Commit()
}
