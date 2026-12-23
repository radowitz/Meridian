package api

import (
	"context"
	"testing"
	"time"

	"github.com/radowitz/meridian/internal/store"
)

func BenchmarkTrafficSampleWeek(b *testing.B) {
	stub := &stubTraffic{}
	s := &Server{Traffic: stub}
	now := trafficStart.UnixNano()
	for i := 0; i < 7*24*60; i++ {
		end := now + int64(time.Minute)
		span := store.TrafficSpan{Since: now, Until: end, Covered: int64(time.Minute), First: 840, Second: 2200}
		bucket := store.TrafficBucket{Start: now, End: end, Region: span, Protocol: span}
		s.traffic.history.minutes = append(s.traffic.history.minutes, bucket)
		now = end
	}
	const second = 7 * 24 * 3600
	stub.st = trafficFixture(second, 0)
	s.readTraffic(context.Background())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		stub.st = trafficFixture(second+i, uint64(i))
		s.readTraffic(context.Background())
	}
}
