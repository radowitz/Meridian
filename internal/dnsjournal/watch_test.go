package dnsjournal

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTailQuietHousekeeping(t *testing.T) {
	f := newTailFix(t)
	defer f.tail.Close()
	// Suppress notifications for both the audit append and the late copy.
	quiet := func() bool { return false }
	copyPath := filepath.Join(f.dir, "copy")
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("copy"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(copyPath)
	old := f.clock.Now().Add(-DefaultMaxAge + 2*time.Second)
	if err := os.Chtimes(copyPath, old, old); err != nil {
		t.Fatal(err)
	}
	f.tail.step(quiet)
	sweptAt := f.tail.rawSweepAt
	f.clock.Add(time.Second)
	f.tail.step(quiet)
	if f.tail.rawSweepAt != sweptAt {
		t.Fatal("quiet directory was swept again")
	}
	f.clock.Add(2 * time.Second)
	f.tail.step(quiet)
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) || f.tail.Stats().RawExpired != 1 {
		t.Fatalf("missed copy expiry: %v, %+v", err, f.tail.Stats())
	}
	f.write(f.line("192.0.2.10", "missed-event.example.test"))
	f.tail.step(quiet)
	f.expect("missed-event.example.test")
	if f.tail.Stats().RawBytes != f.rawSize() {
		t.Fatal("missed audit modification in raw byte count")
	}
	if err := os.Chmod(f.path(), 0o640); err != nil {
		t.Fatal(err)
	}
	f.tail.step(quiet)
	if fi, err := os.Stat(f.path()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("missed audit chmod was not repaired: %v, %v", fi, err)
	}

	write(copyPath)
	f.touch(copyPath)
	f.clock.Add(rawSweepEvery)
	f.tail.step(quiet)
	if fi, err := os.Stat(copyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fallback did not reconcile copy permissions: %v, %v", fi, err)
	}
	// No new line is needed to persist the offset after the write interval.
	f.tail.Close()
	f.tail = f.newTailer(8 << 20)
	defer f.tail.Close()
	f.tail.step(quiet)
	f.expect("missed-event.example.test")
}

func TestTailQuietActiveExpiry(t *testing.T) {
	f := newTailFix(t)
	defer f.tail.Close()
	quiet := func() bool { return false }
	nearExpiry := f.clock.Now().Add(-DefaultMaxAge + 2*time.Second)
	f.write(auditLine(nearExpiry, "192.0.2.10", "expire.example.test", 1, 1, "default", "192.0.2.1"))
	if err := os.Chtimes(f.path(), nearExpiry, nearExpiry); err != nil {
		t.Fatal(err)
	}
	f.tail.step(quiet)
	if f.rawSize() == 0 {
		t.Fatal("active file was emptied before its age bound")
	}
	sweptAt := f.tail.rawSweepAt
	f.clock.Add(3 * time.Second)
	f.tail.step(quiet)
	f.expect("expire.example.test")
	if st := f.tail.Stats(); st.RawAgeTruncated != 1 || st.RawBytes != 0 || f.rawSize() != 0 || f.tail.rawSweepAt != sweptAt {
		t.Fatalf("quiet active file did not expire in place: %+v", st)
	}
}

func BenchmarkTailIdle(b *testing.B) {
	for _, copies := range []int{0, 8} {
		b.Run(fmt.Sprintf("copies=%d", copies), func(b *testing.B) {
			dir := b.TempDir()
			if err := PrepareSink(dir); err != nil {
				b.Fatal(err)
			}
			for i := 0; i < copies; i++ {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("copy-%d", i)), []byte("copy"), 0o600); err != nil {
					b.Fatal(err)
				}
			}
			tail := NewTailer(TailConfig{Dir: dir})
			defer tail.Close()
			tail.Step()
			quiet := func() bool { return false }
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tail.step(quiet)
			}
		})
	}
}
