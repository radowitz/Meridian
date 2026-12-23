package dnsjournal

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRawInotifyFilesystemChanges(t *testing.T) {
	f := newTailFix(t)
	defer f.tail.Close()
	w := newRawWatch(f.dir).(*inotifyWatch)
	defer w.close()
	f.tail.step(w.changed)
	if w.fd < 0 {
		t.Fatal("could not install inotify watch on the test directory")
	}
	first := f.tail.rawSweepAt
	f.clock.Add(time.Second)
	f.tail.step(w.changed)
	if f.tail.rawSweepAt != first {
		t.Fatal("inotify reported changes to an idle directory")
	}
	copyPath := filepath.Join(f.dir, "over-budget")
	if err := os.WriteFile(copyPath, []byte("copy"), 0o640); err != nil {
		t.Fatal(err)
	}
	f.tail.step(w.changed)
	if fi, err := os.Stat(copyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy creation alone did not trigger housekeeping: %v, %v", fi, err)
	}

	f.write(f.line("192.0.2.10", "old.example.test"))
	f.tail.step(w.changed)
	f.write(f.line("192.0.2.10", "unread.example.test"))
	f.clock.Add(time.Second)
	f.rotate(false)
	f.write(f.line("192.0.2.10", "new.example.test"))
	if err := os.WriteFile(copyPath, make([]byte, 8<<20), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.dir, "link")
	if err := os.Symlink(f.path(), link); err != nil {
		t.Fatal(err)
	}
	f.tail.step(w.changed)
	f.expect("old.example.test", "unread.example.test", "new.example.test")
	st := f.tail.Stats()
	if st.Rotations != 1 || st.RawDeleted == 0 || st.SpecialRemoved != 1 || st.RawBytes > st.RawMaxBytes {
		t.Fatalf("rotation or housekeeping failed: %+v", st)
	}
	if fi, err := os.Stat(f.path()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("incorrect active file permissions: %v, %v", fi, err)
	}

	// Replacing the watched directory must rearm against the new inode.
	if err := os.Rename(f.dir, f.dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := PrepareSink(f.dir); err != nil {
		t.Fatal(err)
	}
	f.clock.Add(time.Second)
	f.tail.step(w.changed)
	f.clock.Add(time.Second)
	f.tail.step(w.changed)
	if w.fd < 0 {
		t.Fatal("watch was not reinstalled")
	}
	if err := os.Chmod(f.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	f.tail.step(w.changed)
	if fi, err := os.Stat(f.dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("incorrect replacement directory permissions: %v, %v", fi, err)
	}
}

func TestRawInotifyInvalidation(t *testing.T) {
	var buf [2 * unix.SizeofInotifyEvent]byte
	binary.NativeEndian.PutUint32(buf[4:], unix.IN_MODIFY)
	binary.NativeEndian.PutUint32(buf[unix.SizeofInotifyEvent+4:], unix.IN_Q_OVERFLOW)
	if watchInvalidated(buf[:unix.SizeofInotifyEvent]) || !watchInvalidated(buf[:]) {
		t.Fatal("ordinary changes and queue overflow must trigger different watch recovery")
	}
}
