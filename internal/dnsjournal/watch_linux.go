package dnsjournal

import (
	"encoding/binary"
	"time"

	"golang.org/x/sys/unix"
)

type inotifyWatch struct {
	dir     string
	fd      int
	retryAt time.Time
}

func newRawWatch(dir string) rawWatch {
	return &inotifyWatch{dir: dir, fd: -1}
}

func (w *inotifyWatch) changed() bool {
	if w.fd < 0 {
		if time.Now().Before(w.retryAt) {
			return true
		}
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err == nil {
			_, err = unix.InotifyAddWatch(fd, w.dir, unix.IN_ONLYDIR|unix.IN_DONT_FOLLOW|
				unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|
				unix.IN_MODIFY|unix.IN_ATTRIB|unix.IN_CLOSE_WRITE|
				unix.IN_DELETE_SELF|unix.IN_MOVE_SELF)
			if err == nil {
				w.fd = fd
				// Sweep after installation to cover changes before the watch.
				return true
			}
			_ = unix.Close(fd)
		}
		w.retryAt = time.Now().Add(rawSweepEvery)
		return true
	}

	// Read at most one batch per poll so a flood cannot starve tail reads.
	var buf [4096]byte
	n, err := unix.Read(w.fd, buf[:])
	switch err {
	case unix.EAGAIN:
		return false
	case unix.EINTR:
		return true
	case nil:
		if n > 0 {
			if watchInvalidated(buf[:n]) {
				w.close()
			}
			return true
		}
	}
	w.close()
	return true
}

func watchInvalidated(events []byte) bool {
	for len(events) >= unix.SizeofInotifyEvent {
		mask := binary.NativeEndian.Uint32(events[4:])
		if mask&(unix.IN_Q_OVERFLOW|unix.IN_IGNORED|unix.IN_UNMOUNT|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0 {
			return true
		}
		size := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(events[12:]))
		if size < unix.SizeofInotifyEvent || size > len(events) {
			return true
		}
		events = events[size:]
	}
	return len(events) != 0
}

func (w *inotifyWatch) close() {
	if w.fd >= 0 {
		_ = unix.Close(w.fd)
		w.fd = -1
	}
}
