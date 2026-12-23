package pathquality

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// Use a Linux ping socket, not a raw socket. The kernel supplies the
// identifier and checksum and demultiplexes replies to this socket.
// False means that native measurement isn't available; use iputils.
func echoBurst(ctx context.Context, iface, target string) (LegSample, bool) {
	ls := LegSample{Iface: iface}
	addr, err := netip.ParseAddr(target)
	if err != nil || !addr.Is4() || iface == "" {
		return ls, false
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return ls, false
	}
	defer unix.Close(fd)
	if unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface) != nil {
		return ls, false
	}
	dst := &unix.SockaddrInet4{Addr: addr.As4()}
	var times [PingCount]time.Time
	var request [64]byte
	request[0] = 8
	var reply [128]byte
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var elapsed time.Duration
	next := time.Now()
	for ctx.Err() == nil && ls.Recv < PingCount {
		if !time.Now().Before(next) {
			if ls.Sent == PingCount {
				break
			}
			binary.BigEndian.PutUint16(request[6:], uint16(ls.Sent+1))
			sent := time.Now()
			binary.BigEndian.PutUint64(request[8:], uint64(sent.UnixNano()))
			if err := unix.Sendto(fd, request[:], 0, dst); err != nil {
				return ls, false
			}
			times[ls.Sent] = sent
			ls.Sent++
			next = sent.Add(200 * time.Millisecond)
			if ls.Sent == PingCount {
				next = sent.Add(time.Second)
			}
		}
		end := next
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(end) {
			end = deadline
		}
		ms := int((time.Until(end) + time.Millisecond - 1) / time.Millisecond)
		if ms <= 0 {
			continue
		}
		n, err := unix.Poll(poll, ms)
		if err == unix.EINTR || n == 0 {
			continue
		}
		if err != nil || poll[0].Revents&unix.POLLIN == 0 {
			return ls, false
		}
		k, from, err := unix.Recvfrom(fd, reply[:], 0)
		now := time.Now()
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return ls, false
		}
		peer, ok := from.(*unix.SockaddrInet4)
		if !ok || peer.Addr != dst.Addr || k != len(request) || reply[0] != 0 || reply[1] != 0 {
			continue
		}
		i := int(binary.BigEndian.Uint16(reply[6:])) - 1
		if i < 0 || i >= ls.Sent || times[i].IsZero() || binary.BigEndian.Uint64(reply[8:]) != uint64(times[i].UnixNano()) {
			continue
		}
		elapsed += now.Sub(times[i])
		times[i] = time.Time{}
		ls.Recv++
	}
	if ls.Recv > 0 {
		ls.RTTus = max(1, elapsed.Microseconds()/int64(ls.Recv))
	}
	ls.Sent = PingCount
	return ls, true
}
