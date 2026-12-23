package nftcounter

import (
	"context"
	"encoding/binary"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	trafficNFTSequence  = 1
	trafficNFTSubsystem = unix.NFNL_SUBSYS_NFTABLES << 8
	// NFTA_OBJ_HANDLE in linux/netfilter/nf_tables.h, omitted by x/sys.
	trafficNFTObjectHandle = 6
)

// Request a read-only dump scoped to inet meridian named counters. Return nil
// for an incomplete dump so the caller uses the existing nft invocation.
func Read(ctx context.Context, names []string) []Counter {
	deadline := time.Now().Add(150 * time.Millisecond)
	if caller, ok := ctx.Deadline(); ok && caller.Before(deadline) {
		deadline = caller
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil
	}
	if ctx.Err() != nil || unix.Sendto(fd, trafficNFTRequest(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	buf := make([]byte, 32768)
	found := make(map[string]Counter, len(names))
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		n, err := unix.Poll(poll, int((left+time.Millisecond-1)/time.Millisecond))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 || poll[0].Revents != unix.POLLIN {
			break
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if err != nil || flags&unix.MSG_TRUNC != 0 || !ok || sender.Pid != 0 {
			break
		}
		messages, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			break
		}
		for _, msg := range messages {
			if msg.Header.Seq != trafficNFTSequence || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil
			}
			switch msg.Header.Type {
			case unix.NLMSG_DONE:
				if len(msg.Data) != 0 && (len(msg.Data) < 4 || binary.NativeEndian.Uint32(msg.Data) != 0) {
					return nil
				}
				ordered := make([]Counter, 0, len(names))
				for _, name := range names {
					c, ok := found[name]
					if !ok {
						return nil
					}
					ordered = append(ordered, c)
				}
				return ordered
			case trafficNFTSubsystem | unix.NFT_MSG_NEWOBJ:
				if c, ok := parseTrafficNFTObject(msg.Data, names); ok {
					if _, duplicate := found[c.Name]; duplicate {
						return nil
					}
					found[c.Name] = c
				}
			default:
				return nil
			}
		}
	}
	return nil
}

func trafficNFTRequest() []byte {
	const header = unix.NLMSG_HDRLEN
	// nfgenmsg (4 bytes) followed by the table and object-type attributes.
	req := make([]byte, header+4+16+8)
	binary.NativeEndian.PutUint32(req, uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], trafficNFTSubsystem|unix.NFT_MSG_GETOBJ)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], trafficNFTSequence)
	req[header] = unix.NFPROTO_INET
	attrs := req[header+4:]
	binary.NativeEndian.PutUint16(attrs, 13)
	binary.NativeEndian.PutUint16(attrs[2:], unix.NFTA_OBJ_TABLE)
	copy(attrs[4:], "meridian\x00")
	binary.NativeEndian.PutUint16(attrs[16:], 8)
	binary.NativeEndian.PutUint16(attrs[18:], unix.NFTA_OBJ_TYPE)
	binary.BigEndian.PutUint32(attrs[20:], unix.NFT_OBJECT_COUNTER)
	return req
}

func parseTrafficNFTObject(data []byte, names []string) (Counter, bool) {
	if len(data) < 4 || data[0] != unix.NFPROTO_INET {
		return Counter{}, false
	}
	var attrs [trafficNFTObjectHandle + 1][]byte
	if !trafficNFTAttributes(data[4:], attrs[:]) ||
		string(attrs[unix.NFTA_OBJ_TABLE]) != "meridian\x00" ||
		len(attrs[unix.NFTA_OBJ_TYPE]) != 4 || binary.BigEndian.Uint32(attrs[unix.NFTA_OBJ_TYPE]) != unix.NFT_OBJECT_COUNTER ||
		len(attrs[trafficNFTObjectHandle]) != 8 {
		return Counter{}, false
	}
	name, terminated := strings.CutSuffix(string(attrs[unix.NFTA_OBJ_NAME]), "\x00")
	handle := binary.BigEndian.Uint64(attrs[trafficNFTObjectHandle])
	if !terminated || handle == 0 {
		return Counter{}, false
	}
	for _, wanted := range names {
		if name != wanted {
			continue
		}
		var counter [unix.NFTA_COUNTER_PACKETS + 1][]byte
		if !trafficNFTAttributes(attrs[unix.NFTA_OBJ_DATA], counter[:]) ||
			len(counter[unix.NFTA_COUNTER_BYTES]) != 8 || len(counter[unix.NFTA_COUNTER_PACKETS]) != 8 {
			return Counter{}, false
		}
		return Counter{Name: name, Handle: handle,
			Bytes: binary.BigEndian.Uint64(counter[unix.NFTA_COUNTER_BYTES]), Packets: binary.BigEndian.Uint64(counter[unix.NFTA_COUNTER_PACKETS])}, true
	}
	return Counter{}, false
}

func trafficNFTAttributes(data []byte, dst [][]byte) bool {
	for len(data) > 0 {
		if len(data) < 4 {
			return false
		}
		length := int(binary.NativeEndian.Uint16(data))
		aligned := (length + 3) &^ 3
		if length < 4 || aligned > len(data) {
			return false
		}
		kind := int(binary.NativeEndian.Uint16(data[2:]) & 0x3fff) // mask nested and network-order flags
		if kind < len(dst) {
			dst[kind] = data[4:length]
		}
		data = data[aligned:]
	}
	return true
}
