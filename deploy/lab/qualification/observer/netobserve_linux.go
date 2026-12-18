//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	ethPAll    = 0x0003
	soRcvBuf   = 4 << 20
	recvPeriod = 100 * time.Millisecond
)

type packetEvent struct {
	At      time.Time
	SrcIP   net.IP
	DstIP   net.IP
	SrcPort int
	DstPort int
}

// packetObserver is a best-effort Linux AF_PACKET TCP SYN observer. It runs
// only when the process has CAP_NET_RAW and the host network namespace sees
// guest traffic; otherwise packet capture is unavailable and the observer
// falls back to its bounded timestamp heuristic. This is the single optional
// network-observation seam for the lab observer.
type packetObserver struct {
	fd   int
	stop chan struct{}
	done chan struct{}
	once sync.Once
	emit func(packetEvent)
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}

func startPacketObserver(emit func(packetEvent)) (*packetObserver, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	tv := syscall.Timeval{Usec: int64(recvPeriod / time.Microsecond)}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, soRcvBuf)
	p := &packetObserver{fd: fd, stop: make(chan struct{}), done: make(chan struct{}), emit: emit}
	if p.emit == nil {
		syscall.Close(fd)
		return nil, errors.New("missing packet callback")
	}
	go p.run()
	return p, nil
}

func (p *packetObserver) close() {
	p.once.Do(func() {
		close(p.stop)
		<-p.done
	})
}

func (p *packetObserver) run() {
	defer close(p.done)
	defer syscall.Close(p.fd)
	buf := make([]byte, 64<<10)
	for {
		select {
		case <-p.stop:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(p.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		ev, ok := parseSYN(buf[:n], time.Now().UTC())
		if ok {
			p.emit(ev)
		}
	}
}

func parseSYN(pkt []byte, at time.Time) (packetEvent, bool) {
	if len(pkt) < 20 {
		return packetEvent{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 || pkt[9] != 6 {
			return packetEvent{}, false
		}
		flags := pkt[ihl+13]
		if flags&0x02 == 0 || flags&0x10 != 0 {
			return packetEvent{}, false
		}
		src := net.IP(append([]byte(nil), pkt[12:16]...))
		dst := net.IP(append([]byte(nil), pkt[16:20]...))
		return packetEvent{
			At: at, SrcIP: src, DstIP: dst,
			SrcPort: int(binary.BigEndian.Uint16(pkt[ihl : ihl+2])),
			DstPort: int(binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])),
		}, true
	case 6:
		if len(pkt) < 60 || pkt[6] != 6 {
			return packetEvent{}, false
		}
		flags := pkt[53]
		if flags&0x02 == 0 || flags&0x10 != 0 {
			return packetEvent{}, false
		}
		src := net.IP(append([]byte(nil), pkt[8:24]...))
		dst := net.IP(append([]byte(nil), pkt[24:40]...))
		return packetEvent{
			At: at, SrcIP: src, DstIP: dst,
			SrcPort: int(binary.BigEndian.Uint16(pkt[40:42])),
			DstPort: int(binary.BigEndian.Uint16(pkt[42:44])),
		}, true
	}
	return packetEvent{}, false
}
