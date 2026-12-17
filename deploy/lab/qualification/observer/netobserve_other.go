//go:build !linux

package main

import (
	"errors"
	"net"
	"time"
)

type packetEvent struct {
	At      time.Time
	SrcIP   net.IP
	DstIP   net.IP
	SrcPort int
	DstPort int
}

type packetObserver struct{}

func startPacketObserver(emit func(packetEvent)) (*packetObserver, error) {
	return nil, errors.New("packet observation is only implemented on Linux")
}

func (p *packetObserver) close() {}
