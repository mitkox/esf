//go:build linux

package main

import (
	"testing"
	"time"
)

func TestParseSYN(t *testing.T) {
	pkt := []byte{
		0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0,
		192, 168, 1, 10, 169, 254, 169, 254,
		0xc0, 0x00, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x72, 0x10, 0, 0, 0, 0,
	}
	ev, ok := parseSYN(pkt, time.Now().UTC())
	if !ok || ev.SrcPort != 49152 || ev.DstPort != 80 || ev.DstIP.String() != "169.254.169.254" {
		t.Fatalf("unexpected SYN parse: ok=%v ev=%+v", ok, ev)
	}
	pkt[33] = 0x10 // SYN-ACK is not a new SYN attempt
	if _, ok := parseSYN(pkt, time.Now().UTC()); ok {
		t.Fatal("SYN-ACK accepted as an attempt")
	}
}
