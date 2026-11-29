package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTSMuxerShape(t *testing.T) {
	var buf bytes.Buffer
	m := newTSMuxer(&buf)
	sps := []byte{0x67, 0x64, 0x00, 0x1F, 0xAC, 0x11, 0x22, 0x33}
	pps := []byte{0x68, 0xEE, 0x44, 0x55}
	m.setConfig(sps, pps)

	// One IDR access unit in AVCC form: [BE len][NAL type 5 ...].
	nal := append([]byte{0x65}, bytes.Repeat([]byte{0xAB}, 500)...)
	avcc := make([]byte, 4+len(nal))
	binary.BigEndian.PutUint32(avcc, uint32(len(nal)))
	copy(avcc[4:], nal)

	base := uint64(1_000_000) << 32
	m.frame(avcc, true, base)
	// Second frame 1/30 s later.
	step := uint64(1) << 32 / 30
	m.frame(avcc, false, base+step)
	m.frame(avcc, false, base+2*step)

	out := buf.Bytes()
	if len(out) == 0 || len(out)%tsPacketSize != 0 {
		t.Fatalf("TS output is %d bytes, not a multiple of %d", len(out), tsPacketSize)
	}
	pids := map[uint16]bool{}
	for off := 0; off+tsPacketSize <= len(out); off += tsPacketSize {
		pkt := out[off:]
		if pkt[0] != 0x47 {
			t.Fatalf("packet at %d lacks sync byte: %02x", off, pkt[0])
		}
		pid := uint16(pkt[1]&0x1F)<<8 | uint16(pkt[2])
		pids[pid] = true
	}
	for _, want := range []uint16{pidPAT, pidPMT, pidVideo} {
		if !pids[want] {
			t.Errorf("no packets for pid %#04x", want)
		}
	}
	if !bytes.Contains(out, []byte{0x00, 0x00, 0x01, 0xE0}) {
		t.Error("no PES start code found")
	}
	if !bytes.Contains(out, sps) || !bytes.Contains(out, pps) {
		t.Error("SPS/PPS not present in output (expected before the IDR)")
	}
}

func TestNTPTTo90k(t *testing.T) {
	if got := ntpTo90k(0); got != 0 {
		t.Errorf("ntpTo90k(0) = %d, want 0", got)
	}
	if got := ntpTo90k(1 << 32); got != 90000 {
		t.Errorf("ntpTo90k(1s) = %d, want 90000", got)
	}
	if got := ntpTo90k(1 << 31); got != 45000 {
		t.Errorf("ntpTo90k(0.5s) = %d, want 45000", got)
	}
}
