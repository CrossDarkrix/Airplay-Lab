package main

// Minimal MPEG-TS muxer for the mirroring video stream.
//
// A raw Annex-B stream carries no timestamps, so players have to guess
// the frame rate (and guess wrong: slow motion or sticky playback).
// The AirPlay packets do carry a per-frame NTP timestamp, so MirrorLab
// wraps the video in MPEG-TS and stamps every PES with a PTS derived
// from that timestamp. Players then pace playback by the real timing,
// whatever rate the sender actually runs at.

import (
	"bytes"
	"io"
)

const (
	tsPacketSize = 188
	pidPAT       = 0x0000
	pidPMT       = 0x1000
	pidVideo     = 0x0100
)

type tsMuxer struct {
	w       io.Writer
	ccPAT   byte
	ccPMT   byte
	ccVideo byte
	sps     []byte
	pps     []byte
	hasBase bool
	frames  int
	// Smoothed output clock. The sender's NTP timestamps track real
	// time, so a static screen leaves multi-second holes in the PTS
	// series; players (mpv especially) treat those as stream
	// discontinuities, flush their decoder, and then show green
	// ("missing reference picture") until the next IDR - which a
	// static screen may never send. The muxer therefore advances
	// its own PTS by the measured frame interval, clamping any
	// sender step over 250 ms (or backwards, e.g. a re-emitted
	// keyframe) to that interval.
	lastSenderTS uint64
	lastInterval uint64 // in 90 kHz units
	outPTS       uint64
}

func newTSMuxer(w io.Writer) *tsMuxer {
	return &tsMuxer{w: w}
}

// crc32MPEG is the MPEG-2 CRC-32 (poly 0x04C11DB7, init 0xFFFFFFFF,
// no final XOR) used by TS table sections.
func crc32MPEG(data []byte) uint32 {
	crc := uint32(0xFFFFFFFF)
	for _, b := range data {
		crc ^= uint32(b) << 24
		for i := 0; i < 8; i++ {
			if crc&0x80000000 != 0 {
				crc = (crc << 1) ^ 0x04C11DB7
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func (m *tsMuxer) ccFor(pid uint16) *byte {
	switch pid {
	case pidPAT:
		return &m.ccPAT
	case pidPMT:
		return &m.ccPMT
	default:
		return &m.ccVideo
	}
}

// writePackets splits payload into 188-byte TS packets for pid. The
// first packet carries the PUSI flag and, when pcr is non-nil, a PCR
// (90 kHz base, no extension). Short final packets are padded through
// the adaptation field.
func (m *tsMuxer) writePackets(pid uint16, pusi bool, payload []byte, pcr *uint64) {
	cc := m.ccFor(pid)
	first := true
	for first || len(payload) > 0 {
		wantPCR := first && pcr != nil
		maxPayload := 184
		if wantPCR {
			maxPayload = 176 // leave room for flags + PCR
		}
		take := len(payload)
		if take > maxPayload {
			take = maxPayload
		}
		var pkt [tsPacketSize]byte
		pkt[0] = 0x47
		if pusi && first {
			pkt[1] = 0x40
		}
		pkt[1] |= byte(pid>>8) & 0x1F
		pkt[2] = byte(pid)
		pos := 4
		if take == 184 && !wantPCR {
			pkt[3] = 0x10 | (*cc & 0x0F) // payload only
		} else {
			pkt[3] = 0x30 | (*cc & 0x0F) // adaptation + payload
			afl := 183 - take            // adaptation field length
			pkt[pos] = byte(afl)
			pos++
			if afl >= 1 {
				if wantPCR {
					v := *pcr
					pkt[pos] = 0x10 // PCR flag
					pkt[pos+1] = byte(v >> 25)
					pkt[pos+2] = byte(v >> 17)
					pkt[pos+3] = byte(v >> 9)
					pkt[pos+4] = byte(v >> 1)
					pkt[pos+5] = byte(v<<7) | 0x7E
					pkt[pos+6] = 0x00
					for i := 7; i < afl; i++ {
						pkt[pos+i] = 0xFF
					}
				} else {
					pkt[pos] = 0x00 // flags, no optional fields
					for i := 1; i < afl; i++ {
						pkt[pos+i] = 0xFF
					}
				}
				pos += afl
			}
		}
		copy(pkt[pos:], payload[:take])
		payload = payload[take:]
		*cc++
		m.w.Write(pkt[:])
		first = false
	}
}

// writeTables emits the PAT and PMT sections.
func (m *tsMuxer) writeTables() {
	pat := []byte{0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x00}
	crc := crc32MPEG(pat)
	pat = append(pat, byte(crc>>24), byte(crc>>16), byte(crc>>8), byte(crc))
	m.writePackets(pidPAT, true, append([]byte{0x00}, pat...), nil)

	pmt := []byte{0x02, 0xB0, 0x12, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xE1, 0x00, 0xF0, 0x00, 0x1B, 0xE1, 0x00, 0xF0, 0x00}
	crc = crc32MPEG(pmt)
	pmt = append(pmt, byte(crc>>24), byte(crc>>16), byte(crc>>8), byte(crc))
	m.writePackets(pidPMT, true, append([]byte{0x00}, pmt...), nil)
}

// setConfig stores the SPS/PPS and emits the TS tables so a player can
// start as soon as the first frame lands.
func (m *tsMuxer) setConfig(sps, pps []byte) {
	m.sps = append([]byte(nil), sps...)
	m.pps = append([]byte(nil), pps...)
	m.writeTables()
}

// ntpTo90k converts an NTP timestamp difference (seconds in Q32) to
// 90 kHz clock units.
func ntpTo90k(rel uint64) uint64 {
	sec := rel >> 32
	frac := rel & 0xFFFFFFFF
	return sec*90000 + (frac*90000)>>32
}

func encodePTS(prefix byte, pts uint64) []byte {
	return []byte{
		prefix | byte((pts>>30)&0x07)<<1 | 0x01,
		byte(pts >> 22),
		byte((pts>>15)&0x7F)<<1 | 0x01,
		byte(pts >> 7),
		byte(pts&0x7F)<<1 | 0x01,
	}
}

// frame muxes one access unit (length-prefixed NALs, as decrypted from
// an AirPlay packet) into a PES stamped with the frame's sender
// timestamp. Frames arriving before any codec config are dropped.
func (m *tsMuxer) frame(avcc []byte, keyframe bool, ts uint64) {
	if m.sps == nil {
		return
	}
	if !m.hasBase {
		m.hasBase = true
		m.lastSenderTS = ts
		m.lastInterval = 3000 // 30 fps until measured
		m.outPTS = 0
	} else {
		const maxStep = 22500 // 250 ms in 90 kHz units
		step := m.lastInterval
		if d := int64(ts) - int64(m.lastSenderTS); d > 0 {
			if s90 := ntpTo90k(uint64(d)); s90 > 0 && s90 <= maxStep {
				step = s90
				m.lastInterval = s90
			}
		}
		m.lastSenderTS = ts
		m.outPTS += step
	}
	pts := m.outPTS

	var au bytes.Buffer
	if keyframe {
		au.Write([]byte{0, 0, 0, 1})
		au.Write(m.sps)
		au.Write([]byte{0, 0, 0, 1})
		au.Write(m.pps)
	}
	writeAnnexB(&au, avcc)

	if keyframe || m.frames%100 == 0 {
		m.writeTables()
	}

	var pes bytes.Buffer
	pes.Write([]byte{0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05})
	pes.Write(encodePTS(0x20, pts))
	pes.Write(au.Bytes())
	m.writePackets(pidVideo, true, pes.Bytes(), &pts)
	m.frames++
}
