package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The derivation formula, restated independently: a slip in mirror.go
// (wrong label, hex instead of decimal ID, wrong order) must fail here.
func TestDeriveMirrorKeyIV(t *testing.T) {
	audioKey := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	connID := uint64(0x1122334455667788)
	key, iv := deriveMirrorKeyIV(audioKey, connID)
	if len(key) != 16 || len(iv) != 16 {
		t.Fatalf("key/iv lengths %d/%d, want 16/16", len(key), len(iv))
	}
	kh := sha512.Sum512(append([]byte(fmt.Sprintf("AirPlayStreamKey%d", connID)), audioKey...))
	ih := sha512.Sum512(append([]byte(fmt.Sprintf("AirPlayStreamIV%d", connID)), audioKey...))
	if !bytes.Equal(key, kh[:16]) {
		t.Fatalf("key mismatch:\n got %x\nwant %x", key, kh[:16])
	}
	if !bytes.Equal(iv, ih[:16]) {
		t.Fatalf("iv mismatch:\n got %x\nwant %x", iv, ih[:16])
	}
	if bytes.Equal(key, iv) {
		t.Fatalf("key and iv must differ")
	}
}

func lenPrefixed(nal []byte) []byte {
	out := make([]byte, 4, 4+len(nal))
	binary.BigEndian.PutUint32(out, uint32(len(nal)))
	return append(out, nal...)
}

func mirrorPacket(typ, sub byte, ts uint64, payload []byte) []byte {
	pkt := make([]byte, 128, 128+len(payload))
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(len(payload)))
	pkt[4] = typ
	pkt[5] = sub
	binary.LittleEndian.PutUint64(pkt[8:16], ts)
	return append(pkt, payload...)
}

// A synthetic sender encrypts frames with the derived key; the receiver
// must decrypt them (CTR continuity across packets, including payloads
// that are not a multiple of 16 bytes) and dump the exact NAL bytes.
func TestMirrorRoundTrip(t *testing.T) {
	// The dump is opt-in since mirrorlab-0.18; this test verifies it.
	t.Setenv("MIRRORLAB_DUMP", "1")
	audioKey := []byte{15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	connID := uint64(424242)
	key, iv := deriveMirrorKeyIV(audioKey, connID)
	cfg := &mirrorConfig{key: key, iv: iv, connID: connID}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		runMirrorConn(conn, cfg)
	}()

	// Fake NAL units: SPS (0x67), PPS (0x68), IDR (0x65), non-IDR (0x41).
	sps := append([]byte{0x67, 0x64, 0x00, 0x1f}, bytes.Repeat([]byte{0xAA}, 12)...)
	pps := []byte{0x68, 0xee, 0x3c, 0x80}
	idr := append([]byte{0x65}, bytes.Repeat([]byte{0x11}, 36)...)   // 37 bytes: not a 16-multiple
	nonIdr := append([]byte{0x41}, bytes.Repeat([]byte{0x22}, 99)...) // 100 bytes

	// Codec payload in the form real senders use: an avcC record + trailer.
	avcc := []byte{0x01, sps[1], sps[2], sps[3], 0xFF, 0xE1}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(sps)))
	avcc = append(avcc, lb[:]...)
	avcc = append(avcc, sps...)
	avcc = append(avcc, 0x01)
	binary.BigEndian.PutUint16(lb[:], uint16(len(pps)))
	avcc = append(avcc, lb[:]...)
	avcc = append(avcc, pps...)
	avcc = append(avcc, 0x02, 0x00, 0x00, 0x00)
	idrPlain := lenPrefixed(idr)
	nonIdrPlain := lenPrefixed(nonIdr)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc := cipher.NewCTR(block, iv)
	idrEnc := make([]byte, len(idrPlain))
	enc.XORKeyStream(idrEnc, idrPlain)
	nonIdrEnc := make([]byte, len(nonIdrPlain))
	enc.XORKeyStream(nonIdrEnc, nonIdrPlain)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) {
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	// Awkward chunk boundaries on purpose: framing must not care.
	p1 := mirrorPacket(0x01, 0x00, 1000, avcc)
	binary.LittleEndian.PutUint32(p1[16:20], math.Float32bits(320))
	binary.LittleEndian.PutUint32(p1[20:24], math.Float32bits(240))
	write(p1[:50])
	write(p1[50:])
	p2 := mirrorPacket(0x00, 0x10, 2000, idrEnc)
	write(p2)
	p3 := mirrorPacket(0x00, 0x00, 3000, nonIdrEnc)
	write(p3[:128])
	write(p3[128:200])
	write(p3[200:])
	conn.Close()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("receiver did not finish")
	}

	exe, _ := os.Executable()
	dump, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "mirror_dump.h264"))
	if err != nil {
		t.Fatalf("dump not written: %v", err)
	}
	sc := []byte{0, 0, 0, 1}
	want := bytes.Join([][]byte{sc, sps, sc, pps, sc, idr, sc, nonIdr}, nil)
	if !bytes.Equal(dump, want) {
		t.Fatalf("dump mismatch:\n got %x\nwant %x", dump, want)
	}
}
