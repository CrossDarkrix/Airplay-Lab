package main

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/maghul/go.alac"
)

func pcmBytes(pcm []int16) []byte {
	out := make([]byte, len(pcm)*2)
	for i, s := range pcm {
		binary.LittleEndian.PutUint16(out[2*i:], uint16(s))
	}
	return out
}

func TestALACUncompressedRoundTrip(t *testing.T) {
	dec, err := alac.New()
	if err != nil {
		t.Fatal(err)
	}
	const frames = 6
	for f := 0; f < frames; f++ {
		pcm := make([]int16, 352*2)
		for i := 0; i < 352; i++ {
			var v int16
			switch f % 3 {
			case 0: // stereo sine, different phase per channel
				pcm[2*i] = int16(12000 * math.Sin(2*math.Pi*440*float64(i)/44100))
				pcm[2*i+1] = int16(9000 * math.Sin(2*math.Pi*440*float64(i)/44100+0.7))
			case 1: // silence
			case 2: // extremes
				pcm[2*i] = int16(32767 - i)
				pcm[2*i+1] = int16(-32768 + i)
			}
			_ = v
		}
		frame := encodeALACUncompressed(pcm)
		if frame[0] != 0x20 {
			t.Fatalf("frame %d: first byte %02x, want 0x20", f, frame[0])
		}
		got := dec.Decode(frame)
		want := pcmBytes(pcm)
		if !bytes.Equal(got, want) {
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("frame %d: PCM mismatch at byte %d: got %d want %d", f, i, got[i], want[i])
				}
			}
			t.Fatalf("frame %d: PCM length got %d want %d", f, len(got), len(want))
		}
	}
}

// The RAOP encryption must be the exact inverse of the receiver's
// decryptRAOP, including the plain trailing partial block.
func TestEncryptRAOPInverse(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := []byte("abcdef0123456789")
	for _, n := range []int{1411, 1408, 16, 3, 0} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(i * 7)
		}
		enc := encryptRAOP(key, iv, payload)
		dec := decryptRAOP(key, iv, enc)
		if !bytes.Equal(dec, payload) {
			t.Fatalf("n=%d: RAOP encrypt/decrypt round trip failed", n)
		}
	}
}
