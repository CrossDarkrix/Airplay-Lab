package main

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The word mixes must invert for arbitrary keys, since cycle uses a fresh
// key schedule per session.
func TestMixInvertWithKeys(t *testing.T) {
	for i := 0; i < 200; i++ {
		key := uint32(i)*2654435761 + 12345
		w := uint32(i)*2246822519 + 999
		y := cycleMixInv.tables[0][byte(w)^byte(key)] ^
			cycleMixInv.tables[1][byte(w>>8)^byte(key>>8)] ^
			cycleMixInv.tables[2][byte(w>>16)^byte(key>>16)] ^
			cycleMixInv.tables[3][byte(w>>24)^byte(key>>24)]
		if got := cycleMixInv.invertWithKeys(y, key); got != w {
			t.Fatalf("cycle mix invert: key=%08x w=%08x y=%08x got %08x", key, w, y, got)
		}
		y2 := msgMixInv.tables[0][byte(w)] ^
			msgMixInv.tables[1][byte(w>>8)] ^
			msgMixInv.tables[2][byte(w>>16)] ^
			msgMixInv.tables[3][byte(w>>24)]
		if got := msgMixInv.invert(y2); got != w {
			t.Fatalf("msg mix invert: w=%08x y=%08x got %08x", w, y2, got)
		}
	}
}

func TestCycleInverse(t *testing.T) {
	for i := 0; i < 50; i++ {
		km := randBytes(t, 16)
		var ks [11][4]uint32
		generateKeySchedule(km, &ks)
		orig := randBytes(t, 16)
		block := append([]byte(nil), orig...)
		cycle(block, &ks)
		cycleInverse(block, &ks)
		if !bytes.Equal(block, orig) {
			t.Fatalf("cycle round trip failed: orig %x got %x", orig, block)
		}
		// And the other direction.
		cycleInverse(block, &ks)
		cycle(block, &ks)
		if !bytes.Equal(block, orig) {
			t.Fatalf("cycle inverse-first round trip failed: orig %x got %x", orig, block)
		}
	}
}

func TestEncryptMessageRoundTrip(t *testing.T) {
	for mode := 0; mode < 4; mode++ {
		for i := 0; i < 20; i++ {
			plain := randBytes(t, 128)
			keymsg := buildKeymsg(plain, mode)
			if keymsg[4] != 0x03 || int(keymsg[12]) != mode {
				t.Fatalf("mode %d: bad header %02x %02x", mode, keymsg[4], keymsg[12])
			}
			dec := make([]byte, 128)
			decryptMessage(keymsg, dec)
			if !bytes.Equal(dec, plain) {
				t.Fatalf("mode %d iter %d: message round trip failed", mode, i)
			}
		}
	}
}

func TestPlayfairEncryptRoundTrip(t *testing.T) {
	for mode := 0; mode < 4; mode++ {
		for i := 0; i < 20; i++ {
			plain := randBytes(t, 128)
			keymsg := buildKeymsg(plain, mode)
			keyOut := randBytes(t, 16)
			ekey := playfairEncrypt(keymsg, keyOut)
			if len(ekey) != 72 {
				t.Fatalf("ekey len %d", len(ekey))
			}
			got := playfairDecrypt(keymsg, ekey)
			if !bytes.Equal(got, keyOut) {
				t.Fatalf("mode %d iter %d: playfair round trip failed: want %x got %x", mode, i, keyOut, got)
			}
		}
	}
}
