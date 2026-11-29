package main

// Minimal ALAC encoder (S3): uncompressed stereo frames only.
// The frame layout is the exact inverse of what the decoder in
// github.com/maghul/go.alac accepts (verified by round-trip tests):
//
//	3 bits  element ID = 1 (CPE, stereo pair)
//	4 bits  instance tag = 0
//	12 bits zero (skipped by the decoder)
//	1 bit   hassize = 0 (decoder uses its configured 352 samples)
//	2 bits  uncompressed_bytes = 0
//	1 bit   isnotcompressed = 1
//	then 352 * (16-bit left, 16-bit right), MSB-first
//
// First byte is therefore 0x20, matching real RAOP frames.

import (
	"crypto/aes"
	"crypto/cipher"
)

type bitWriter struct {
	buf   []byte
	acc   uint32
	nbits int
}

func (w *bitWriter) write(v uint32, bits int) {
	w.acc = (w.acc << uint(bits)) | (v & ((1 << uint(bits)) - 1))
	w.nbits += bits
	for w.nbits >= 8 {
		w.buf = append(w.buf, byte(w.acc>>uint(w.nbits-8)))
		w.nbits -= 8
		w.acc &= (1 << uint(w.nbits)) - 1
	}
}

func (w *bitWriter) bytes() []byte {
	if w.nbits > 0 {
		w.buf = append(w.buf, byte(w.acc<<uint(8-w.nbits)))
		w.nbits = 0
		w.acc = 0
	}
	return w.buf
}

// encodeALACUncompressed packs interleaved 16-bit stereo PCM (samples
// per channel = len(pcm)/2) into one uncompressed ALAC frame.
func encodeALACUncompressed(pcm []int16) []byte {
	w := &bitWriter{}
	w.write(1, 3)
	w.write(0, 4)
	w.write(0, 12)
	w.write(0, 1)
	w.write(0, 2)
	w.write(1, 1)
	for _, s := range pcm {
		w.write(uint32(uint16(s)), 16)
	}
	return w.bytes()
}

// encryptRAOP is the sender side of decryptRAOP: AES-CBC over full
// 16-byte blocks; the trailing partial block is sent as-is.
func encryptRAOP(key, iv, payload []byte) []byte {
	out := append([]byte(nil), payload...)
	blocks := len(payload) / 16
	if blocks == 0 {
		return out
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return out
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[:blocks*16], payload[:blocks*16])
	return out
}
