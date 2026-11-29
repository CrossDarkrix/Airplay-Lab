package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestReadWAVAndDMAP(t *testing.T) {
	// Build a minimal WAV: 2 frames of stereo PCM.
	pcm := []int16{100, -100, 200, -200}
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	binary.Write(&buf, binary.LittleEndian, uint32(36+len(pcm)*2))
	buf.WriteString("WAVE")
	buf.WriteString("fmt ")
	binary.Write(&buf, binary.LittleEndian, uint32(16))
	binary.Write(&buf, binary.LittleEndian, uint16(1))     // PCM
	binary.Write(&buf, binary.LittleEndian, uint16(2))     // stereo
	binary.Write(&buf, binary.LittleEndian, uint32(44100)) // rate
	binary.Write(&buf, binary.LittleEndian, uint32(44100*4))
	binary.Write(&buf, binary.LittleEndian, uint16(4))
	binary.Write(&buf, binary.LittleEndian, uint16(16))
	buf.WriteString("data")
	binary.Write(&buf, binary.LittleEndian, uint32(len(pcm)*2))
	for _, s := range pcm {
		binary.Write(&buf, binary.LittleEndian, s)
	}
	path := filepath.Join(t.TempDir(), "t.wav")
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := readWAV(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(pcm) {
		t.Fatalf("pcm len %d want %d", len(got), len(pcm))
	}
	for i := range pcm {
		if got[i] != pcm[i] {
			t.Fatalf("pcm[%d] = %d want %d", i, got[i], pcm[i])
		}
	}

	m := &trackMeta{Title: "AB", Artist: "C", Album: "", Genre: ""}
	body := m.dmapBody()
	want := []byte("minm\x00\x00\x00\x02ABasar\x00\x00\x00\x01C")
	if !bytes.Equal(body, want) {
		t.Fatalf("dmap body %q want %q", body, want)
	}
}
