package main

import (
	"bytes"
	"net"
	"testing"
)

func TestTSHubCacheAndBroadcast(t *testing.T) {
	hub := &tsHub{clients: map[net.Conn]struct{}{}}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	hub.clients[server] = struct{}{}

	// net.Pipe is unbuffered, so collect concurrently from the start.
	collected := make(chan []byte, 1)
	go func() {
		var all []byte
		buf := make([]byte, 4096)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				all = append(all, buf[:n]...)
			}
			if err != nil || len(all) >= 376 {
				collected <- all
				return
			}
		}
	}()

	// Mux a config (PAT+PMT) into a buffer, then push it through the hub.
	var src bytes.Buffer
	m := newTSMuxer(&src)
	m.setConfig([]byte{0x67, 0x64, 0x00, 0x1F}, []byte{0x68, 0xEE, 0x44})
	if _, err := hub.Write(src.Bytes()); err != nil {
		t.Fatalf("hub write: %v", err)
	}

	got := <-collected
	if !bytes.Equal(got, src.Bytes()) {
		t.Errorf("broadcast = %d bytes, want %d identical to muxer output", len(got), src.Len())
	}
	if len(hub.cachedPAT) != tsPacketSize || len(hub.cachedPMT) != tsPacketSize {
		t.Errorf("cached tables: PAT %d bytes, PMT %d bytes, want %d each",
			len(hub.cachedPAT), len(hub.cachedPMT), tsPacketSize)
	}
}

func TestFitPlayerSize(t *testing.T) {
	cases := []struct {
		w, h   int
		ww, wh int
	}{
		{576, 1280, 336, 750},   // portrait phone stream, height-capped
		{1920, 1080, 1000, 562}, // landscape, width-capped
		{320, 240, 320, 240},    // small stream stays native
		{0, 0, 0, 0},            // unknown size
	}
	for _, c := range cases {
		gw, gh := fitPlayerSize(c.w, c.h)
		if gw != c.ww || gh != c.wh {
			t.Errorf("fitPlayerSize(%d, %d) = (%d, %d), want (%d, %d)", c.w, c.h, gw, gh, c.ww, c.wh)
		}
	}
}
