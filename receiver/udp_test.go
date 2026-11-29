package main

import (
	"net"
	"testing"
	"time"
)

// The UDP sink must emit datagrams that are whole TS packets and at
// most 1316 bytes, and the byte stream must reassemble exactly even
// when writes arrive in awkward sizes.
func TestUDPSinkChunking(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.LocalAddr().(*net.UDPAddr).Port
	dial, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	sink := &udpSink{conn: dial}

	// 20 TS packets in three awkward writes (7.5, 0.5, 12 packets).
	var stream []byte
	for i := 0; i < 20; i++ {
		pkt := make([]byte, tsPacketSize)
		pkt[0] = 0x47
		pkt[4] = byte(i)
		stream = append(stream, pkt...)
	}
	sink.write(stream[:7*tsPacketSize+94])
	sink.write(stream[7*tsPacketSize+94 : 8*tsPacketSize])
	sink.write(stream[8*tsPacketSize:])

	var got []byte
	buf := make([]byte, 65536)
	ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(got) < len(stream) {
		n, _, err := ln.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read: %v after %d/%d bytes", err, len(got), len(stream))
		}
		if n > 1316 {
			t.Fatalf("datagram too large: %d", n)
		}
		if n%tsPacketSize != 0 {
			t.Fatalf("datagram not a whole number of TS packets: %d", n)
		}
		got = append(got, buf[:n]...)
	}
	for i := range stream {
		if got[i] != stream[i] {
			t.Fatalf("stream mismatch at byte %d", i)
		}
	}
}
