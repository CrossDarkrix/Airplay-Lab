package main

// SETUP handling, NTP timing responder, RTP receiver.
// SETUP 1 carries ekey/eiv: the stream AES key is playfair-decrypted and
// then hashed with the pair-verify ECDH secret (SHA-512, first 16 bytes).
// SETUP 2 carries the stream list: type 96 = audio. We answer with our
// UDP ports and start the timing/data/control listeners.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maghul/go.alac"
	"howett.net/plist"
)

const (
	udpTimingPort  = 6002
	udpControlPort = 6001
	udpDataPort    = 6000
	ntpEpochOffset = 2208988800 // seconds between 1900 and 1970
)

type streamState struct {
	aesKey   []byte
	aesIV    []byte
	dataPkts atomic.Int64
	ct       uint64
	spf      uint64
	dec      *alac.Alac
	aacELD   bool
	aacSent  atomic.Int64
	// AAC-ELD sender-clock measurement (data-server goroutine only):
	// the sender's RTP clock is not always the nominal 44100 Hz, so
	// it is measured as RTP timestamp advance over wall time.
	aacFirstTS   uint32
	aacFirstWall time.Time
	aacPrevTS    uint32
	aacDupTS     int64
	aacPrevFrame []byte
	aacSamePrev  int64
	aacDumped    int
	// The mirroring sender transmits every AAC-ELD frame three
	// times (staggered redundancy, verified from a payload dump
	// 2026-11-29). Only the first copy of each RTP timestamp may
	// be forwarded, or the audio plays back at 1/3 speed. A small
	// ring of recent timestamps is enough: copies arrive within a
	// few packets of each other.
	aacRecent   [32]uint32
	aacRecentN  int
	aacRecentIx int
	aacDupSkip  int64
	decErrs  atomic.Int64
	wav      *os.File
	wavBytes int64
	peak     int32
}

var curStream atomic.Pointer[streamState]

// AAC-ELD (ct=8) frames are forwarded, one UDP datagram per frame
// prefixed with the 4-byte big-endian RTP timestamp, to a local
// player that owns a platform AAC decoder (the Android app decodes
// them with MediaCodec). The format is the fixed AirPlay ELD
// configuration: 44100 Hz stereo, AudioSpecificConfig f8e85000.
const aacForwardPort = 6022

var aacNoDataMarker = []byte{0x00, 0x68, 0x34, 0x00}

var aacForward struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

var aacDump struct {
	mu   sync.Mutex
	file *os.File
}

// dumpAACPayload appends one decrypted AAC payload to eld_dump.bin
// (diagnostics: record format is [2B BE length][4B BE RTP ts][payload]).
// Only active when GOAIRPLAY_ELD_DUMP is set in the environment, so
// the Android app build (which cannot write next to its executable)
// stays silent.
func dumpAACPayload(ts uint32, payload []byte) {
	if os.Getenv("GOAIRPLAY_ELD_DUMP") == "" {
		return
	}
	aacDump.mu.Lock()
	defer aacDump.mu.Unlock()
	if aacDump.file == nil {
		path := "eld_dump.bin"
		if exe, err := os.Executable(); err == nil {
			path = filepath.Join(filepath.Dir(exe), "eld_dump.bin")
		}
		f, err := os.Create(path)
		if err != nil {
			log.Printf("[audio] eld dump create failed: %v", err)
			return
		}
		aacDump.file = f
		log.Printf("[audio] eld dump: %s", path)
	}
	var hdr [6]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint32(hdr[2:6], ts)
	aacDump.file.Write(hdr[:])
	aacDump.file.Write(payload)
}

func forwardAACFrame(rtpTS uint32, frame []byte) {
	aacForward.mu.Lock()
	defer aacForward.mu.Unlock()
	if aacForward.conn == nil {
		c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: aacForwardPort})
		if err != nil {
			log.Printf("[audio] AAC forward dial failed: %v", err)
			return
		}
		aacForward.conn = c
		log.Printf("[audio] AAC-ELD forwarder ready: udp 127.0.0.1:%d", aacForwardPort)
	}
	pkt := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(pkt, rtpTS)
	copy(pkt[4:], frame)
	aacForward.conn.Write(pkt)
}

func ntpNow() (sec uint32, frac uint32) {
	now := time.Now()
	s := uint64(now.Unix()) + ntpEpochOffset
	f := uint64(now.Nanosecond()) * (1 << 32) / 1e9
	return uint32(s), uint32(f)
}

func (s *session) handleSETUP(headers map[string]string, body []byte) ([]byte, string) {
	var req map[string]interface{}
	if _, err := plist.Unmarshal(body, &req); err != nil {
		log.Printf("[setup] plist parse failed: %v", err)
		return nil, "400 Bad Request"
	}

	resp := map[string]interface{}{}
	st := &streamState{}

	// ---- SETUP 1: keys + timing ----
	if ekeyRaw, ok := req["ekey"].([]byte); ok {
		eivRaw, _ := req["eiv"].([]byte)
		if len(ekeyRaw) != 72 || len(eivRaw) != 16 {
			log.Printf("[setup] bad ekey/eiv lengths %d/%d", len(ekeyRaw), len(eivRaw))
			return nil, "400 Bad Request"
		}
		if len(s.fpKeymsg) != 164 {
			log.Printf("[setup] no FairPlay key message stored")
			return nil, "400 Bad Request"
		}
		pfKey := playfairDecrypt(s.fpKeymsg, ekeyRaw)
		if len(s.ecdhSecret) == 32 {
			// AirPlay 2 legacy protocol: the actual stream key is
			// SHA-512(playfair key || pair-verify ECDH secret), first 16 bytes.
			h := sha512.Sum512(append(append([]byte{}, pfKey...), s.ecdhSecret...))
			st.aesKey = append([]byte(nil), h[:16]...)
		} else {
			// Old protocol clients (no pairing): playfair key used directly.
			st.aesKey = pfKey
		}
		log.Printf("[setup] stream key ready")
		st.aesIV = append([]byte(nil), eivRaw...)
		curStream.Store(st)
		resp["timingPort"] = uint64(udpTimingPort)
		resp["eventPort"] = uint64(0)
		go runTimingServer()
		if tp, ok := req["timingPort"].(uint64); ok {
			log.Printf("[setup] client timingPort=%d timingProtocol=%v", tp, req["timingProtocol"])
		}
	}

	// ---- SETUP 2: streams ----
	if streamsRaw, ok := req["streams"].([]interface{}); ok {
		var resStreams []interface{}
		for _, si := range streamsRaw {
			sm, _ := si.(map[string]interface{})
			typ, _ := sm["type"].(uint64)
			log.Printf("[setup] stream type=%d ct=%v spf=%v audioFormat=%v", typ, sm["ct"], sm["spf"], sm["audioFormat"])
			switch typ {
			case 96: // audio
				if cur := curStream.Load(); cur != nil {
					ctv, _ := sm["ct"].(uint64)
					spfv, _ := sm["spf"].(uint64)
					cur.ct = ctv
					cur.spf = spfv
					if ctv == 2 {
						var dec *alac.Alac
						var err error
						if spfv == 352 {
							dec, err = alac.New()
						} else {
							dec, err = alac.NewFromFmtp(fmt.Sprintf("96 %d 0 16 40 10 14 2 255 0 0 44100", spfv))
						}
						if err == nil {
							cur.dec = dec
							log.Printf("[setup] ALAC decoder ready (spf=%d)", spfv)
						} else {
							log.Printf("[setup] ALAC decoder failed: %v", err)
						}
					} else if ctv == 8 {
						// AAC-ELD (what iOS sends for mirroring audio):
						// no Go decoder here - the decrypted raw frames
						// are forwarded to a local player (see
						// forwardAACFrame) which decodes them with the
						// platform codec. Fixed format: 44100 Hz stereo,
						// AudioSpecificConfig f8e85000.
						cur.aacELD = true
						log.Printf("[setup] AAC-ELD stream (spf=%d): frames forwarded to udp 127.0.0.1:%d", spfv, aacForwardPort)
						ensureAudioPlayer()
					} else {
						log.Printf("[setup] stream ct=%d is not ALAC - decode skipped for now", ctv)
					}
				}
				resStreams = append(resStreams, map[string]interface{}{
					"type":        uint64(96),
					"dataPort":    uint64(udpDataPort),
					"controlPort": uint64(udpControlPort),
				})
				go runDataServer()
				go runControlServer()
			case 110: // mirroring (test receiver: decrypt + log + dump)
				// The plist decoder does not always hand the ID back
				// as uint64: an ID with the top bit set can arrive as
				// int64 (same bits) or float64. A hard .(uint64)
				// assertion silently armed the mirror with ID 0 and
				// every frame decrypted to garbage (the recurring
				// "key or framing mismatch" WARNING on reconnection).
				var connID uint64
				switch v := sm["streamConnectionID"].(type) {
				case uint64:
					connID = v
				case int64:
					connID = uint64(v)
				case int:
					connID = uint64(v)
				case float64:
					connID = uint64(v)
				default:
					log.Printf("[setup] streamConnectionID has unexpected type %T (%v)", sm["streamConnectionID"], sm["streamConnectionID"])
				}
				if cur := curStream.Load(); cur != nil && len(cur.aesKey) == 16 {
					if err := startMirrorServer(cur.aesKey, connID); err != nil {
						log.Printf("[setup] mirror server failed: %v", err)
					} else {
						log.Printf("[setup] mirroring armed: streamConnectionID=%d dataPort=%d", connID, mirrorTCPPort)
					}
				} else {
					log.Printf("[setup] mirroring requested but stream key is not ready")
				}
				resStreams = append(resStreams, map[string]interface{}{
					"type":     uint64(110),
					"dataPort": uint64(mirrorTCPPort),
				})
			}
		}
		if len(resStreams) > 0 {
			resp["streams"] = resStreams
		}
	}

	out, err := plist.Marshal(resp, plist.BinaryFormat)
	if err != nil {
		log.Printf("[setup] response marshal failed: %v", err)
		return nil, "500 Internal Server Error"
	}
	log.Printf("[setup] responding %d bytes: %v", len(out), resp)
	return out, "200 OK"
}

// ---- NTP timing server ----

var timingStarted atomic.Bool

func runTimingServer() {
	if !timingStarted.CompareAndSwap(false, true) {
		return
	}
	addr, err := net.ResolveUDPAddr("udp", ":6002")
	if err != nil {
		log.Printf("[ntp] resolve: %v", err)
		return
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Printf("[ntp] listen: %v", err)
		return
	}
	log.Printf("[ntp] timing server on :%d", udpTimingPort)
	buf := make([]byte, 64)
	var ntpPkts atomic.Int64
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[ntp] read error: %v", err)
			return
		}
		if c := ntpPkts.Add(1); c <= 5 {
			log.Printf("[ntp] request #%d len=%d from %v", c, n, src)
		}
		if n < 32 {
			continue
		}
		recvSec, recvFrac := ntpNow()
		var res [32]byte
		copy(res[:], buf[:n])
		res[0] = 0x80
		res[1] = 0xd3 // timing response
		// origin = client's transmit timestamp (request bytes 24..31)
		copy(res[8:16], buf[24:32])
		binary.BigEndian.PutUint32(res[16:20], recvSec)
		binary.BigEndian.PutUint32(res[20:24], recvFrac)
		sendSec, sendFrac := ntpNow()
		binary.BigEndian.PutUint32(res[24:28], sendSec)
		binary.BigEndian.PutUint32(res[28:32], sendFrac)
		if _, werr := conn.WriteToUDP(res[:], src); werr != nil {
			log.Printf("[ntp] reply write error: %v", werr)
		}
	}
}

// ---- RTP data server (decrypt + ALAC decode + playback) ----

var dataStarted atomic.Bool

func runDataServer() {
	if !dataStarted.CompareAndSwap(false, true) {
		return
	}
	caddr, _ := net.ResolveUDPAddr("udp", ":6000")
	conn, err := net.ListenUDP("udp", caddr)
	if err != nil {
		log.Printf("[rtp] listen: %v", err)
		return
	}
	log.Printf("[rtp] data server on :%d", udpDataPort)
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[rtp] read error: %v", err)
			return
		}
		st := curStream.Load()
		if st == nil {
			continue
		}
		pkt := st.dataPkts.Add(1)
		if pkt <= 3 {
			log.Printf("[rtp] pkt #%d len=%d", pkt, n)
		}
		if n <= 12 {
			continue
		}
		payload := buf[12:n]
		plain := decryptRAOP(st.aesKey, st.aesIV, payload)
		if st.aacELD {
			// One decrypted payload is one raw AAC-ELD frame. Skip
			// the sender's initial no-data marker packet.
			if len(plain) > 0 && !bytes.Equal(plain, aacNoDataMarker) {
				ts := binary.BigEndian.Uint32(buf[4:8])
				now := time.Now()
				if bytes.Equal(plain, st.aacPrevFrame) {
					st.aacSamePrev++
				}
				st.aacPrevFrame = append(st.aacPrevFrame[:0], plain...)
				if st.aacDumped < 30 {
					dumpAACPayload(ts, plain)
					st.aacDumped++
				}
				// Drop redundant copies: the sender transmits
				// every frame three times with the same RTP
				// timestamp (see the streamState comment).
				dup := false
				for i := 0; i < st.aacRecentN; i++ {
					if st.aacRecent[i] == ts {
						dup = true
						break
					}
				}
				if dup {
					st.aacDupSkip++
					continue
				}
				st.aacRecent[st.aacRecentIx] = ts
				st.aacRecentIx = (st.aacRecentIx + 1) % len(st.aacRecent)
				if st.aacRecentN < len(st.aacRecent) {
					st.aacRecentN++
				}
				if st.aacFirstWall.IsZero() {
					st.aacFirstTS = ts
					st.aacFirstWall = now
				} else if ts == st.aacPrevTS {
					st.aacDupTS++
				}
				st.aacPrevTS = ts
				forwardAACFrame(ts, plain)
				sent := st.aacSent.Add(1)
				if sent <= 3 || sent%500 == 0 {
					log.Printf("[audio] AAC-ELD frames forwarded: %d (last %d bytes)", sent, len(plain))
				}
				if sent%1000 == 0 && sent > 0 {
					wall := now.Sub(st.aacFirstWall).Seconds()
					dts := float64(int64(ts) - int64(st.aacFirstTS))
					if wall > 0 && dts > 0 {
						log.Printf("[audio] clock measure (unique frames): frames=%d dTs=%.0f wall=%.2fs -> clock=%.0f Hz, avgDelta=%.1f, dupSkipped=%d",
							sent, dts, wall, dts/wall, dts/float64(sent), st.aacDupSkip)
					}
				}
			}
		} else if st.dec != nil {
			pcm := safeDecode(st, plain)
			if pkt <= 3 {
				log.Printf("[rtp] pkt #%d decoded pcm=%d bytes, decode errors=%d", pkt, len(pcm), st.decErrs.Load())
			}
			if len(pcm) > 0 {
				enqueuePCM(pcm)
				st.writeWAV(pcm)
				for i := 0; i+1 < len(pcm); i += 2 {
					v := int32(int16(binary.LittleEndian.Uint16(pcm[i:])))
					if v < 0 {
						v = -v
					}
					if v > st.peak {
						st.peak = v
					}
				}
			}
		}
		if pkt%500 == 0 {
			log.Printf("[rtp] %d packets, peak=%d, decode errors=%d", pkt, st.peak, st.decErrs.Load())
			st.peak = 0
		}
	}
}

// decryptRAOP decrypts an RAOP audio payload: AES-CBC over full 16-byte
// blocks; the trailing partial block (if any) is left as-is.
func decryptRAOP(key, iv, payload []byte) []byte {
	out := append([]byte(nil), payload...)
	blocks := len(payload) / 16
	if blocks == 0 {
		return out
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return out
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out[:blocks*16], payload[:blocks*16])
	return out
}

// ---- control server (sync packets; log first few) ----

var controlStarted atomic.Bool

func runControlServer() {
	if !controlStarted.CompareAndSwap(false, true) {
		return
	}
	caddr, _ := net.ResolveUDPAddr("udp", ":6001")
	conn, err := net.ListenUDP("udp", caddr)
	if err != nil {
		log.Printf("[ctrl] listen: %v", err)
		return
	}
	log.Printf("[ctrl] control server on :%d", udpControlPort)
	buf := make([]byte, 1024)
	var count int64
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		count++
		if count <= 3 {
			log.Printf("[ctrl] pkt #%d len=%d first bytes: %x", count, n, buf[:min(20, n)])
		}
	}
}


func safeDecode(st *streamState, frame []byte) (pcm []byte) {
	defer func() {
		if r := recover(); r != nil {
			if st.decErrs.Add(1) <= 3 {
				log.Printf("[alac] decode panic: %v", r)
			}
			pcm = nil
		}
	}()
	return st.dec.Decode(frame)
}

// writeWAV appends PCM to goairplay_out.wav next to the executable
// when started with -record, creating it with a streaming header
// on first use. It is a debug aid and off by default.
func (st *streamState) writeWAV(pcm []byte) {
	if !*recordWAV {
		return
	}
	if st.wav == nil {
		exe, _ := os.Executable()
		path := filepath.Join(filepath.Dir(exe), "goairplay_out.wav")
		f, err := os.Create(path)
		if err != nil {
			log.Printf("[wav] create failed: %v", err)
			return
		}
		hdr := make([]byte, 44)
		copy(hdr[0:], "RIFF")
		binary.LittleEndian.PutUint32(hdr[4:], 0xFFFFFFF0)
		copy(hdr[8:], "WAVEfmt ")
		binary.LittleEndian.PutUint32(hdr[16:], 16)
		binary.LittleEndian.PutUint16(hdr[20:], 1) // PCM
		binary.LittleEndian.PutUint16(hdr[22:], 2) // stereo
		binary.LittleEndian.PutUint32(hdr[24:], 44100)
		binary.LittleEndian.PutUint32(hdr[28:], 44100*4)
		binary.LittleEndian.PutUint16(hdr[32:], 4)
		binary.LittleEndian.PutUint16(hdr[34:], 16)
		copy(hdr[36:], "data")
		binary.LittleEndian.PutUint32(hdr[40:], 0xFFFFFFF0)
		f.Write(hdr)
		st.wav = f
		log.Printf("[wav] recording decoded audio to %s", path)
	}
	st.wav.Write(pcm)
	st.wavBytes += int64(len(pcm))
}
