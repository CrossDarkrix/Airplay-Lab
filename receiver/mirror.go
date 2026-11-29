package main

// Mirroring (stream type 110) test receiver.
//
// This is the V1 test bench for the AirPlay Cast video phase: it accepts a
// mirroring stream on a TCP port, derives the video key from the session's
// audio stream key, decrypts the continuous AES-128-CTR stream, and logs
// the NAL units it finds. Decrypted NALs are also written to
// mirror_dump.h264 in Annex-B form next to the executable, so a sender can
// be verified with ffprobe/ffplay. When a video player is available
// (mpv or ffplay, see -mirror-player), the Annex-B stream is also piped
// to it for real-time rendering.
//
// Protocol facts (from reading UxPlay's receiver; see
// ../MIRROR_PROTOCOL_MEMO_ja.md): SETUP carries
// {type: 110, streamConnectionID}; the answer is {type: 110, dataPort}.
// Video key = SHA-512("AirPlayStreamKey"||decimal(connID)||audioKey)[0:16],
// IV likewise with "AirPlayStreamIV". Packets are a 128-byte header
// (payload size LE at [0:4], type at [4], subtype at [5], NTP timestamp
// LE at [8:16]) followed by the payload. Type 0x01 payloads are
// unencrypted SPS/PPS; type 0x00 payloads are CTR-encrypted length-prefixed
// (BE) NAL units.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const mirrorTCPPort = 6010

type mirrorConfig struct {
	key    []byte
	iv     []byte
	connID uint64
}

var mirrorCfg atomic.Pointer[mirrorConfig]

// mirrorCfgPrev keeps the previous session's config: when a sender
// resumes after a network blip it can reconnect the video stream
// with the key material of the session it started earlier, while
// the receiver has already armed a newer session. The first frame
// of a connection is tried against both (see pickMirrorStream).
var mirrorCfgPrev atomic.Pointer[mirrorConfig]

var (
	mirrorListenOnce sync.Once
	mirrorListenErr  error
	mirrorMu         sync.Mutex
	mirrorConn       net.Conn
)

// deriveMirrorKeyIV derives the mirroring AES key and IV from the RAOP
// audio stream key (16 bytes) and the streamConnectionID, following the
// formula recorded in the protocol memo.
func deriveMirrorKeyIV(audioKey []byte, connID uint64) (key, iv []byte) {
	kh := sha512.Sum512(append([]byte(fmt.Sprintf("AirPlayStreamKey%d", connID)), audioKey...))
	ih := sha512.Sum512(append([]byte(fmt.Sprintf("AirPlayStreamIV%d", connID)), audioKey...))
	return append([]byte(nil), kh[:16]...), append([]byte(nil), ih[:16]...)
}

// startMirrorServer arms the mirroring receiver for a new session: it
// stores the derived key material and makes sure the TCP listener runs.
func startMirrorServer(audioKey []byte, connID uint64) error {
	key, iv := deriveMirrorKeyIV(audioKey, connID)
	mirrorCfgPrev.Store(mirrorCfg.Load())
	mirrorCfg.Store(&mirrorConfig{key: key, iv: iv, connID: connID})
	mirrorListenOnce.Do(func() {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", mirrorTCPPort))
		if err != nil {
			mirrorListenErr = err
			return
		}
		log.Printf("[mirror] TCP listener on :%d", mirrorTCPPort)
		go acceptMirrorLoop(ln)
	})
	// A new session replaces any mirror connection still open.
	stopMirrorSession()
	return mirrorListenErr
}

func acceptMirrorLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("[mirror] accept failed: %v", err)
			return
		}
		cfg := mirrorCfg.Load()
		if cfg == nil {
			conn.Close()
			continue
		}
		mirrorMu.Lock()
		mirrorConn = conn
		mirrorMu.Unlock()
		runMirrorConn(conn, cfg)
		mirrorMu.Lock()
		if mirrorConn == conn {
			mirrorConn = nil
		}
		mirrorMu.Unlock()
	}
}

// stopMirrorSession closes the active mirror connection, if any.
func stopMirrorSession() {
	mirrorMu.Lock()
	c := mirrorConn
	mirrorConn = nil
	mirrorMu.Unlock()
	if c != nil {
		c.Close()
		log.Printf("[mirror] session stopped")
	}
}

// parseAVCC extracts the SPS and PPS from an avcC decoder configuration
// record (the payload form real senders use in type 0x01 packets):
// [0]=1, [1..3]=profile/compat/level, [4]=0xFF, [5]=0xE1, [6:8]=SPS
// length (BE), SPS, 0x01, [..]=PPS length (BE), PPS, then a 4-byte
// trailer (02 00 00 00).
func parseAVCC(payload []byte) (sps, pps []byte, ok bool) {
	if len(payload) < 9 || payload[0] != 0x01 || payload[5]&0x1F == 0 {
		return nil, nil, false
	}
	spsLen := int(binary.BigEndian.Uint16(payload[6:8]))
	if 8+spsLen+3 > len(payload) {
		return nil, nil, false
	}
	sps = payload[8 : 8+spsLen]
	off := 8 + spsLen
	if payload[off] == 0 {
		return nil, nil, false
	}
	ppsLen := int(binary.BigEndian.Uint16(payload[off+1 : off+3]))
	if off+3+ppsLen > len(payload) {
		return nil, nil, false
	}
	pps = payload[off+3 : off+3+ppsLen]
	return sps, pps, true
}

// walkNALs walks a length-prefixed (BE) NAL sequence and returns a short
// "type:size" description plus whether the whole buffer parsed cleanly.
func walkNALs(b []byte) (string, bool) {
	desc := ""
	off := 0
	for off+4 <= len(b) {
		l := int(binary.BigEndian.Uint32(b[off:]))
		if l <= 0 || off+4+l > len(b) {
			return desc, false
		}
		nalType := b[off+4] & 0x1F
		if desc != "" {
			desc += " "
		}
		desc += fmt.Sprintf("nal%d:%d", nalType, l)
		off += 4 + l
	}
	return desc, off == len(b)
}

// splitNALs splits a length-prefixed (BE) NAL sequence into its raw
// NAL units, stopping at the first malformed unit.
func splitNALs(b []byte) [][]byte {
	var nals [][]byte
	off := 0
	for off+4 <= len(b) {
		l := int(binary.BigEndian.Uint32(b[off:]))
		if l <= 0 || off+4+l > len(b) {
			return nals
		}
		nals = append(nals, b[off+4:off+4+l])
		off += 4 + l
	}
	return nals
}

// writeAnnexB writes the length-prefixed NALs of payload to w with
// Annex-B start codes, stopping at the first malformed unit.
func writeAnnexB(w io.Writer, payload []byte) {
	off := 0
	for off+4 <= len(payload) {
		l := int(binary.BigEndian.Uint32(payload[off:]))
		if l <= 0 || off+4+l > len(payload) {
			return
		}
		w.Write([]byte{0, 0, 0, 1})
		w.Write(payload[off+4 : off+4+l])
		off += 4 + l
	}
}

// rawHub serves the mirroring video as raw Annex-B H.264 over a
// localhost TCP socket, one length-prefixed access unit per frame
// ([4B BE length][AU, with SPS/PPS prepended on keyframes]). It is
// the feed for the integrated MirrorLab-Player, which decodes with
// Media Foundation and plays the ELD audio itself: the external
// players' MPEG-TS handling proved too fragile on Windows (green
// frames, disconnects, per-player differences). Unlike TS, a raw
// stream carries no counters or clock, so the latest keyframe can
// safely be replayed to a player that joins mid-stream.
const mirrorRawPort = 6023

type rawHub struct {
	mu      sync.Mutex
	clients map[net.Conn]struct{}
	lastKey []byte // framed bytes of the most recent keyframe AU
}

var streamRawHub = &rawHub{clients: map[net.Conn]struct{}{}}

// activeMirror is the mirrorPlayer of the live mirroring session,
// if any. The stdin control channel (see main.go) uses it to ask
// the session to re-emit its latest keyframe.
var activeMirror atomic.Pointer[mirrorPlayer]

func rawHubEnabled() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin"
}

func startRawHub() {
	if !rawHubEnabled() {
		return
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mirrorRawPort))
	if err != nil {
		log.Printf("[mirror] raw hub listen failed: %v", err)
		return
	}
	log.Printf("[mirror] raw video stream: tcp://127.0.0.1:%d (Annex-B, length-prefixed AUs)", mirrorRawPort)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			streamRawHub.mu.Lock()
			streamRawHub.clients[conn] = struct{}{}
			if len(streamRawHub.lastKey) > 0 {
				conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				conn.Write(streamRawHub.lastKey)
				conn.SetWriteDeadline(time.Time{})
			}
			streamRawHub.mu.Unlock()
			log.Printf("[mirror] raw stream client connected: %v", conn.RemoteAddr())
		}
	}()
}

// writeAU broadcasts one Annex-B access unit, framed with its
// length. Keyframes replace the cached joiner copy.
func (h *rawHub) writeAU(au []byte, keyframe bool) {
	var framed bytes.Buffer
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(au)))
	framed.Write(lb[:])
	framed.Write(au)
	h.mu.Lock()
	defer h.mu.Unlock()
	if keyframe {
		h.lastKey = append(h.lastKey[:0], framed.Bytes()...)
	}
	for conn := range h.clients {
		conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(framed.Bytes()); err != nil {
			log.Printf("[mirror] raw stream client dropped: %v", conn.RemoteAddr())
			conn.Close()
			delete(h.clients, conn)
		}
	}
}

// mirrorPlayerPref selects the external video player used for real-time
// rendering: "auto" (mpv, then ffplay), "mpv", "ffplay", or "none".
// main() sets it from the -mirror-player flag; the zero value used by
// tests is "none", so tests never spawn a player.
var mirrorPlayerPref = "none"

// The video stream is served as MPEG-TS over a localhost TCP socket
// (see tsmux.go for why TS), and players connect to it by URL instead
// of being fed through a pipe. Anything that can open a tcp:// URL
// (mpv, ffplay, VLC, ...) can render the stream; MirrorLab also
// auto-launches mpv/ffplay with the URL when a session starts.
const mirrorStreamPort = 6020

var mirrorStreamURL = fmt.Sprintf("tcp://127.0.0.1:%d", mirrorStreamPort)

// On Android and macOS builds the hub also republishes over UDP
// (see udpSink), and the auto-launched player uses the UDP URL:
// TCP head-of-line stalls made local playback clog up, while TS
// over UDP in 1316-byte packets (7 TS packets - the pkt_size the
// ffmpeg/ffplay UDP transport expects) runs smooth and delay-free.
const mirrorUDPPort = 6021

var mirrorUDPURL = fmt.Sprintf("udp://127.0.0.1:%d?pkt_size=1316", mirrorUDPPort)

// udpStreamEnabled reports whether this build republishes the
// stream over UDP and hands players the UDP URL: Android and macOS
// do (user call, 2026-11-29). Windows keeps TCP - localhost UDP in
// the ffmpeg/ffplay stack was unusable there in the user's tests.
func udpStreamEnabled() bool {
	return runtime.GOOS == "android" || runtime.GOOS == "darwin"
}

// playerStreamURL is the URL handed to the auto-launched player.
func playerStreamURL() string {
	if udpStreamEnabled() {
		return mirrorUDPURL
	}
	return mirrorStreamURL
}

// udpSink re-sends the TS stream to a fixed loopback UDP port in
// datagrams of at most 1316 bytes (a whole number of TS packets).
// Send errors are ignored: UDP delivery is best-effort by design,
// and on loopback loss is not expected in practice.
type udpSink struct {
	conn *net.UDPConn
	tail []byte // sub-packet remainder carried between writes
}

func (u *udpSink) write(p []byte) {
	data := append(u.tail, p...)
	whole := len(data) / tsPacketSize * tsPacketSize
	for off := 0; off < whole; {
		n := 1316
		if whole-off < n {
			n = whole - off
		}
		u.conn.Write(data[off : off+n])
		off += n
	}
	u.tail = append(u.tail[:0], data[whole:]...)
}

// tsHub broadcasts the muxed TS stream to every connected client. It
// caches the most recent PAT/PMT packets and hands them to clients
// that join mid-stream, so a late player can demux from the next
// keyframe (whose PES carries the SPS/PPS).
type tsHub struct {
	mu        sync.Mutex
	clients   map[net.Conn]struct{}
	leftover  []byte
	cachedPAT []byte
	cachedPMT []byte
	joinHook  func() // called after a TCP client joins (may be nil)
	joinGen   int
	udp       *udpSink // Android/macOS builds only
}

// setJoinHook registers the current mirror session's callback for
// newly joined stream clients and returns its generation; the
// session clears it with clearJoinHook when it ends. The hook makes
// the session re-mux its latest keyframe: iPhone mirroring sends
// IDRs rarely (almost only at stream start), so a player that joins
// late otherwise sits on a black screen ("non-existing PPS 0
// referenced") until the next IDR happens to arrive. Re-muxing (not
// replaying recorded packets) keeps continuity counters and tables
// consistent - raw replay broke both mpv (green frames) and ffplay
// (no picture at all).
func (h *tsHub) setJoinHook(f func()) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.joinGen++
	h.joinHook = f
	return h.joinGen
}

func (h *tsHub) clearJoinHook(gen int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.joinGen == gen {
		h.joinHook = nil
	}
}

var streamHub = &tsHub{clients: map[net.Conn]struct{}{}}

func startMirrorStreamHub() {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mirrorStreamPort))
	if err != nil {
		log.Printf("[mirror] stream hub listen failed: %v", err)
		return
	}
	log.Printf("[mirror] video stream URL: %s", mirrorStreamURL)
	if udpStreamEnabled() {
		if uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: mirrorUDPPort}); err == nil {
			streamHub.udp = &udpSink{conn: uc}
			log.Printf("[mirror] video stream UDP: %s", mirrorUDPURL)
			// A UDP player has no join event, so re-send the cached
			// PAT/PMT once a second: a late binder can demux from
			// the next keyframe instead of waiting for the muxer's
			// periodic tables.
			go func() {
				for range time.Tick(time.Second) {
					streamHub.mu.Lock()
					if len(streamHub.cachedPAT) > 0 && streamHub.udp != nil {
						streamHub.udp.write(streamHub.cachedPAT)
						streamHub.udp.write(streamHub.cachedPMT)
					}
					streamHub.mu.Unlock()
				}
			}()
		} else {
			log.Printf("[mirror] UDP stream setup failed: %v", err)
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			streamHub.mu.Lock()
			streamHub.clients[conn] = struct{}{}
			n := len(streamHub.clients)
			if len(streamHub.cachedPAT) > 0 {
				conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
				conn.Write(streamHub.cachedPAT)
				conn.Write(streamHub.cachedPMT)
				conn.SetWriteDeadline(time.Time{})
			}
			hook := streamHub.joinHook
			streamHub.mu.Unlock()
			log.Printf("[mirror] stream client connected: %v (%d clients)", conn.RemoteAddr(), n)
			if hook != nil {
				hook()
			}
		}
	}()
}

// Write implements io.Writer for the TS muxer: it caches table packets
// and broadcasts the bytes to all connected stream clients. Slow or
// dead clients are dropped; the writer never fails.
func (h *tsHub) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Cache the latest PAT/PMT packets (muxer writes are packet-sized,
	// but reassemble defensively in case a chunk ever straddles one).
	data := append(h.leftover, p...)
	whole := len(data) / tsPacketSize * tsPacketSize
	for off := 0; off+tsPacketSize <= whole; off += tsPacketSize {
		pkt := data[off : off+tsPacketSize]
		if pkt[0] != 0x47 {
			continue
		}
		switch uint16(pkt[1]&0x1F)<<8 | uint16(pkt[2]) {
		case pidPAT:
			h.cachedPAT = append(h.cachedPAT[:0], pkt...)
		case pidPMT:
			h.cachedPMT = append(h.cachedPMT[:0], pkt...)
		}
	}
	h.leftover = append(h.leftover[:0], data[whole:]...)
	for conn := range h.clients {
		conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := conn.Write(p); err != nil {
			log.Printf("[mirror] stream client dropped: %v", conn.RemoteAddr())
			conn.Close()
			delete(h.clients, conn)
		}
	}
	if h.udp != nil {
		h.udp.write(p)
	}
	return len(p), nil
}

// mirrorPlayer owns the per-session TS muxer feeding the hub, and
// makes sure a player window is open while video flows.
type mirrorPlayer struct {
	mu         sync.Mutex
	muxer      *tsMuxer
	w, h       int
	sps, pps   []byte
	lastKey    []byte // AVCC bytes of the most recent keyframe
	lastKeyTS  uint64
}

func (p *mirrorPlayer) codecConfig(sps, pps []byte, w, h int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.muxer == nil {
		p.muxer = newTSMuxer(streamHub)
	}
	// A mid-session config change (e.g. the iPhone's Camera app
	// switches the stream's resolution) leaves a running player
	// decoding with stale parameters: ffplay dies or paints green.
	// Restart it so it re-reads the new SPS/PPS from the start.
	changed := p.sps != nil && (!bytes.Equal(p.sps, sps) || !bytes.Equal(p.pps, pps) || p.w != w || p.h != h)
	p.sps = append(p.sps[:0], sps...)
	p.pps = append(p.pps[:0], pps...)
	p.w, p.h = w, h
	p.muxer.setConfig(sps, pps)
	if changed {
		if integratedPlayerPath() != "" {
			restartIntegratedPlayer()
		} else {
			restartMirrorPlayer(w, h)
		}
	} else {
		ensureMirrorPlayer(w, h)
	}
}

func (p *mirrorPlayer) frame(avcc []byte, keyframe bool, ts uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.muxer == nil {
		return
	}
	if keyframe {
		p.lastKey = append(p.lastKey[:0], avcc...)
		p.lastKeyTS = ts
	}
	p.muxer.frame(avcc, keyframe, ts)
	if rawHubEnabled() {
		var au bytes.Buffer
		if keyframe {
			au.Write([]byte{0, 0, 0, 1})
			au.Write(p.sps)
			au.Write([]byte{0, 0, 0, 1})
			au.Write(p.pps)
		}
		writeAnnexB(&au, avcc)
		streamRawHub.writeAU(au.Bytes(), keyframe)
	}
	if keyframe {
		ensureMirrorPlayer(p.w, p.h)
	} else if integratedPlayerPath() != "" && time.Since(lastIntegratedRetry) > 5*time.Second {
		// The integrated player may have exited during a long video
		// pause (screen off / static screen); bring it back when
		// frames resume, keyframe or not.
		lastIntegratedRetry = time.Now()
		ensureIntegratedPlayer()
	}
}

// reemitKeyframe re-muxes the session's most recent keyframe into
// the hub so a player that just joined can start decoding at once.
// Broadcast to every client; an already-connected decoder simply
// re-syncs on the duplicate IDR.
func (p *mirrorPlayer) reemitKeyframe() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.muxer == nil || p.lastKey == nil {
		return
	}
	log.Printf("[mirror] re-emitting keyframe for a newly joined player")
	p.muxer.frame(append([]byte(nil), p.lastKey...), true, p.lastKeyTS)
}

func (p *mirrorPlayer) close() {}

// The auto-launched player process, tracked so a second session does
// not spawn a second window while one is still open.
var (
	playerMu    sync.Mutex
	playerAlive bool
	playerTried bool
	playerCmd   *exec.Cmd
)

// The integrated player (MirrorLab-Player.exe on Windows,
// MirrorLab-Player on macOS) decodes the raw stream itself
// (Media Foundation / VideoToolbox) and plays the ELD audio
// in-process. When it sits next to the receiver it replaces both
// the external video player and the audio-only companion.
var (
	integratedMu    sync.Mutex
	integratedAlive bool
	integratedCmd   *exec.Cmd
)

var lastIntegratedRetry time.Time

func integratedPlayerPath() string {
	var name string
	switch runtime.GOOS {
	case "windows":
		name = "MirrorLab-Player.exe"
	case "darwin":
		name = "MirrorLab-Player"
	default:
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	path := filepath.Join(filepath.Dir(exe), name)
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

func ensureIntegratedPlayer() {
	path := integratedPlayerPath()
	if path == "" {
		return
	}
	integratedMu.Lock()
	defer integratedMu.Unlock()
	if integratedAlive {
		return
	}
	cmd := exec.Command(path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("[mirror] integrated player start failed: %v", err)
		return
	}
	integratedAlive = true
	integratedCmd = cmd
	log.Printf("[mirror] integrated player started: %s", path)
	go func() {
		cmd.Wait()
		integratedMu.Lock()
		if integratedCmd == cmd {
			integratedAlive = false
			integratedCmd = nil
		}
		integratedMu.Unlock()
	}()
}

func restartIntegratedPlayer() {
	integratedMu.Lock()
	cmd := integratedCmd
	alive := integratedAlive
	integratedAlive = false
	integratedCmd = nil
	integratedMu.Unlock()
	if alive && cmd != nil && cmd.Process != nil {
		log.Printf("[mirror] codec config changed - restarting integrated player")
		cmd.Process.Kill()
	}
	ensureIntegratedPlayer()
}

// ensureMirrorPlayer launches mpv/ffplay with the stream URL if no
// launched player is currently running.
func ensureMirrorPlayer(w, h int) {
	if mirrorPlayerPref == "none" {
		return
	}
	if integratedPlayerPath() != "" {
		ensureIntegratedPlayer()
		return
	}
	playerMu.Lock()
	defer playerMu.Unlock()
	if playerAlive {
		return
	}
	path, args := resolveMirrorPlayer(w, h)
	if path == "" {
		if !playerTried {
			playerTried = true
			log.Printf("[mirror] no video player found (pref=%q). Open %s in any player, or install mpv/ffplay.", mirrorPlayerPref, playerStreamURL())
		}
		return
	}
	cmd := exec.Command(path, args...)
	cmd.Env = mirrorPlayerEnv(path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("[mirror] video player start failed: %v", err)
		return
	}
	playerAlive = true
	playerCmd = cmd
	log.Printf("[mirror] video player started: %s %s", path, playerStreamURL())
	if udpStreamEnabled() {
		// The UDP feed has no join event (unlike the TCP hub), so a
		// player launched just now may have missed the session's
		// only keyframe while it was still binding its socket -
		// and a static sender screen may not produce another IDR
		// for a long time, leaving the player black. Re-send the
		// cached keyframe a couple of times once the player has
		// had a moment to settle.
		go func() {
			for _, delay := range []time.Duration{400 * time.Millisecond, 1600 * time.Millisecond} {
				time.Sleep(delay)
				if p := activeMirror.Load(); p != nil {
					log.Printf("[mirror] re-emitting keyframe for the video player (UDP join assist)")
					p.reemitKeyframe()
				}
			}
		}()
	}
	go func() {
		err := cmd.Wait()
		log.Printf("[mirror] video player exited: %v", err)
		playerMu.Lock()
		if playerCmd == cmd {
			playerAlive = false
			playerCmd = nil
		}
		playerMu.Unlock()
	}()
}

// restartMirrorPlayer kills the currently launched player (if any)
// and starts a fresh one. Used when the stream's codec config
// changes mid-session: the new player joins the hub, receives the
// cached keyframe, and decodes with the new parameters.
func restartMirrorPlayer(w, h int) {
	if mirrorPlayerPref == "none" {
		return
	}
	playerMu.Lock()
	cmd := playerCmd
	alive := playerAlive
	playerAlive = false
	playerCmd = nil
	playerMu.Unlock()
	if alive && cmd != nil && cmd.Process != nil {
		log.Printf("[mirror] codec config changed - restarting video player")
		cmd.Process.Kill()
	}
	ensureMirrorPlayer(w, h)
}

// The Windows audio companion (MirrorLab-Audio.exe, FDK-AAC based)
// plays the mirroring audio the receiver forwards to UDP 6022.
// ffmpeg-based players cannot decode AAC-ELD (their ER decoder never
// sets the sample rate, so every frame is discarded), so on Windows
// the audio goes to this dedicated player instead of into the TS.
// The companion exits by itself after 10 s without datagrams.
var (
	audioPlayerMu    sync.Mutex
	audioPlayerAlive bool
	audioPlayerTried bool
)

func ensureAudioPlayer() {
	// The companion exists for Windows (FDK-AAC + winmm) and macOS
	// (CoreAudio). Other platforms have no companion.
	var name string
	switch runtime.GOOS {
	case "windows":
		if integratedPlayerPath() != "" {
			return // the integrated player owns the audio feed
		}
		name = "MirrorLab-Audio.exe"
	case "darwin":
		if integratedPlayerPath() != "" {
			return // the integrated player owns the audio feed
		}
		name = "MirrorLab-Audio"
	default:
		return
	}
	audioPlayerMu.Lock()
	defer audioPlayerMu.Unlock()
	if audioPlayerAlive {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(exe), name)
	if _, err := os.Stat(path); err != nil {
		if !audioPlayerTried {
			audioPlayerTried = true
			log.Printf("[audio] %s not found next to the receiver - mirroring audio stays silent (video is unaffected)", name)
		}
		return
	}
	cmd := exec.Command(path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("[audio] audio player start failed: %v", err)
		return
	}
	audioPlayerAlive = true
	log.Printf("[audio] audio player started: %s", path)
	go func() {
		cmd.Wait()
		audioPlayerMu.Lock()
		audioPlayerAlive = false
		audioPlayerMu.Unlock()
	}()
}

// mirrorPlayerEnv prepares the environment for the player process. On
// Android (Termux) two adjustments matter: ffplay's SDL dies during
// init when no PulseAudio server is reachable, and the mirrored TS has
// no audio track anyway, so a dummy SDL audio driver is set; and when
// DISPLAY is unset, the newest Termux:X11 socket is used so a plain
// launch still finds the X server.
func mirrorPlayerEnv(playerPath string) []string {
	env := os.Environ()
	if runtime.GOOS != "android" {
		return env
	}
	get := func(k string) string {
		for _, e := range env {
			if strings.HasPrefix(e, k+"=") {
				return strings.TrimPrefix(e, k+"=")
			}
		}
		return ""
	}
	if filepath.Base(playerPath) == "ffplay" && get("SDL_AUDIODRIVER") == "" {
		env = append(env, "SDL_AUDIODRIVER=dummy")
		log.Printf("[mirror] player env: SDL_AUDIODRIVER=dummy (no PulseAudio needed for video-only TS)")
	}
	if get("DISPLAY") == "" {
		if d := detectTermuxDisplay(); d != "" {
			env = append(env, "DISPLAY="+d)
			log.Printf("[mirror] player env: DISPLAY=%s (auto-detected Termux:X11 socket)", d)
		}
	}
	return env
}

// detectTermuxDisplay returns the display (":N") of the most recently
// created Termux:X11 socket, or "" when none exists.
func detectTermuxDisplay() string {
	prefix := os.Getenv("PREFIX")
	if prefix == "" {
		prefix = "/data/data/com.termux/files/usr"
	}
	dir := filepath.Join(prefix, "tmp", ".X11-unix")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	best := ""
	var bestTime time.Time
	for _, e := range entries {
		var n int
		if _, err := fmt.Sscanf(e.Name(), "X%d", &n); err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) {
			best = fmt.Sprintf(":%d", n)
			bestTime = info.ModTime()
		}
	}
	return best
}

// fitPlayerSize scales the video size down to fit a 1000x750 box,
// keeping the aspect ratio and even dimensions. Small streams keep
// their native size.
func fitPlayerSize(w, h int) (int, int) {
	if w <= 0 || h <= 0 {
		return 0, 0
	}
	scale := 1.0
	if s := 1000.0 / float64(w); s < scale {
		scale = s
	}
	if s := 750.0 / float64(h); s < scale {
		scale = s
	}
	return int(float64(w)*scale) / 2 * 2, int(float64(h)*scale) / 2 * 2
}

func resolveMirrorPlayer(w, h int) (string, []string) {
	pw, ph := fitPlayerSize(w, h)
	mpvArgs := []string{
		"--no-cache", "--no-demuxer-thread",
		"--demuxer-lavf-probesize=32768", "--demuxer-lavf-analyzeduration=0",
		"--vd-lavc-threads=1",
		"--title=MirrorLab",
	}
	if pw > 0 {
		mpvArgs = append(mpvArgs, fmt.Sprintf("--geometry=%dx%d", pw, ph))
	}
	mpvArgs = append(mpvArgs, playerStreamURL())
	ffplayArgs := []string{
		"-fflags", "nobuffer", "-flags", "low_delay",
		"-probesize", "32", "-analyzeduration", "0",
		"-window_title", "MirrorLab",
	}
	if pw > 0 {
		ffplayArgs = append(ffplayArgs, "-x", fmt.Sprint(pw), "-y", fmt.Sprint(ph))
	}
	ffplayArgs = append(ffplayArgs, playerStreamURL())
	try := func(name string) (string, []string, bool) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", nil, false
		}
		if name == "mpv" {
			return path, mpvArgs, true
		}
		return path, ffplayArgs, true
	}
	switch mirrorPlayerPref {
	case "mpv":
		if p, a, ok := try("mpv"); ok {
			return p, a
		}
	case "ffplay":
		if p, a, ok := try("ffplay"); ok {
			return p, a
		}
	case "auto":
		if runtime.GOOS == "android" {
			// Termux's mpv is built without any X11/Wayland video
			// output, so ffplay is the only player that can render
			// into Termux:X11 there.
			if p, a, ok := try("ffplay"); ok {
				return p, a
			}
		}
		if p, a, ok := try("mpv"); ok {
			return p, a
		}
		if p, a, ok := try("ffplay"); ok {
			return p, a
		}
	}
	return "", nil
}

// pickMirrorStream chooses the key material for a new mirroring
// connection by test-decrypting its first encrypted payload with
// each candidate config (the accept-time one, the latest armed
// one, and the previous session's) and keeping the one whose
// plaintext parses as NAL units. A CTR stream at offset 0 makes
// this test exact. When nothing parses, a fresh stream for the
// accept-time config is returned and the caller logs the usual
// warning.
func pickMirrorStream(acceptCfg *mirrorConfig, firstPayload []byte) (cipher.Stream, *mirrorConfig) {
	parses := func(c *mirrorConfig) bool {
		if c == nil {
			return false
		}
		block, err := aes.NewCipher(c.key)
		if err != nil {
			return false
		}
		probe := make([]byte, len(firstPayload))
		cipher.NewCTR(block, c.iv).XORKeyStream(probe, firstPayload)
		desc, _ := walkNALs(probe)
		return desc != ""
	}
	seen := map[*mirrorConfig]bool{}
	for _, cand := range []*mirrorConfig{mirrorCfg.Load(), acceptCfg, mirrorCfgPrev.Load()} {
		if cand == nil || seen[cand] {
			continue
		}
		seen[cand] = true
		if parses(cand) {
			block, err := aes.NewCipher(cand.key)
			if err != nil {
				return nil, cand
			}
			// A fresh stream at offset 0: the probe above consumed
			// its own throwaway stream.
			return cipher.NewCTR(block, cand.iv), cand
		}
	}
	block, err := aes.NewCipher(acceptCfg.key)
	if err != nil {
		return nil, acceptCfg
	}
	return cipher.NewCTR(block, acceptCfg.iv), acceptCfg
}

// runMirrorConn serves one mirroring TCP connection: it reads framed
// packets, decrypts the video payloads, logs what it finds, and dumps the
// NAL units to mirror_dump.h264 next to the executable.
func runMirrorConn(conn net.Conn, cfg *mirrorConfig) {
	defer conn.Close()
	remote := conn.RemoteAddr()
	// The dump is a verification aid only: if it cannot be created
	// (e.g. the Android app sandbox, where the executable's directory
	// is read-only), the session must still run without it. The data
	// dir (the app passes its files dir) is tried first, then the
	// executable's directory.
	// The dump is a debugging aid and stays OFF unless explicitly
	// requested with MIRRORLAB_DUMP=1: it grows with the session and
	// the user does not want stray video files appearing.
	dumpWanted := os.Getenv("MIRRORLAB_DUMP") != ""
	var dumpFile *os.File
	dumpPath := "(disabled)"
	var dumpDirs []string
	if dumpWanted && *dataDir != "" {
		dumpDirs = append(dumpDirs, *dataDir)
	}
	if dumpWanted {
		if exe, err := os.Executable(); err == nil {
			dumpDirs = append(dumpDirs, filepath.Dir(exe))
		}
	}
	for _, dir := range dumpDirs {
		f, err := os.Create(filepath.Join(dir, "mirror_dump.h264"))
		if err == nil {
			dumpFile = f
			dumpPath = filepath.Join(dir, "mirror_dump.h264")
			break
		}
	}
	var dump io.Writer
	if dumpFile != nil {
		defer dumpFile.Close()
		dump = dumpFile
	} else {
		if dumpWanted {
			log.Printf("[mirror] dump create failed in all locations (continuing without dump)")
			dumpPath = "(none)"
		}
		dump = io.Discard
	}
	player := &mirrorPlayer{}
	activeMirror.Store(player)
	defer activeMirror.CompareAndSwap(player, nil)
	defer player.close()
	joinGen := streamHub.setJoinHook(player.reemitKeyframe)
	defer streamHub.clearJoinHook(joinGen)

	// The decrypt stream is created lazily on the first encrypted
	// payload so its key material can be chosen by testing which
	// candidate config actually decrypts (see pickMirrorStream).
	var stream cipher.Stream

	log.Printf("[mirror] stream from %v (connID=%d), dump: %s", remote, cfg.connID, dumpPath)
	header := make([]byte, 128)
	var pkts, frames int64
	var firstTS, lastTS uint64
	var firstFrameTS uint64
	for {
		// A sender that vanished without closing (Wi-Fi drop) must
		// not wedge the accept loop on this connection forever:
		// live senders emit frames or heartbeats continuously.
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(conn, header); err != nil {
			break
		}
		payloadSize := binary.LittleEndian.Uint32(header[0:4])
		if payloadSize > 1<<24 {
			log.Printf("[mirror] implausible payload size %d - desync, closing", payloadSize)
			break
		}
		typ, sub := header[4], header[5]
		ts := binary.LittleEndian.Uint64(header[8:16])
		payload := make([]byte, payloadSize)
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(conn, payload); err != nil {
			log.Printf("[mirror] payload read failed: %v", err)
			break
		}
		pkts++
		if firstTS == 0 {
			firstTS = ts
		}
		lastTS = ts
		switch typ {
		case 0x01: // unencrypted codec configuration (avcC) or raw SPS/PPS
			w := math.Float32frombits(binary.LittleEndian.Uint32(header[16:20]))
			h := math.Float32frombits(binary.LittleEndian.Uint32(header[20:24]))
			if sps, pps, ok := parseAVCC(payload); ok {
				log.Printf("[mirror] codec packet #%d ts=%d avcC: SPS %d bytes, PPS %d bytes, size %.0fx%.0f", pkts, ts, len(sps), len(pps), w, h)
				dump.Write([]byte{0, 0, 0, 1})
				dump.Write(sps)
				dump.Write([]byte{0, 0, 0, 1})
				dump.Write(pps)
				player.codecConfig(sps, pps, int(w), int(h))
			} else {
				desc, clean := walkNALs(payload)
				log.Printf("[mirror] SPS/PPS packet #%d ts=%d (%d bytes, clean=%v): %s", pkts, ts, payloadSize, clean, desc)
				writeAnnexB(dump, payload)
				var sps, pps []byte
				for _, nal := range splitNALs(payload) {
					switch nal[0] & 0x1F {
					case 7:
						sps = nal
					case 8:
						pps = nal
					}
				}
				if sps != nil && pps != nil {
					player.codecConfig(sps, pps, int(w), int(h))
				}
			}
		case 0x00: // encrypted video frame
			if stream == nil {
				var used *mirrorConfig
				stream, used = pickMirrorStream(cfg, payload)
				if stream == nil {
					log.Printf("[mirror] cipher failed for connID=%d", cfg.connID)
					return
				}
				if used != cfg {
					log.Printf("[mirror] connection decrypts with another session's key (connID=%d, armed connID=%d) - sender resumed an older stream", used.connID, cfg.connID)
				}
			}
			plain := make([]byte, len(payload))
			stream.XORKeyStream(plain, payload)
			frames++
			if frames == 1 {
				firstFrameTS = ts
			}
			desc, ok := walkNALs(plain)
			if frames <= 5 || frames%300 == 0 {
				fpsNote := ""
				if frames > 1 && ts > firstFrameTS {
					fps := float64(frames-1) * 4294967296.0 / float64(ts-firstFrameTS)
					fpsNote = fmt.Sprintf(", avg %.1f fps", fps)
				}
				log.Printf("[mirror] frame #%d sub=%d ts=%d (%d bytes, clean=%v)%s: %s", frames, sub, ts, payloadSize, ok, fpsNote, desc)
			}
			if !ok && frames <= 5 {
				log.Printf("[mirror] WARNING: decrypted payload does not parse as NALs (key or framing mismatch?)")
			}
			writeAnnexB(dump, plain)
			player.frame(plain, sub == 0x10, ts)
		case 0x05: // streaming report, unencrypted, no payload semantics here
			if pkts%120 == 1 {
				log.Printf("[mirror] streaming report (%d bytes)", payloadSize)
			}
		case 0x02: // old-protocol heartbeat, no payload
		default:
			log.Printf("[mirror] unknown packet type %02x %02x (%d bytes)", typ, sub, payloadSize)
		}
	}
	var dumpSize int64
	if dumpFile != nil {
		if st, err := dumpFile.Stat(); err == nil {
			dumpSize = st.Size()
		}
	}
	log.Printf("[mirror] stream from %v ended: %d packets, %d frames, ts %d..%d, dump %d bytes",
		remote, pkts, frames, firstTS, lastTS, dumpSize)
}
