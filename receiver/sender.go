package main

// gosend: AirPlay sender prototype, invoked as "GoAirPlay send ...".
// S2: the full RTSP handshake against a GoAirPlay receiver —
// /info, pair-setup, pair-verify (both steps, signatures checked),
// fp-setup (FairPlay via playfair_send.go), SETUP 1+2, RECORD.
// S3: with -play, a test melody is streamed as uncompressed ALAC
// frames (alac_encode.go) over RTP after RECORD.
//
// The transcript mirrors exactly what the receiver in main.go /
// setup.go / fairplay.go expects; the receiver's own log lines are the
// other half of the verification.

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"howett.net/plist"
)

type senderClient struct {
	conn   net.Conn
	r      *bufio.Reader
	cseq   int
	target string // host:port of the receiver

	edPub  ed25519.PublicKey
	edPriv ed25519.PrivateKey

	serverName  string
	serverEdPub []byte

	ecdhPriv      *ecdh.PrivateKey
	ecdhSecret    []byte
	serverEcdhPub []byte

	mode   int
	keymsg []byte
	aesKey []byte
	aesIV  []byte

	serverTimingPort int
	dataPort         int
	controlPort      int

	host        string
	rtspURL     string
	timingConn  *net.UDPConn
	controlConn *net.UDPConn

	seq0  uint16
	ts0   uint32
	ssrc  uint32
	curTS atomic.Uint32

	mu     sync.Mutex
	recent map[uint16][]byte
	order  []uint16
}

func (c *senderClient) request(method, uri, contentType string, body []byte) (string, map[string]string, []byte, error) {
	_ = c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.conn.SetDeadline(time.Time{})
	c.cseq++
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s RTSP/1.0\r\n", method, uri)
	fmt.Fprintf(&b, "CSeq: %d\r\n", c.cseq)
	b.WriteString("User-Agent: GoAirPlay-Sender/0.1\r\n")
	if contentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	if body != nil {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	if _, err := c.conn.Write([]byte(b.String())); err != nil {
		return "", nil, nil, err
	}
	if body != nil {
		if _, err := c.conn.Write(body); err != nil {
			return "", nil, nil, err
		}
	}

	statusLine, err := c.r.ReadString('\n')
	if err != nil {
		return "", nil, nil, err
	}
	statusLine = strings.TrimSpace(statusLine)
	headers := map[string]string{}
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return "", nil, nil, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	var respBody []byte
	if cl, ok := headers["Content-Length"]; ok {
		if n, err := strconv.Atoi(cl); err == nil && n > 0 {
			respBody = make([]byte, n)
			if _, err := io.ReadFull(c.r, respBody); err != nil {
				return "", nil, nil, err
			}
		}
	}
	return statusLine, headers, respBody, nil
}

func (c *senderClient) step(format string, args ...interface{}) {
	log.Printf("[send] "+format, args...)
}

func runSender(args []string) {
	log.SetFlags(log.Ltime)
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	addr := fs.String("addr", "", "receiver host:port (e.g. 192.168.0.28:7000)")
	mode := fs.Int("mode", 0, "FairPlay mode 0..3")
	hold := fs.Duration("hold", 3*time.Second, "hold the session after RECORD")
	play := fs.Bool("play", false, "stream a test melody after RECORD (S3)")
	file := fs.String("file", "", "stream this WAV file (PCM 44100Hz stereo 16bit) after RECORD (S4)")
	metaFile := fs.String("meta", "", "JSON sidecar with title/artist/album/genre, sent as DMAP metadata")
	artFile := fs.String("art", "", "cover art image (png/jpeg), sent as artwork SET_PARAMETER")
	_ = fs.Parse(args)
	if *addr == "" {
		log.Fatalf("[send] -addr is required")
	}
	if *mode < 0 || *mode > 3 {
		log.Fatalf("[send] -mode must be 0..3")
	}

	c := &senderClient{target: *addr, mode: *mode, recent: map[uint16][]byte{}}
	if host, _, err := net.SplitHostPort(*addr); err == nil {
		c.host = host
	}
	var err error
	c.edPub, c.edPriv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("[send] ed25519: %v", err)
	}

	conn, err := net.DialTimeout("tcp", *addr, 10*time.Second)
	if err != nil {
		log.Fatalf("[send] dial %s: %v", *addr, err)
	}
	c.conn = conn
	defer conn.Close()
	c.r = bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c.step("connected to %s", *addr)

	// ---- OPTIONS ----
	status, hdrs, _, err := c.request("OPTIONS", "*", "", nil)
	if err != nil {
		log.Fatalf("[send] OPTIONS: %v", err)
	}
	c.step("OPTIONS -> %s (Public: %s)", status, hdrs["Public"])

	// ---- GET /info ----
	status, _, body, err := c.request("GET", "/info", "", nil)
	if err != nil {
		log.Fatalf("[send] GET /info: %v", err)
	}
	var info map[string]interface{}
	if _, err := plist.Unmarshal(body, &info); err != nil {
		log.Fatalf("[send] /info parse: %v", err)
	}
	c.serverName, _ = info["name"].(string)
	c.serverEdPub, _ = info["pk"].([]byte)
	c.step("GET /info -> %s: name=%q deviceID=%v pk=%d bytes", status, c.serverName, info["deviceID"], len(c.serverEdPub))
	if len(c.serverEdPub) != 32 {
		log.Fatalf("[send] /info pk missing")
	}

	// ---- pair-setup ----
	status, _, body, err = c.request("POST", "/pair-setup", "application/octet-stream", []byte(c.edPub))
	if err != nil {
		log.Fatalf("[send] pair-setup: %v", err)
	}
	if len(body) != 32 {
		log.Fatalf("[send] pair-setup: response %d bytes, want 32", len(body))
	}
	c.step("pair-setup -> %s: server Ed25519 pk received (matches /info pk: %v)",
		status, string(body) == string(c.serverEdPub))
	c.serverEdPub = body

	// ---- pair-verify step 1 ----
	ecdhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("[send] x25519: %v", err)
	}
	c.ecdhPriv = ecdhPriv
	myEcdhPub := ecdhPriv.PublicKey().Bytes()
	step1 := append([]byte{1, 0, 0, 0}, myEcdhPub...)
	step1 = append(step1, c.edPub...)
	status, _, body, err = c.request("POST", "/pair-verify", "application/octet-stream", step1)
	if err != nil {
		log.Fatalf("[send] pair-verify step1: %v", err)
	}
	if len(body) != 96 {
		log.Fatalf("[send] pair-verify step1: response %d bytes, want 96", len(body))
	}
	c.serverEcdhPub = append([]byte(nil), body[:32]...)
	encSig := body[32:96]
	serverPub, err := ecdh.X25519().NewPublicKey(c.serverEcdhPub)
	if err != nil {
		log.Fatalf("[send] server ecdh pk: %v", err)
	}
	c.ecdhSecret, err = ecdhPriv.ECDH(serverPub)
	if err != nil {
		log.Fatalf("[send] ecdh: %v", err)
	}
	sig := aesCTR(c.ecdhSecret, encSig)
	msg := append(append([]byte{}, c.serverEcdhPub...), myEcdhPub...)
	if !ed25519.Verify(ed25519.PublicKey(c.serverEdPub), msg, sig) {
		log.Fatalf("[send] pair-verify step1: server signature INVALID")
	}
	c.step("pair-verify step1 -> %s: server signature verified, ECDH secret shared", status)

	// ---- pair-verify step 2 ----
	mySig := ed25519.Sign(c.edPriv, append(append([]byte{}, myEcdhPub...), c.serverEcdhPub...))
	key, iv := derivePairVerifyKeyIV(c.ecdhSecret)
	aesBlock, _ := aes.NewCipher(key)
	ctr := cipher.NewCTR(aesBlock, iv)
	burn := make([]byte, 64)
	ctr.XORKeyStream(burn, burn) // the receiver advances one block first
	encMySig := make([]byte, 64)
	ctr.XORKeyStream(encMySig, mySig)
	step2 := append([]byte{0, 0, 0, 0}, encMySig...)
	status, _, body, err = c.request("POST", "/pair-verify", "application/octet-stream", step2)
	if err != nil {
		log.Fatalf("[send] pair-verify step2: %v", err)
	}
	if !strings.Contains(status, "200") {
		log.Fatalf("[send] pair-verify step2 rejected: %s", status)
	}
	c.step("pair-verify step2 -> %s: receiver accepted our signature", status)

	// ---- fp-setup phase 1 ----
	fp1 := make([]byte, 16)
	fp1[4] = 0x03
	fp1[14] = byte(c.mode)
	status, _, body, err = c.request("POST", "/fp-setup", "application/octet-stream", fp1)
	if err != nil {
		log.Fatalf("[send] fp-setup phase1: %v", err)
	}
	c.step("fp-setup phase1 -> %s: canned reply %d bytes (mode %d)", status, len(body), c.mode)

	// ---- fp-setup phase 2 ----
	plain := make([]byte, 128)
	if _, err := rand.Read(plain); err != nil {
		log.Fatalf("[send] rand: %v", err)
	}
	c.keymsg = buildKeymsg(plain, c.mode)
	status, _, body, err = c.request("POST", "/fp-setup", "application/octet-stream", c.keymsg)
	if err != nil {
		log.Fatalf("[send] fp-setup phase2: %v", err)
	}
	echoOK := len(body) == 32 && string(body[12:]) == string(c.keymsg[144:164])
	c.step("fp-setup phase2 -> %s: reply %d bytes, keymsg trailer echo ok: %v", status, len(body), echoOK)

	// ---- SETUP 1 ----
	pfKey := make([]byte, 16)
	if _, err := rand.Read(pfKey); err != nil {
		log.Fatalf("[send] rand: %v", err)
	}
	h := sha512.Sum512(append(append([]byte{}, pfKey...), c.ecdhSecret...))
	c.aesKey = append([]byte(nil), h[:16]...)
	c.aesIV = make([]byte, 16)
	if _, err := rand.Read(c.aesIV); err != nil {
		log.Fatalf("[send] rand: %v", err)
	}
	ekey := playfairEncrypt(c.keymsg, pfKey)

	// Bind our timing socket so the timingPort we announce is real.
	timingConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		log.Fatalf("[send] timing socket: %v", err)
	}
	defer timingConn.Close()
	c.timingConn = timingConn
	myTimingPort := timingConn.LocalAddr().(*net.UDPAddr).Port

	setup1 := map[string]interface{}{
		"ekey":       ekey,
		"eiv":        c.aesIV,
		"timingPort": uint64(myTimingPort),
	}
	body1, _ := plist.Marshal(setup1, plist.BinaryFormat)
	rtspURL := "rtsp://" + *addr + "/stream"
	c.rtspURL = rtspURL
	status, _, body, err = c.request("SETUP", rtspURL, "application/x-apple-binary-plist", body1)
	if err != nil {
		log.Fatalf("[send] SETUP 1: %v", err)
	}
	var resp1 map[string]interface{}
	if _, err := plist.Unmarshal(body, &resp1); err != nil {
		log.Fatalf("[send] SETUP 1 response parse: %v", err)
	}
	if tp, ok := resp1["timingPort"].(uint64); ok {
		c.serverTimingPort = int(tp)
	}
	c.step("SETUP 1 -> %s: server timingPort=%d eventPort=%v", status, c.serverTimingPort, resp1["eventPort"])
	c.step("stream key fingerprint: aesKey[0:8]=%s", hex.EncodeToString(c.aesKey[:8]))

	// ---- SETUP 2 ----
	setup2 := map[string]interface{}{
		"streams": []interface{}{
			map[string]interface{}{
				"type": uint64(96),
				"ct":   uint64(2),
				"spf":  uint64(352),
			},
		},
	}
	body2, _ := plist.Marshal(setup2, plist.BinaryFormat)
	status, _, body, err = c.request("SETUP", rtspURL, "application/x-apple-binary-plist", body2)
	if err != nil {
		log.Fatalf("[send] SETUP 2: %v", err)
	}
	var resp2 map[string]interface{}
	if _, err := plist.Unmarshal(body, &resp2); err != nil {
		log.Fatalf("[send] SETUP 2 response parse: %v", err)
	}
	if streams, ok := resp2["streams"].([]interface{}); ok && len(streams) > 0 {
		if sm, ok := streams[0].(map[string]interface{}); ok {
			if dp, ok := sm["dataPort"].(uint64); ok {
				c.dataPort = int(dp)
			}
			if cp, ok := sm["controlPort"].(uint64); ok {
				c.controlPort = int(cp)
			}
		}
	}
	c.step("SETUP 2 -> %s: dataPort=%d controlPort=%d", status, c.dataPort, c.controlPort)
	if c.dataPort == 0 {
		log.Fatalf("[send] SETUP 2: no dataPort in response")
	}

	// ---- volume (SET_PARAMETER) ----
	status, _, _, err = c.request("SET_PARAMETER", rtspURL, "text/parameters", []byte("volume: -9.0\r\n"))
	if err != nil {
		log.Fatalf("[send] SET_PARAMETER volume: %v", err)
	}
	c.step("SET_PARAMETER volume -9.0 dB -> %s", status)

	// ---- RECORD ----
	status, _, _, err = c.request("RECORD", rtspURL, "", nil)
	if err != nil {
		log.Fatalf("[send] RECORD: %v", err)
	}
	c.step("RECORD -> %s: session established with %q", status, c.serverName)

	// ---- S3/S4: stream audio ----
	var pcm []int16
	switch {
	case *file != "":
		var err error
		pcm, err = readWAV(*file)
		if err != nil {
			log.Fatalf("[send] %v", err)
		}
		c.step("loaded %s: %.1f s of audio", *file, float64(len(pcm)/2)/44100.0)
	case *play:
		pcm = testMelodyPCM()
	}
	if pcm != nil {
		c.initStreamParams()
		total := uint32(len(pcm) / 2)
		prog := fmt.Sprintf("progress: %d/%d/%d\r\n", c.ts0, c.ts0, c.ts0+total)
		status, _, _, err := c.request("SET_PARAMETER", rtspURL, "text/parameters", []byte(prog))
		if err != nil {
			log.Fatalf("[send] SET_PARAMETER progress: %v", err)
		}
		c.step("SET_PARAMETER %s -> %s", strings.TrimSpace(prog), status)

		if *metaFile != "" {
			m, err := loadMeta(*metaFile)
			if err != nil {
				log.Fatalf("[send] meta: %v", err)
			}
			status, _, _, err := c.request("SET_PARAMETER", rtspURL, "application/x-dmap-tagged", m.dmapBody())
			if err != nil {
				log.Fatalf("[send] SET_PARAMETER metadata: %v", err)
			}
			c.step("SET_PARAMETER metadata (title=%q artist=%q album=%q) -> %s", m.Title, m.Artist, m.Album, status)
		}
		if *artFile != "" {
			art, err := os.ReadFile(*artFile)
			if err != nil {
				log.Fatalf("[send] art: %v", err)
			}
			ct := "image/jpeg"
			if strings.EqualFold(filepath.Ext(*artFile), ".png") {
				ct = "image/png"
			}
			status, _, _, err := c.request("SET_PARAMETER", rtspURL, ct, art)
			if err != nil {
				log.Fatalf("[send] SET_PARAMETER artwork: %v", err)
			}
			c.step("SET_PARAMETER artwork (%s, %d bytes) -> %s", ct, len(art), status)
		}

		if err := c.streamPCM(c.host, pcm); err != nil {
			log.Fatalf("[send] stream: %v", err)
		}
		time.Sleep(700 * time.Millisecond) // let the receiver drain
	}

	// ---- hold, then TEARDOWN ----
	time.Sleep(*hold)
	status, _, _, _ = c.request("TEARDOWN", rtspURL, "", nil)
	c.step("TEARDOWN -> %s: done", status)
}

// testMelodyPCM builds the S3 test signal: 0.3 s of silence, then
// A4 - C#5 - E5 - A5 sine notes of 1.1 s each with short fades
// (about 4.7 s total, ~590 RTP packets at 352 samples per packet).
func testMelodyPCM() []int16 {
	const sr = 44100
	pcm := make([]int16, 0, 5*sr*2)
	pcm = append(pcm, make([]int16, int(0.3*sr)*2)...)
	for _, f := range []float64{440, 554.37, 659.26, 880} {
		n := int(1.1 * sr)
		fade := int(0.03 * sr)
		for i := 0; i < n; i++ {
			env := 1.0
			if i < fade {
				env = float64(i) / float64(fade)
			}
			if i > n-fade {
				env = float64(n-i) / float64(fade)
			}
			v := int16(11000 * env * math.Sin(2*math.Pi*f*float64(i)/sr))
			pcm = append(pcm, v, v)
		}
	}
	return pcm
}

// initStreamParams picks the RTP sequence number, base timestamp and
// SSRC for the stream (called before the progress SET_PARAMETER, whose
// body carries the timestamp range).
func (c *senderClient) initStreamParams() {
	seed := make([]byte, 8)
	_, _ = rand.Read(seed)
	c.seq0 = binary.BigEndian.Uint16(seed[0:2])
	c.ts0 = binary.BigEndian.Uint32(seed[2:6])
	c.ssrc = binary.BigEndian.Uint32(seed[4:8])
	c.curTS.Store(c.ts0)
}

// remember keeps the last 1024 datagrams for retransmit answers.
func (c *senderClient) remember(seq uint16, pkt []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.recent[seq]; !dup {
		c.order = append(c.order, seq)
	}
	c.recent[seq] = pkt
	for len(c.order) > 1024 {
		delete(c.recent, c.order[0])
		c.order = c.order[1:]
	}
}

// streamPCM sends interleaved stereo PCM to the receiver's data port
// as RTP packets carrying one uncompressed ALAC frame each, paced at
// the real-time rate of 352 samples per packet. While streaming, the
// S4 companions run: NTP timing exchanges with the receiver's timing
// port, periodic sync packets on the control port, and retransmit
// answers for receiver requests.
func (c *senderClient) streamPCM(host string, pcm []int16) error {
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(c.dataPort)))
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	ctrl, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return err
	}
	c.controlConn = ctrl
	defer ctrl.Close()

	done := make(chan struct{})
	defer close(done)
	go c.timingLoop(done)
	go c.syncLoop(done, host)
	go c.retransmitLoop(done)
	go c.keepaliveLoop(done)

	seq := c.seq0
	ts := c.ts0
	frames := (len(pcm)/2 + 351) / 352
	interval := time.Duration(352) * time.Second / 44100
	start := time.Now()
	for i := 0; i < frames; i++ {
		chunk := make([]int16, 352*2)
		lo := i * 352 * 2
		if lo < len(pcm) {
			hi := lo + 352*2
			if hi > len(pcm) {
				hi = len(pcm)
			}
			copy(chunk, pcm[lo:hi])
		}
		payload := encryptRAOP(c.aesKey, c.aesIV, encodeALACUncompressed(chunk))
		pkt := make([]byte, 12+len(payload))
		pkt[0] = 0x80
		if i == 0 {
			pkt[1] = 0xE0 // marker + PT 96
		} else {
			pkt[1] = 0x60
		}
		binary.BigEndian.PutUint16(pkt[2:], seq)
		binary.BigEndian.PutUint32(pkt[4:], ts)
		binary.BigEndian.PutUint32(pkt[8:], c.ssrc)
		copy(pkt[12:], payload)
		if _, err := conn.Write(pkt); err != nil {
			return err
		}
		c.remember(seq, pkt)
		c.curTS.Store(ts)
		seq++
		ts += 352
		if d := time.Until(start.Add(time.Duration(i+1) * interval)); d > 0 {
			time.Sleep(d)
		}
	}
	c.step("streamed %d RTP packets (%.1f s of audio) to %s", frames, float64(len(pcm)/2)/44100.0, udpAddr)
	return nil
}

// keepaliveLoop pings the RTSP connection with OPTIONS every 20 s
// while streaming. A streaming sender otherwise leaves the control
// connection idle for minutes, and receivers with an idle timeout
// (our own Go receiver drops it at 120 s) close it mid-song, which
// loses the clean TEARDOWN at the end. A failed ping is logged and
// the loop carries on: one transient stall must not disarm the
// keepalive for the rest of the song (seen in the S4 verification:
// a single write timeout at +60 s killed the first version of this
// loop, and the session then died at the next 120 s boundary).
func (c *senderClient) keepaliveLoop(done chan struct{}) {
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		if _, _, _, err := c.request("OPTIONS", c.rtspURL, "", nil); err != nil {
			c.step("keepalive OPTIONS failed: %v — redialing the RTSP connection", err)
			if rerr := c.redialRTSP(); rerr != nil {
				c.step("RTSP redial failed (will retry): %v", rerr)
			} else {
				c.step("RTSP connection re-established")
			}
		}
	}
}

// redialRTSP replaces the RTSP connection with a fresh one. Used
// when the control connection dies mid-stream (observed on the
// 4200M -> main-PC LAN path: about a minute into streaming, TCP
// writes start timing out at OS level while UDP to the same host
// flows fine — the session's audio path is unaffected, but the
// final TEARDOWN would be lost without a new connection).
func (c *senderClient) redialRTSP() error {
	conn, err := net.DialTimeout("tcp", c.target, 10*time.Second)
	if err != nil {
		return err
	}
	old := c.conn
	c.conn = conn
	c.r = bufio.NewReader(conn)
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// ntpToDuration converts an NTP timestamp (seconds + fraction since
// 1900) into a duration since the NTP epoch for offset arithmetic.
func ntpToDuration(sec, frac uint32) time.Duration {
	return time.Duration(sec)*time.Second + time.Duration(frac)*time.Second/(1<<32)
}

// timingLoop exchanges NTP timing packets with the receiver's timing
// port every 3 s and logs the measured clock offset and round trip.
func (c *senderClient) timingLoop(done chan struct{}) {
	if c.timingConn == nil || c.serverTimingPort == 0 {
		return
	}
	dst := &net.UDPAddr{IP: net.ParseIP(c.host), Port: c.serverTimingPort}
	buf := make([]byte, 64)
	exchanges := 0
	for {
		select {
		case <-done:
			return
		default:
		}
		var req [32]byte
		req[0] = 0x80
		req[1] = 0xd2 // timing request
		t1sec, t1frac := ntpNow()
		binary.BigEndian.PutUint32(req[24:28], t1sec)
		binary.BigEndian.PutUint32(req[28:32], t1frac)
		t1 := ntpToDuration(t1sec, t1frac)
		if _, err := c.timingConn.WriteToUDP(req[:], dst); err != nil {
			return
		}
		_ = c.timingConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := c.timingConn.ReadFromUDP(buf)
		if err != nil || n < 32 {
			continue
		}
		t4sec, t4frac := ntpNow()
		t4 := ntpToDuration(t4sec, t4frac)
		t2 := ntpToDuration(binary.BigEndian.Uint32(buf[16:20]), binary.BigEndian.Uint32(buf[20:24]))
		t3 := ntpToDuration(binary.BigEndian.Uint32(buf[24:28]), binary.BigEndian.Uint32(buf[28:32]))
		offset := ((t2 - t1) + (t3 - t4)) / 2
		rtt := (t4 - t1) - (t3 - t2)
		exchanges++
		if exchanges <= 3 || exchanges%20 == 0 {
			c.step("timing #%d: clock offset %v, rtt %v", exchanges, offset, rtt)
		}
		select {
		case <-done:
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// syncLoop sends an RAOP sync packet (type 0x54) to the receiver's
// control port once per second: current RTP timestamp, current NTP
// time, and the RTP timestamp one second ahead.
func (c *senderClient) syncLoop(done chan struct{}, host string) {
	dst := &net.UDPAddr{IP: net.ParseIP(host), Port: c.controlPort}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		var pkt [20]byte
		pkt[0] = 0x80
		pkt[1] = 0xD4 // marker + type 0x54 (sync)
		now := c.curTS.Load()
		binary.BigEndian.PutUint32(pkt[4:8], now)
		sec, frac := ntpNow()
		binary.BigEndian.PutUint32(pkt[8:12], sec)
		binary.BigEndian.PutUint32(pkt[12:16], frac)
		binary.BigEndian.PutUint32(pkt[16:20], now+44100)
		_, _ = c.controlConn.WriteToUDP(pkt[:], dst)
	}
}

// retransmitLoop answers retransmit requests (type 0x55) arriving on
// our control socket: bytes 4..6 hold the first lost sequence number,
// bytes 6..8 the count. Each answer is a type 0x56 packet wrapping
// the original datagram. (Our Go receiver never asks; real receivers
// do — this is exercised in S5.)
func (c *senderClient) retransmitLoop(done chan struct{}) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-done:
			return
		default:
		}
		_ = c.controlConn.SetReadDeadline(time.Now().Add(time.Second))
		n, src, err := c.controlConn.ReadFromUDP(buf)
		if err != nil || n < 8 {
			continue
		}
		if buf[1]&0x7F != 0x55 {
			continue
		}
		lostSeq := binary.BigEndian.Uint16(buf[4:6])
		lostCount := binary.BigEndian.Uint16(buf[6:8])
		c.step("retransmit request from %v: seq=%d count=%d", src, lostSeq, lostCount)
		for i := uint16(0); i < lostCount; i++ {
			s := lostSeq + i
			c.mu.Lock()
			orig := c.recent[s]
			c.mu.Unlock()
			if orig == nil {
				continue
			}
			resp := make([]byte, 4+len(orig))
			resp[0] = 0x80
			resp[1] = 0xD6 // marker + type 0x56 (retransmit)
			binary.BigEndian.PutUint16(resp[2:4], s)
			copy(resp[4:], orig)
			_, _ = c.controlConn.WriteToUDP(resp, src)
		}
	}
}
