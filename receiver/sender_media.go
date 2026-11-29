package main

// Media input for the sender (S4): WAV reading, track metadata and
// DMAP encoding for SET_PARAMETER.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
)

// readWAV loads a WAV file as interleaved 16-bit stereo PCM.
// Only the canonical form produced by ffmpeg is accepted:
// PCM (format 1), 44100 Hz, 2 channels, 16 bits.
func readWAV(path string) ([]int16, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 44 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		return nil, fmt.Errorf("%s: not a WAV file", path)
	}
	var pcm []int16
	var formatOK bool
	for off := 12; off+8 <= len(data); {
		id := string(data[off : off+4])
		size := int(binary.LittleEndian.Uint32(data[off+4:]))
		body := off + 8
		if body+size > len(data) {
			size = len(data) - body
		}
		switch id {
		case "fmt ":
			if size < 16 {
				return nil, fmt.Errorf("%s: short fmt chunk", path)
			}
			format := binary.LittleEndian.Uint16(data[body:])
			channels := binary.LittleEndian.Uint16(data[body+2:])
			rate := binary.LittleEndian.Uint32(data[body+4:])
			bits := binary.LittleEndian.Uint16(data[body+14:])
			if format != 1 || channels != 2 || rate != 44100 || bits != 16 {
				return nil, fmt.Errorf("%s: need PCM 44100Hz stereo 16bit, got format=%d ch=%d rate=%d bits=%d",
					path, format, channels, rate, bits)
			}
			formatOK = true
		case "data":
			pcm = make([]int16, size/2)
			for i := range pcm {
				pcm[i] = int16(binary.LittleEndian.Uint16(data[body+2*i:]))
			}
		}
		off = body + size + (size & 1)
	}
	if !formatOK {
		return nil, fmt.Errorf("%s: no fmt chunk", path)
	}
	if pcm == nil {
		return nil, fmt.Errorf("%s: no data chunk", path)
	}
	return pcm, nil
}

// trackMeta is the sidecar JSON for -meta (produced from ffprobe tags).
type trackMeta struct {
	Title  string `json:"title"`
	Artist string `json:"artist"`
	Album  string `json:"album"`
	Genre  string `json:"genre"`
}

func loadMeta(path string) (*trackMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m trackMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// dmapBody encodes the metadata as a DMAP tag sequence, the body
// format of a metadata SET_PARAMETER (application/x-dmap-tagged):
// each item is 4-byte tag + big-endian length + UTF-8 value.
func (m *trackMeta) dmapBody() []byte {
	var out []byte
	add := func(tag, val string) {
		if val == "" {
			return
		}
		out = append(out, tag...)
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(val)))
		out = append(out, lb[:]...)
		out = append(out, val...)
	}
	add("minm", m.Title)
	add("asar", m.Artist)
	add("asal", m.Album)
	add("asgn", m.Genre)
	return out
}
