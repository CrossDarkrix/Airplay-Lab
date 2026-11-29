// MirrorLab-Player: integrated video+audio player for MirrorLab on
// Windows.
//
// The split design (MPEG-TS to an external mpv/ffplay window plus a
// separate FDK audio companion) proved too fragile: TS timing holes
// on static screens made players flush their decoders and paint
// green, and each player behaved differently. This player removes
// the middlemen:
//
//   video: raw Annex-B H.264 access units from the receiver's raw
//          hub (TCP 127.0.0.1:6023, [4B BE length][AU] framing, SPS/
//          PPS prepended on keyframes), decoded with the Media
//          Foundation H.264 decoder that ships with Windows, shown
//          in this window.
//   audio: the receiver's AAC-ELD frames (UDP 127.0.0.1:6022, same
//          feed as MirrorLab-Audio), decoded with FDK-AAC and played
//          through winmm - the code is MirrorLab-Audio's, unchanged.
//
// Usage: MirrorLab-Player.exe [video-port] [audio-port]
// Exits when the video stream ends or no frame arrives for 15 s.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>

#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mfobjects.h>
#include <mferror.h>

#include "aacdecoder_lib.h"

#ifndef MF_E_TRANSFORM_OUTPUT_CHANGE
#define MF_E_TRANSFORM_OUTPUT_CHANGE ((HRESULT)0xC00D6D61)
#endif
#ifndef MF_E_TRANSFORM_NEED_MORE_INPUT
#define MF_E_TRANSFORM_NEED_MORE_INPUT ((HRESULT)0xC00D6D72)
#endif
#ifndef MF_E_NOTACCEPTING
#define MF_E_NOTACCEPTING ((HRESULT)0xC00D36B5)
#endif

// Media type GUIDs, defined locally so the build does not depend on
// which headers carry them.
static const GUID kVideoType = {0x73646976, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}}; // "vids"
static const GUID kH264Type = {0x34363248, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};  // "H264"
static const GUID kNV12Type = {0x3231564E, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};  // "NV12"

// ----------------------------------------------------------------
// Shared state

static volatile int g_quit = 0;
static HWND g_hwnd = NULL;
static int g_videoPort = 6023;
static int g_audioPort = 6022;

// Latest decoded video frame as RGB24, published by the decode
// thread and painted by the UI thread.
static CRITICAL_SECTION g_frameLock;
static unsigned char *g_rgb = NULL;
static int g_rgbW = 0, g_rgbH = 0;
static long g_frameSeq = 0;

// ----------------------------------------------------------------
// SPS dimension parsing (just enough Exp-Golomb for width/height)

typedef struct {
    const unsigned char *p;
    int bits, len, pos;
} BitReader;

static int br_bit(BitReader *b) {
    if (b->pos >= b->len * 8) return 0;
    int v = (b->p[b->pos >> 3] >> (7 - (b->pos & 7))) & 1;
    b->pos++;
    return v;
}

static unsigned br_ue(BitReader *b) {
    int zeros = 0;
    while (br_bit(b) == 0 && zeros < 32) zeros++;
    unsigned v = 0;
    for (int i = 0; i < zeros; i++) v = (v << 1) | (unsigned)br_bit(b);
    return ((1u << zeros) - 1) + v;
}

static int br_se(BitReader *b) {
    unsigned ce = br_ue(b);
    return (ce & 1) ? (int)((ce + 1) / 2) : -(int)(ce / 2);
}

// Parse an SPS NAL unit (starting at the header byte) for dimensions.
static int sps_dimensions(const unsigned char *nal, int len, int *outW, int *outH) {
    // Strip emulation-prevention bytes.
    unsigned char buf[256];
    if (len > (int)sizeof(buf) * 2) return 0;
    int n = 0;
    for (int i = 1; i < len && n < (int)sizeof(buf); i++) {
        if (i >= 2 && nal[i] == 3 && nal[i - 1] == 0 && nal[i - 2] == 0) continue;
        buf[n++] = nal[i];
    }
    BitReader b = {buf, 0, n, 0};
    int profile = 0;
    for (int i = 0; i < 8; i++) profile = (profile << 1) | br_bit(&b);
    for (int i = 0; i < 16; i++) br_bit(&b); // constraint flags + level
    br_ue(&b);                               // sps id
    int chroma = 1;
    if (profile == 100 || profile == 110 || profile == 122 || profile == 244 ||
        profile == 44 || profile == 83 || profile == 86 || profile == 118 ||
        profile == 128 || profile == 138 || profile == 139 || profile == 134) {
        chroma = (int)br_ue(&b);
        if (chroma == 3) br_bit(&b); // separate_colour_plane
        br_ue(&b);                   // bit_depth_luma
        br_ue(&b);                   // bit_depth_chroma
        br_bit(&b);                  // qpprime_y_zero_transform
        if (br_bit(&b)) return 0;    // scaling matrices: not in iOS streams
    }
    br_ue(&b); // log2_max_frame_num
    unsigned poc = br_ue(&b);
    if (poc == 0) br_ue(&b);
    else if (poc == 1) { br_bit(&b); br_se(&b); br_se(&b); br_ue(&b); }
    br_ue(&b); // max_num_ref_frames
    br_bit(&b); // gaps
    unsigned wMbs = br_ue(&b) + 1;
    unsigned hMap = br_ue(&b) + 1;
    int frameMbsOnly = br_bit(&b);
    if (!frameMbsOnly) br_bit(&b); // mb_adaptive
    br_bit(&b);                    // direct_8x8
    unsigned cl = 0, cr = 0, ct = 0, cb = 0;
    if (br_bit(&b)) { cl = br_ue(&b); cr = br_ue(&b); ct = br_ue(&b); cb = br_ue(&b); }
    int subW = (chroma == 1 || chroma == 2) ? 2 : 1;
    int subH = (chroma == 1 || chroma == 3) ? 2 : 1;
    if (chroma == 0) { subW = 1; subH = 1; }
    int w = (int)(wMbs * 16) - (int)(cl + cr) * subW;
    int h = (int)(hMap * 16 * (2 - frameMbsOnly)) - (int)(ct + cb) * subH * (2 - frameMbsOnly);
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192) return 0;
    *outW = w;
    *outH = h;
    return 1;
}

// Find a NAL unit of the given type in an Annex-B access unit.
static const unsigned char *find_nal(const unsigned char *au, int len, int type, int *nalLen) {
    for (int i = 0; i + 4 < len; i++) {
        if (au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 0 && au[i + 3] == 1) {
            int start = i + 4;
            if (start < len && (au[start] & 0x1F) == type) {
                int end = len;
                for (int j = start + 1; j + 4 <= len; j++) {
                    if (au[j] == 0 && au[j + 1] == 0 && au[j + 2] == 0 && au[j + 3] == 1) { end = j; break; }
                }
                *nalLen = end - start;
                return au + start;
            }
        }
    }
    return NULL;
}

// ----------------------------------------------------------------
// Media Foundation H.264 decoding

static IMFTransform *g_dec = NULL;
static int g_decW = 0, g_decH = 0;     // input (SPS) dimensions
static int g_outW = 0, g_outH = 0;     // output frame dimensions
static LONGLONG g_sampleIdx = 0;

static int mf_pick_output_type(void) {
    for (int i = 0;; i++) {
        IMFMediaType *ot = NULL;
        HRESULT hr = g_dec->lpVtbl->GetOutputAvailableType(g_dec, 0, i, &ot);
        if (FAILED(hr)) return 0;
        GUID sub = {0};
        ot->lpVtbl->GetGUID(ot, &MF_MT_SUBTYPE, &sub);
        if (IsEqualGUID(&sub, &kNV12Type)) {
            hr = g_dec->lpVtbl->SetOutputType(g_dec, 0, ot, 0);
            ot->lpVtbl->Release(ot);
            if (FAILED(hr)) {
                fprintf(stderr, "[player] SetOutputType(NV12) failed: 0x%lx\n", hr);
                return 0;
            }
            return 1;
        }
        ot->lpVtbl->Release(ot);
    }
}

static int mf_refresh_output_size(void) {
    IMFMediaType *ct = NULL;
    if (FAILED(g_dec->lpVtbl->GetOutputCurrentType(g_dec, 0, &ct))) return 0;
    UINT32 w = 0, h = 0;
    UINT64 packed = 0;
    if (SUCCEEDED(ct->lpVtbl->GetUINT64(ct, &MF_MT_FRAME_SIZE, &packed))) {
        w = (UINT32)(packed >> 32);
        h = (UINT32)(packed & 0xFFFFFFFF);
    }
    ct->lpVtbl->Release(ct);
    if (w == 0 || h == 0) return 0;
    g_outW = (int)w;
    g_outH = (int)h;
    return 1;
}

static int mf_init(const unsigned char *sps, int spsLen, const unsigned char *pps, int ppsLen, int w, int h) {
    IMFActivate **acts = NULL;
    UINT32 nact = 0;
    MFT_REGISTER_TYPE_INFO tin;
    memset(&tin, 0, sizeof(tin));
    tin.guidMajorType = kVideoType;
    tin.guidSubtype = kH264Type;
    HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER,
                           MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                           &tin, NULL, &acts, &nact);
    if (FAILED(hr) || nact == 0) {
        fprintf(stderr, "[player] no H.264 decoder MFT found (0x%lx)\n", hr);
        return 0;
    }
    hr = acts[0]->lpVtbl->ActivateObject(acts[0], &IID_IMFTransform, (void **)&g_dec);
    for (UINT32 i = 0; i < nact; i++) acts[i]->lpVtbl->Release(acts[i]);
    CoTaskMemFree(acts);
    if (FAILED(hr)) {
        fprintf(stderr, "[player] ActivateObject failed: 0x%lx\n", hr);
        return 0;
    }

    // Sequence header: SPS and PPS in Annex-B form.
    unsigned char seq[1024];
    int sn = 0;
    seq[sn++] = 0; seq[sn++] = 0; seq[sn++] = 0; seq[sn++] = 1;
    memcpy(seq + sn, sps, spsLen); sn += spsLen;
    seq[sn++] = 0; seq[sn++] = 0; seq[sn++] = 0; seq[sn++] = 1;
    memcpy(seq + sn, pps, ppsLen); sn += ppsLen;

    IMFMediaType *it = NULL;
    MFCreateMediaType(&it);
    it->lpVtbl->SetGUID(it, &MF_MT_MAJOR_TYPE, &kVideoType);
    it->lpVtbl->SetGUID(it, &MF_MT_SUBTYPE, &kH264Type);
    it->lpVtbl->SetUINT64(it, &MF_MT_FRAME_SIZE, ((UINT64)(UINT32)w << 32) | (UINT32)h);
    it->lpVtbl->SetUINT64(it, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    it->lpVtbl->SetUINT32(it, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    it->lpVtbl->SetBlob(it, &MF_MT_MPEG_SEQUENCE_HEADER, seq, (UINT32)sn);
    hr = g_dec->lpVtbl->SetInputType(g_dec, 0, it, 0);
    it->lpVtbl->Release(it);
    if (FAILED(hr)) {
        fprintf(stderr, "[player] SetInputType failed: 0x%lx\n", hr);
        return 0;
    }
    if (!mf_pick_output_type()) {
        fprintf(stderr, "[player] no NV12 output type\n");
        return 0;
    }
    mf_refresh_output_size();
    g_dec->lpVtbl->ProcessMessage(g_dec, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    g_dec->lpVtbl->ProcessMessage(g_dec, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    g_decW = w;
    g_decH = h;
    printf("[player] decoder ready: %dx%d (output %dx%d)\n", w, h, g_outW, g_outH);
    return 1;
}

// Convert one NV12 frame (with pitch) to RGB24 and publish it.
// bufH is the Y plane's full height in the buffer (the UV plane
// starts after it); h is the display height, which can be smaller
// when the stream codes padding rows (green in NV12).
static void publish_nv12(const unsigned char *yPlane, int pitch, int bufH, int w, int h) {
    const unsigned char *uvPlane = yPlane + (size_t)pitch * bufH;
    unsigned char *rgb = (unsigned char *)malloc((size_t)w * h * 3);
    if (!rgb) return;
    for (int yy = 0; yy < h; yy++) {
        const unsigned char *yRow = yPlane + (size_t)yy * pitch;
        const unsigned char *uvRow = uvPlane + (size_t)(yy / 2) * pitch;
        unsigned char *out = rgb + (size_t)yy * w * 3;
        for (int xx = 0; xx < w; xx++) {
            int c = (int)yRow[xx] - 16;
            if (c < 0) c = 0;
            int d = (int)uvRow[xx & ~1] - 128;
            int e = (int)uvRow[(xx & ~1) + 1] - 128;
            int r = (298 * c + 409 * e + 128) >> 8;
            int g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            int b = (298 * c + 516 * d + 128) >> 8;
            out[xx * 3 + 0] = (unsigned char)(b < 0 ? 0 : b > 255 ? 255 : b);
            out[xx * 3 + 1] = (unsigned char)(g < 0 ? 0 : g > 255 ? 255 : g);
            out[xx * 3 + 2] = (unsigned char)(r < 0 ? 0 : r > 255 ? 255 : r);
        }
    }
    static long decoded = 0;
    decoded++;
    if (decoded % 900 == 0) printf("[player] frames decoded: %ld\n", decoded);
    EnterCriticalSection(&g_frameLock);
    free(g_rgb);
    g_rgb = rgb;
    g_rgbW = w;
    g_rgbH = h;
    g_frameSeq++;
    LeaveCriticalSection(&g_frameLock);
    if (g_hwnd && g_frameSeq >= 5) InvalidateRect(g_hwnd, NULL, FALSE);
}

static void mf_drain(void) {
    for (;;) {
        MFT_OUTPUT_STREAM_INFO info;
        memset(&info, 0, sizeof(info));
        g_dec->lpVtbl->GetOutputStreamInfo(g_dec, 0, &info);
        MFT_OUTPUT_DATA_BUFFER out;
        memset(&out, 0, sizeof(out));
        out.dwStreamID = 0;
        if (!(info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES)) {
            IMFMediaBuffer *buf = NULL;
            MFCreateMemoryBuffer(info.cbSize > 0 ? info.cbSize : 1024 * 1024, &buf);
            IMFSample *s = NULL;
            MFCreateSample(&s);
            s->lpVtbl->AddBuffer(s, buf);
            buf->lpVtbl->Release(buf);
            out.pSample = s;
        }
        DWORD status = 0;
        HRESULT hr = g_dec->lpVtbl->ProcessOutput(g_dec, 0, 1, &out, &status);
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) {
            if (out.pSample) out.pSample->lpVtbl->Release(out.pSample);
            return;
        }
        if (hr == MF_E_TRANSFORM_OUTPUT_CHANGE) {
            mf_pick_output_type();
            mf_refresh_output_size();
            if (out.pSample) out.pSample->lpVtbl->Release(out.pSample);
            continue;
        }
        if (FAILED(hr)) {
            if (out.pSample) out.pSample->lpVtbl->Release(out.pSample);
            return;
        }
        if (out.pSample) {
            IMFMediaBuffer *buf = NULL;
            if (SUCCEEDED(out.pSample->lpVtbl->GetBufferByIndex(out.pSample, 0, &buf))) {
                IMF2DBuffer *b2 = NULL;
                if (SUCCEEDED(buf->lpVtbl->QueryInterface(buf, &IID_IMF2DBuffer, (void **)&b2)) && b2) {
                    BYTE *scan = NULL;
                    LONG pitch = 0;
                    if (SUCCEEDED(b2->lpVtbl->Lock2D(b2, &scan, &pitch))) {
                        int w = g_outW, h = g_outH;
                        int dw = (g_decW > 0 && w > g_decW) ? g_decW : w;
                        int dh = (g_decH > 0 && h > g_decH) ? g_decH : h;
                        if (w > 0 && h > 0)
                            publish_nv12(scan, (int)pitch, h, dw, dh);
                        b2->lpVtbl->Unlock2D(b2);
                    }
                    b2->lpVtbl->Release(b2);
                } else {
                    BYTE *ptr = NULL;
                    DWORD cur = 0;
                    if (SUCCEEDED(buf->lpVtbl->Lock(buf, &ptr, NULL, &cur))) {
                        int w = g_outW, h = g_outH;
                        int dw = (g_decW > 0 && w > g_decW) ? g_decW : w;
                        int dh = (g_decH > 0 && h > g_decH) ? g_decH : h;
                        if (w > 0 && h > 0 && (int)cur >= w * h * 3 / 2)
                            publish_nv12(ptr, w, h, dw, dh);
                        buf->lpVtbl->Unlock(buf);
                    }
                }
                buf->lpVtbl->Release(buf);
            }
            out.pSample->lpVtbl->Release(out.pSample);
        }
        if (out.pEvents) out.pEvents->lpVtbl->Release(out.pEvents);
    }
}

static int mf_feed(const unsigned char *au, int len) {
    IMFSample *s = NULL;
    IMFMediaBuffer *buf = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer((DWORD)len, &buf);
    BYTE *dst = NULL;
    buf->lpVtbl->Lock(buf, &dst, NULL, NULL);
    memcpy(dst, au, (size_t)len);
    buf->lpVtbl->Unlock(buf);
    buf->lpVtbl->SetCurrentLength(buf, (DWORD)len);
    s->lpVtbl->AddBuffer(s, buf);
    buf->lpVtbl->Release(buf);
    s->lpVtbl->SetSampleTime(s, g_sampleIdx * 333333);
    s->lpVtbl->SetSampleDuration(s, 333333);
    g_sampleIdx++;
    HRESULT hr = g_dec->lpVtbl->ProcessInput(g_dec, 0, s, 0);
    s->lpVtbl->Release(s);
    if (hr == MF_E_NOTACCEPTING) {
        mf_drain();
        return 0; // drop this AU rather than stall the stream
    }
    if (FAILED(hr)) {
        static int shown = 0;
        if (shown++ < 3) fprintf(stderr, "[player] ProcessInput failed: 0x%lx\n", hr);
        return 0;
    }
    mf_drain();
    return 1;
}

// ----------------------------------------------------------------
// Video network thread: framed Annex-B AUs from the raw hub

// Reads exactly len bytes. Receive timeouts are tolerated until
// the idle deadline passes: a mirroring session can pause video
// for a long time (screen off, static screen) while staying alive,
// so a quiet wire must not kill the player. Returns 1 on success,
// 0 on close/error, -1 when the idle deadline passed.
static int read_exact(SOCKET s, unsigned char *buf, int len, DWORD deadline) {
    int got = 0;
    while (got < len) {
        int n = recv(s, (char *)buf + got, len - got, 0);
        if (n == 0) return 0;
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAETIMEDOUT) {
                if (g_quit) return 0;
                if (GetTickCount() > deadline) return -1;
                continue;
            }
            return 0;
        }
        got += n;
    }
    return 1;
}

static DWORD WINAPI video_thread(LPVOID arg) {
    (void)arg;
    SOCKET sock = INVALID_SOCKET;
    for (int i = 0; i < 100 && !g_quit; i++) {
        sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((u_short)g_videoPort);
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) break;
        closesocket(sock);
        sock = INVALID_SOCKET;
        Sleep(100);
    }
    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "[player] cannot connect to video hub :%d\n", g_videoPort);
        if (g_hwnd) PostMessage(g_hwnd, WM_CLOSE, 0, 0);
        return 1;
    }
    DWORD timeout_ms = 5000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    int rcvbuf = 4 << 20;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));
    printf("[player] connected to video hub :%d\n", g_videoPort);

    long aus = 0;
    DWORD deadline = GetTickCount() + 120000;
    for (;;) {
        unsigned char lb[4];
        int rr = read_exact(sock, lb, 4, deadline);
        if (rr == -1) {
            printf("[player] no video for 120 s - exiting\n");
            break;
        }
        if (rr == 0) break;
        int len = ((int)lb[0] << 24) | ((int)lb[1] << 16) | ((int)lb[2] << 8) | (int)lb[3];
        if (len <= 0 || len > 16 * 1024 * 1024) break;
        unsigned char *au = (unsigned char *)malloc((size_t)len);
        if (!au) break;
        rr = read_exact(sock, au, len, deadline);
        if (rr != 1) {
            free(au);
            if (rr == -1) printf("[player] no video for 120 s - exiting\n");
            break;
        }
        deadline = GetTickCount() + 120000;
        aus++;
        if (!g_dec) {
            int spsLen = 0, ppsLen = 0;
            const unsigned char *sps = find_nal(au, len, 7, &spsLen);
            const unsigned char *pps = find_nal(au, len, 8, &ppsLen);
            int w = 0, h = 0;
            if (sps && pps && sps_dimensions(sps, spsLen, &w, &h)) {
                if (!mf_init(sps, spsLen, pps, ppsLen, w, h)) {
                    free(au);
                    break;
                }
            } else {
                free(au);
                continue; // wait for a self-contained keyframe
            }
        }
        mf_feed(au, len);
        if (aus == 1) printf("[player] first frame fed (%d bytes)\n", len);
        if (aus % 900 == 0) printf("[player] frames fed: %ld\n", aus);
        free(au);
    }
    printf("[player] video stream ended (%ld AUs) - exiting\n", aus);
    if (g_hwnd) PostMessage(g_hwnd, WM_CLOSE, 0, 0);
    return 0;
}

// ----------------------------------------------------------------
// Audio thread: MirrorLab-Audio's FDK decode + winmm playback

static UCHAR kAsc[] = {0xF8, 0xE8, 0x50, 0x00};

#define A_FRAMES_PER_BUFFER 4
#define A_NUM_BUFFERS 12
#define A_SAMPLES_PER_FRAME 480
#define A_CHANNELS 2
#define A_BUFFER_SAMPLES (A_FRAMES_PER_BUFFER * A_SAMPLES_PER_FRAME * A_CHANNELS)

static HWAVEOUT a_wave = NULL;
static WAVEHDR a_hdrs[A_NUM_BUFFERS];
static short a_bufdata[A_NUM_BUFFERS][A_BUFFER_SAMPLES];

static void a_queue_buffer(int idx) {
    a_hdrs[idx].lpData = (LPSTR)a_bufdata[idx];
    a_hdrs[idx].dwBufferLength = A_BUFFER_SAMPLES * sizeof(short);
    a_hdrs[idx].dwFlags = 0;
    waveOutPrepareHeader(a_wave, &a_hdrs[idx], sizeof(WAVEHDR));
    waveOutWrite(a_wave, &a_hdrs[idx], sizeof(WAVEHDR));
}

static DWORD WINAPI audio_thread(LPVOID arg) {
    (void)arg;
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((u_short)g_audioPort);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "[player] audio bind %d failed (already running?)\n", g_audioPort);
        return 1;
    }
    DWORD timeout_ms = 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    int rcvbuf = 1 << 20;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));

    HANDLE_AACDECODER dec = aacDecoder_Open(TT_MP4_RAW, 1);
    UCHAR *conf[] = {kAsc};
    UINT clen[] = {sizeof(kAsc)};
    if (aacDecoder_ConfigRaw(dec, conf, clen) != AAC_DEC_OK) {
        fprintf(stderr, "[player] audio decoder config failed\n");
        return 1;
    }
    WAVEFORMATEX fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = A_CHANNELS;
    fmt.nSamplesPerSec = 44100;
    fmt.wBitsPerSample = 16;
    fmt.nBlockAlign = fmt.nChannels * fmt.wBitsPerSample / 8;
    fmt.nAvgBytesPerSec = fmt.nSamplesPerSec * fmt.nBlockAlign;
    if (waveOutOpen(&a_wave, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) {
        fprintf(stderr, "[player] waveOutOpen failed\n");
        return 1;
    }
    for (int i = 0; i < A_NUM_BUFFERS; i++) {
        memset(&a_hdrs[i], 0, sizeof(WAVEHDR));
        a_hdrs[i].dwFlags = WHDR_DONE;
    }
    printf("[player] audio ready on udp :%d\n", g_audioPort);

    static INT_PCM pcm[A_SAMPLES_PER_FRAME * A_CHANNELS * 8];
    static short s16buf[A_SAMPLES_PER_FRAME * A_CHANNELS];
    static short pending[A_BUFFER_SAMPLES];
    int pendingFill = 0;
    int nextFree = 0;
    unsigned char pkt[8192];
    long frames = 0;

    while (!g_quit) {
        int n = recv(sock, (char *)pkt, sizeof(pkt), 0);
        if (n == SOCKET_ERROR) continue; // 1 s tick: re-check g_quit
        if (n <= 4) continue;
        if (n == 8 && pkt[4] == 0x00 && pkt[5] == 0x68 && pkt[6] == 0x34 && pkt[7] == 0x00) continue;
        UCHAR *frame = pkt + 4;
        UINT flen = (UINT)(n - 4);
        UCHAR *inbuf[] = {frame};
        UINT sizes[] = {flen};
        UINT valid = flen;
        if (aacDecoder_Fill(dec, inbuf, sizes, &valid) != AAC_DEC_OK) continue;
        AAC_DECODER_ERROR err = aacDecoder_DecodeFrame(dec, pcm, sizeof(pcm) / sizeof(INT_PCM), 0);
        if (err != AAC_DEC_OK) {
            if (frames < 3) fprintf(stderr, "[player] audio decode error %x\n", err);
            continue;
        }
        CStreamInfo *info = aacDecoder_GetStreamInfo(dec);
        int count = info->frameSize * info->numChannels;
        for (int i = 0; i < count; i++) {
            INT_PCM v = pcm[i];
            s16buf[i] = (sizeof(INT_PCM) == 4) ? (short)(v >> 16) : (short)v;
        }
        frames++;
        if (frames == 1)
            printf("[player] audio decoding: %d Hz, %d ch, %d samples/frame\n",
                   info->sampleRate, info->numChannels, info->frameSize);
        int off = 0;
        while (off < count) {
            int room = A_BUFFER_SAMPLES - pendingFill;
            int take = (count - off) < room ? (count - off) : room;
            memcpy(pending + pendingFill, s16buf + off, take * sizeof(short));
            pendingFill += take;
            off += take;
            if (pendingFill == A_BUFFER_SAMPLES) {
                int waited = 0;
                while (!(a_hdrs[nextFree].dwFlags & WHDR_DONE)) {
                    if (++waited > 200 || g_quit) break;
                    Sleep(1);
                }
                if (a_hdrs[nextFree].dwFlags & WHDR_DONE) {
                    memcpy(a_bufdata[nextFree], pending, sizeof(pending));
                    a_queue_buffer(nextFree);
                    nextFree = (nextFree + 1) % A_NUM_BUFFERS;
                }
                pendingFill = 0;
            }
        }
    }
    waveOutReset(a_wave);
    waveOutClose(a_wave);
    aacDecoder_Close(dec);
    closesocket(sock);
    return 0;
}

// ----------------------------------------------------------------
// Window

static void fit_size(int w, int h, int *outW, int *outH) {
    const int maxW = 1000, maxH = 750;
    if (w <= 0 || h <= 0) { *outW = 480; *outH = 640; return; }
    double s = 1.0;
    if (w > maxW) s = (double)maxW / w;
    if (h * s > maxH) s = (double)maxH / h;
    *outW = (int)(w * s);
    *outH = (int)(h * s);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_DESTROY:
        g_quit = 1;
        PostQuitMessage(0);
        return 0;
    case WM_ERASEBKGND:
        return 1; // painting covers the background (black)
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
        if (cw > 0 && ch > 0) {
            static HDC memDc = NULL;
            static HBITMAP memBmp = NULL;
            static int memW = 0, memH = 0;
            if (!memDc) memDc = CreateCompatibleDC(dc);
            if (!memBmp || memW != cw || memH != ch) {
                if (memBmp) DeleteObject(memBmp);
                memBmp = CreateCompatibleBitmap(dc, cw, ch);
                memW = cw;
                memH = ch;
            }
            HGDIOBJ oldObj = SelectObject(memDc, memBmp);
            HBRUSH black = (HBRUSH)GetStockObject(BLACK_BRUSH);
            FillRect(memDc, &rc, black);
            EnterCriticalSection(&g_frameLock);
            if (g_rgb) {
                int dw = cw, dh = (int)((double)cw * g_rgbH / g_rgbW);
                if (dh > ch) { dh = ch; dw = (int)((double)ch * g_rgbW / g_rgbH); }
                int dx = (cw - dw) / 2, dy = (ch - dh) / 2;
                BITMAPINFO bi;
                memset(&bi, 0, sizeof(bi));
                bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bi.bmiHeader.biWidth = g_rgbW;
                bi.bmiHeader.biHeight = -g_rgbH;
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 24;
                bi.bmiHeader.biCompression = BI_RGB;
                SetStretchBltMode(memDc, HALFTONE);
                StretchDIBits(memDc, dx, dy, dw, dh, 0, 0, g_rgbW, g_rgbH,
                              g_rgb, &bi, DIB_RGB_COLORS, SRCCOPY);
            }
            LeaveCriticalSection(&g_frameLock);
            BitBlt(dc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
            SelectObject(memDc, oldObj);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProc(hwnd, msg, wp, lp);
}

int main(int argc, char **argv) {
    if (argc > 1) g_videoPort = atoi(argv[1]);
    if (argc > 2) g_audioPort = atoi(argv[2]);
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("[player] MirrorLab-Player 1.2: video tcp :%d, audio udp :%d\n", g_videoPort, g_audioPort);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[player] WSAStartup failed\n");
        return 1;
    }
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        fprintf(stderr, "[player] CoInitializeEx failed\n");
        return 1;
    }
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_FULL))) {
        fprintf(stderr, "[player] MFStartup failed\n");
        return 1;
    }
    InitializeCriticalSection(&g_frameLock);

    WNDCLASS wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandle(NULL);
    wc.lpszClassName = "MirrorLabPlayer";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    RegisterClass(&wc);
    g_hwnd = CreateWindow("MirrorLabPlayer", "MirrorLab",
                          WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                          480, 720, NULL, NULL, GetModuleHandle(NULL), NULL);
    if (!g_hwnd) {
        fprintf(stderr, "[player] CreateWindow failed\n");
        return 1;
    }
    ShowWindow(g_hwnd, SW_SHOW);

    HANDLE vth = CreateThread(NULL, 0, video_thread, NULL, 0, NULL);
    HANDLE ath = CreateThread(NULL, 0, audio_thread, NULL, 0, NULL);

    // Resize the window once, when the first frame's size is known.
    int sized = 0;
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
        if (!sized) {
            EnterCriticalSection(&g_frameLock);
            int w = g_rgbW, h = g_rgbH;
            LeaveCriticalSection(&g_frameLock);
            if (w > 0 && h > 0) {
                int cw, ch;
                fit_size(w, h, &cw, &ch);
                RECT r = {0, 0, cw, ch};
                AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
                SetWindowPos(g_hwnd, NULL, 0, 0, r.right - r.left, r.bottom - r.top,
                             SWP_NOMOVE | SWP_NOZORDER);
                sized = 1;
            }
        }
    }
    g_quit = 1;
    if (vth) { WaitForSingleObject(vth, 2000); CloseHandle(vth); }
    if (ath) { WaitForSingleObject(ath, 2000); CloseHandle(ath); }
    if (g_dec) {
        g_dec->lpVtbl->ProcessMessage(g_dec, MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        g_dec->lpVtbl->Release(g_dec);
    }
    EnterCriticalSection(&g_frameLock);
    free(g_rgb);
    g_rgb = NULL;
    LeaveCriticalSection(&g_frameLock);
    DeleteCriticalSection(&g_frameLock);
    MFShutdown();
    CoUninitialize();
    WSACleanup();
    printf("[player] bye\n");
    return 0;
}
