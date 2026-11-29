// MirrorLab-Audio: companion audio player for MirrorLab on Windows.
//
// The Go receiver forwards decrypted AAC-ELD frames (the mirroring
// audio stream) to UDP 127.0.0.1:6022, one datagram per frame with a
// 4-byte big-endian RTP timestamp prefix. ffmpeg's ELD decode path is
// broken (its ER decoder never sets the sample rate, so every frame
// is discarded), so this companion decodes with the Fraunhofer FDK
// AAC library and plays the PCM through winmm.
//
// Usage: MirrorLab-Audio.exe [port]
// Exits after 10 s without datagrams, so it never lingers once the
// mirroring session ends.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>

#include "aacdecoder_lib.h"

// AAC-ELD 44100 Hz stereo, the fixed format iOS uses for mirroring
// audio (AudioSpecificConfig, same bytes the Android app hands to
// MediaCodec).
static UCHAR kAsc[] = {0xF8, 0xE8, 0x50, 0x00};

#define FRAMES_PER_BUFFER 4
#define NUM_BUFFERS 12
#define SAMPLES_PER_FRAME 480
#define CHANNELS 2
#define BUFFER_SAMPLES (FRAMES_PER_BUFFER * SAMPLES_PER_FRAME * CHANNELS)

static HWAVEOUT g_wave = NULL;
static WAVEHDR g_hdrs[NUM_BUFFERS];
static short g_bufdata[NUM_BUFFERS][BUFFER_SAMPLES];

static void queue_buffer(int idx) {
    g_hdrs[idx].lpData = (LPSTR)g_bufdata[idx];
    g_hdrs[idx].dwBufferLength = BUFFER_SAMPLES * sizeof(short);
    g_hdrs[idx].dwFlags = 0;
    waveOutPrepareHeader(g_wave, &g_hdrs[idx], sizeof(WAVEHDR));
    waveOutWrite(g_wave, &g_hdrs[idx], sizeof(WAVEHDR));
}

int main(int argc, char **argv) {
    int port = 6022;
    if (argc > 1) port = atoi(argv[1]);
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("[audio-player] MirrorLab-Audio: listening on udp 127.0.0.1:%d\n", port);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[audio-player] WSAStartup failed\n");
        return 1;
    }
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((u_short)port);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "[audio-player] bind %d failed (already running?)\n", port);
        return 1;
    }
    DWORD timeout_ms = 10000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    int rcvbuf = 1 << 20;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));

    HANDLE_AACDECODER dec = aacDecoder_Open(TT_MP4_RAW, 1);
    UCHAR *conf[] = {kAsc};
    UINT clen[] = {sizeof(kAsc)};
    if (aacDecoder_ConfigRaw(dec, conf, clen) != AAC_DEC_OK) {
        fprintf(stderr, "[audio-player] decoder config failed\n");
        return 1;
    }

    WAVEFORMATEX fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = CHANNELS;
    fmt.nSamplesPerSec = 44100;
    fmt.wBitsPerSample = 16;
    fmt.nBlockAlign = fmt.nChannels * fmt.wBitsPerSample / 8;
    fmt.nAvgBytesPerSec = fmt.nSamplesPerSec * fmt.nBlockAlign;
    if (waveOutOpen(&g_wave, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) {
        fprintf(stderr, "[audio-player] waveOutOpen failed\n");
        return 1;
    }
    for (int i = 0; i < NUM_BUFFERS; i++) {
        memset(&g_hdrs[i], 0, sizeof(WAVEHDR));
        g_hdrs[i].dwFlags = WHDR_DONE;
    }

    static INT_PCM pcm[SAMPLES_PER_FRAME * CHANNELS * 8];
    static short s16buf[SAMPLES_PER_FRAME * CHANNELS];
    static short pending[BUFFER_SAMPLES];
    int pendingFill = 0;
    int nextFree = 0;
    unsigned char pkt[8192];
    long frames = 0;

    for (;;) {
        int n = recv(sock, (char *)pkt, sizeof(pkt), 0);
        if (n == SOCKET_ERROR) {
            printf("[audio-player] no audio for 10 s - exiting (%ld frames played)\n", frames);
            break;
        }
        if (n <= 4) continue;
        // Skip the receiver's no-data marker if it ever slips through.
        if (n == 8 && pkt[4] == 0x00 && pkt[5] == 0x68 && pkt[6] == 0x34 && pkt[7] == 0x00) continue;

        UCHAR *frame = pkt + 4;
        UINT flen = (UINT)(n - 4);
        UCHAR *inbuf[] = {frame};
        UINT sizes[] = {flen};
        UINT valid = flen;
        if (aacDecoder_Fill(dec, inbuf, sizes, &valid) != AAC_DEC_OK) continue;
        AAC_DECODER_ERROR err = aacDecoder_DecodeFrame(dec, pcm, sizeof(pcm) / sizeof(INT_PCM), 0);
        if (err != AAC_DEC_OK) {
            if (frames < 3) fprintf(stderr, "[audio-player] decode error %x\n", err);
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
            printf("[audio-player] decoding: %d Hz, %d ch, %d samples/frame\n",
                   info->sampleRate, info->numChannels, info->frameSize);
        if (frames % 500 == 0)
            printf("[audio-player] frames decoded: %ld\n", frames);

        // Accumulate into a play buffer; queue full ones to waveOut.
        int off = 0;
        while (off < count) {
            int room = BUFFER_SAMPLES - pendingFill;
            int take = (count - off) < room ? (count - off) : room;
            memcpy(pending + pendingFill, s16buf + off, take * sizeof(short));
            pendingFill += take;
            off += take;
            if (pendingFill == BUFFER_SAMPLES) {
                // Find a free header (round-robin with a short wait).
                int waited = 0;
                while (!(g_hdrs[nextFree].dwFlags & WHDR_DONE)) {
                    if (++waited > 200) break; // drop rather than stall
                    Sleep(1);
                }
                if (g_hdrs[nextFree].dwFlags & WHDR_DONE) {
                    memcpy(g_bufdata[nextFree], pending, sizeof(pending));
                    queue_buffer(nextFree);
                    nextFree = (nextFree + 1) % NUM_BUFFERS;
                }
                pendingFill = 0;
            }
        }
    }

    waveOutReset(g_wave);
    waveOutClose(g_wave);
    aacDecoder_Close(dec);
    closesocket(sock);
    WSACleanup();
    return 0;
}
