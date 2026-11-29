// MirrorLab-Audio (macOS) - mirroring audio companion for the
// GoAirPlay / MirrorLab receiver.
//
// The Go receiver forwards the mirroring session's AAC-ELD frames
// to UDP 127.0.0.1:6022, one datagram per frame, prefixed with the
// 4-byte big-endian RTP timestamp (frames are already deduplicated
// by the receiver). This companion decodes them with CoreAudio's
// built-in AAC-ELD decoder (AudioConverter) and plays them through
// an AudioQueue. No third-party codec is bundled: the decoder is
// part of macOS, which keeps this companion a single small file.
//
// Build:  swiftc -O MirrorLab-Audio.swift -o MirrorLab-Audio
// Place the binary next to the receiver; the receiver starts it
// automatically when a mirroring audio stream arms, with no
// arguments. It exits after 10 seconds without datagrams so the
// next session starts a fresh one (same contract as the Windows
// companion).
//
// Usage: MirrorLab-Audio [port]   (default 6022)

import Foundation
import AudioToolbox

func logLine(_ s: String) {
    FileHandle.standardError.write(Data(("MirrorLab-Audio: " + s + "\n").utf8))
}

// MARK: - Decoder input source (one compressed frame at a time)

final class FrameSource {
    var data: UnsafeMutableRawPointer?
    var length: Int = 0
    let packetDescPtr: UnsafeMutablePointer<AudioStreamPacketDescription>

    init() {
        packetDescPtr = UnsafeMutablePointer<AudioStreamPacketDescription>.allocate(capacity: 1)
        packetDescPtr.initialize(to: AudioStreamPacketDescription(
            mStartOffset: 0, mVariableFramesInPacket: 0, mDataByteSize: 0))
    }

    deinit {
        packetDescPtr.deinitialize(count: 1)
        packetDescPtr.deallocate()
    }
}

let converterInputProc: AudioConverterComplexInputDataProc = {
    (_, ioNumberDataPackets, ioData, outDataPacketDescription, inUserData) -> OSStatus in
    guard let inUserData = inUserData else { return -1 }
    let src = Unmanaged<FrameSource>.fromOpaque(inUserData).takeUnretainedValue()
    guard let frameData = src.data else {
        ioNumberDataPackets.pointee = 0
        return noErr
    }
    ioData.pointee.mNumberBuffers = 1
    ioData.pointee.mBuffers.mData = frameData
    ioData.pointee.mBuffers.mDataByteSize = UInt32(src.length)
    src.packetDescPtr.pointee.mStartOffset = 0
    src.packetDescPtr.pointee.mVariableFramesInPacket = 0
    src.packetDescPtr.pointee.mDataByteSize = UInt32(src.length)
    if let outDesc = outDataPacketDescription {
        outDesc.pointee = src.packetDescPtr
    }
    ioNumberDataPackets.pointee = 1
    src.data = nil // consumed
    return noErr
}

// MARK: - AudioQueue buffer pool

final class Player {
    var queue: AudioQueueRef?
    var buffers: [AudioQueueBufferRef] = []
    var inUse: [Bool] = []
    let lock = NSLock()
    var started = false

    func takeFree() -> Int? {
        lock.lock()
        defer { lock.unlock() }
        for i in inUse.indices where !inUse[i] {
            inUse[i] = true
            return i
        }
        return nil
    }

    func markFree(_ buf: AudioQueueBufferRef) {
        lock.lock()
        defer { lock.unlock() }
        for i in buffers.indices where buffers[i] == buf {
            inUse[i] = false
        }
    }
}

let queueCallback: AudioQueueOutputCallback = { (inUserData, _, buffer) in
    guard let inUserData = inUserData else { return }
    let player = Unmanaged<Player>.fromOpaque(inUserData).takeUnretainedValue()
    player.markFree(buffer)
}

// MARK: - Main

let port: UInt16 = CommandLine.arguments.count > 1
    ? (UInt16(CommandLine.arguments[1]) ?? 6022)
    : 6022

let sock = socket(AF_INET, SOCK_DGRAM, 0)
if sock < 0 {
    logLine("socket() failed")
    exit(1)
}
var tv = timeval(tv_sec: 1, tv_usec: 0)
setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
var addr = sockaddr_in()
addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
addr.sin_family = sa_family_t(AF_INET)
addr.sin_port = in_port_t(port).bigEndian
addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
let bindRc = withUnsafePointer(to: &addr) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        bind(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
}
if bindRc != 0 {
    logLine("bind udp 127.0.0.1:\(port) failed (another companion running?)")
    exit(1)
}
logLine("listening on udp 127.0.0.1:\(port)")

// Decoder: AAC-ELD 44100 Hz stereo -> LPCM 44100 Hz 16-bit stereo.
var outDesc = AudioStreamBasicDescription(
    mSampleRate: 44100,
    mFormatID: kAudioFormatLinearPCM,
    mFormatFlags: kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
    mBytesPerPacket: 4,
    mFramesPerPacket: 1,
    mBytesPerFrame: 4,
    mChannelsPerFrame: 2,
    mBitsPerChannel: 16,
    mReserved: 0)

func osStatusString(_ st: OSStatus) -> String {
    let bytes: [UInt8] = [
        UInt8((st >> 24) & 0xFF), UInt8((st >> 16) & 0xFF),
        UInt8((st >> 8) & 0xFF), UInt8(st & 0xFF),
    ]
    if bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) {
        return "'\(String(bytes: bytes, encoding: .ascii)!)' (\(st))"
    }
    return "\(st)"
}

// AudioSpecificConfig for AAC-ELD, 44100 Hz, 2 ch (the same ASC
// the Windows FDK build and ffmpeg's ELD parser accept).
let eldASC: [UInt8] = [0xF8, 0xE8, 0x50, 0x00]

// Build a converter for one (formatFlags, cookie) combination.
// CoreAudio is picky about how the ELD format is described: the
// MPEG-4 object type belongs in mFormatFlags (39 = AAC ELD), and
// the magic cookie is not accepted in every combination (the
// flags=0 + cookie form fails with '!dat'), so startup walks a
// small cascade and keeps the first combination that works.
func makeConverter(flags: UInt32, useCookie: Bool) -> AudioConverterRef? {
    var inDesc = AudioStreamBasicDescription(
        mSampleRate: 44100,
        mFormatID: kAudioFormatMPEG4AAC_ELD,
        mFormatFlags: flags,
        mBytesPerPacket: 0,
        mFramesPerPacket: 480,
        mBytesPerFrame: 0,
        mChannelsPerFrame: 2,
        mBitsPerChannel: 0,
        mReserved: 0)
    var conv: AudioConverterRef?
    var st = AudioConverterNew(&inDesc, &outDesc, &conv)
    guard st == noErr, let conv = conv else {
        logLine("converter (flags=\(flags), cookie=\(useCookie)): AudioConverterNew failed: \(osStatusString(st))")
        return nil
    }
    if useCookie {
        st = eldASC.withUnsafeBytes { raw in
            AudioConverterSetProperty(conv, kAudioConverterDecompressionMagicCookie,
                                      UInt32(eldASC.count), raw.baseAddress!)
        }
        if st != noErr {
            logLine("converter (flags=\(flags), cookie=\(useCookie)): magic cookie rejected: \(osStatusString(st))")
            AudioConverterDispose(conv)
            return nil
        }
    }
    logLine("converter ready (flags=\(flags), cookie=\(useCookie))")
    return conv
}

var status: OSStatus = noErr
var converter: AudioConverterRef?
for (flags, useCookie) in [(UInt32(39), true), (UInt32(39), false), (UInt32(0), true)] {
    converter = makeConverter(flags: flags, useCookie: useCookie)
    if converter != nil { break }
}
if converter == nil {
    logLine("no working AAC-ELD converter configuration - exiting")
    exit(1)
}

let player = Player()
status = AudioQueueNewOutput(&outDesc, queueCallback,
                             Unmanaged.passUnretained(player).toOpaque(),
                             nil, nil, 0, &player.queue)
if status != noErr || player.queue == nil {
    logLine("AudioQueueNewOutput failed: \(status)")
    exit(1)
}
let framesPerBuffer = 480 * 4 // accumulate 4 ELD frames per queue buffer
let bytesPerBuffer = framesPerBuffer * 4
for _ in 0..<4 {
    var buf: AudioQueueBufferRef?
    AudioQueueAllocateBuffer(player.queue!, UInt32(bytesPerBuffer), &buf)
    if let buf = buf {
        player.buffers.append(buf)
        player.inUse.append(false)
    }
}
if player.buffers.isEmpty {
    logLine("AudioQueueAllocateBuffer failed")
    exit(1)
}

let frameSource = FrameSource()
let frameUserData = Unmanaged.passUnretained(frameSource).toOpaque()
let decodeBufSize = 480 * 4 // one ELD frame of PCM: 480 samples * 4 bytes
let decodeBuf = UnsafeMutableRawPointer.allocate(byteCount: decodeBufSize, alignment: 16)
defer { decodeBuf.deallocate() }

var pcmAccum = Data()
var idleSeconds = 0
var framesDecoded = 0
var recvBuf = [UInt8](repeating: 0, count: 4096)
let noDataMarker: [UInt8] = [0x00, 0x68, 0x34, 0x00]

while true {
    let n = recvBuf.withUnsafeMutableBytes { raw in
        recvfrom(sock, raw.baseAddress, recvBuf.count, 0, nil, nil)
    }
    if n < 0 {
        // Receive timeout ticks once per second.
        idleSeconds += 1
        if idleSeconds >= 10 {
            logLine("no audio for 10 s - exiting")
            break
        }
        continue
    }
    idleSeconds = 0
    if n <= 4 {
        continue
    }
    let frame = Array(recvBuf[4..<n])
    if frame == noDataMarker {
        continue
    }

    // Decode one ELD frame into 480 samples of LPCM.
    let decoded: Int = frame.withUnsafeBytes { raw in
        frameSource.data = UnsafeMutableRawPointer(mutating: raw.baseAddress!)
        frameSource.length = frame.count
        var ioFrames: UInt32 = 480
        var abl = AudioBufferList(
            mNumberBuffers: 1,
            mBuffers: AudioBuffer(
                mNumberChannels: 2,
                mDataByteSize: UInt32(decodeBufSize),
                mData: decodeBuf))
        let st = AudioConverterFillComplexBuffer(
            converter!, converterInputProc, frameUserData, &ioFrames, &abl, nil)
        if st != noErr {
            if framesDecoded == 0 {
                logLine("decode error: \(osStatusString(st))")
            }
            return 0
        }
        return Int(abl.mBuffers.mDataByteSize)
    }
    if decoded == 0 {
        continue
    }
    if framesDecoded == 0 {
        logLine("audio decoding: 44100 Hz, 2 ch, 480 samples/frame")
    }
    framesDecoded += 1
    pcmAccum.append(Data(bytes: decodeBuf, count: decoded))

    while pcmAccum.count >= bytesPerBuffer {
        guard let idx = player.takeFree() else {
            // All queue buffers are busy: drop the oldest chunk
            // rather than stall the stream (same policy as the
            // Windows companion).
            pcmAccum.removeFirst(bytesPerBuffer)
            break
        }
        let buf = player.buffers[idx]
        let chunk = pcmAccum.prefix(bytesPerBuffer)
        _ = chunk.withUnsafeBytes { raw in
            memcpy(buf.pointee.mAudioData, raw.baseAddress!, bytesPerBuffer)
        }
        buf.pointee.mAudioDataByteSize = UInt32(bytesPerBuffer)
        pcmAccum.removeFirst(bytesPerBuffer)
        AudioQueueEnqueueBuffer(player.queue!, buf, 0, nil)
        if !player.started {
            player.started = true
            AudioQueueStart(player.queue!, nil)
            logLine("playback started")
        }
    }
}

if let q = player.queue {
    AudioQueueStop(q, true)
    AudioQueueDispose(q, true)
}
if let c = converter {
    AudioConverterDispose(c)
}
close(sock)
