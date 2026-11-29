// MirrorLab-Player (macOS) - integrated mirroring player for the
// GoAirPlay / MirrorLab receiver, the macOS counterpart of the
// Windows MirrorLab-Player.exe.
//
// One process, one window:
//   video: raw Annex-B access units from the receiver's raw hub
//          (TCP 127.0.0.1:6023, [4-byte BE length][AU]) decoded by
//          VideoToolbox and shown in its own window;
//   audio: AAC-ELD frames from the receiver's forwarder
//          (UDP 127.0.0.1:6022, [4-byte BE RTP ts][frame]) decoded
//          by CoreAudio's AAC-ELD converter and played through an
//          AudioQueue.
// No external player, no MPEG-TS, no third-party codec: the raw
// hub replays the cached keyframe to joiners by design, which is
// what makes this arrangement sturdier than the mpv + companion
// split (same lesson as on Windows).
//
// Build:  swiftc -O MirrorLab-Player.swift -o MirrorLab-Player
// Place the binary next to the receiver; the receiver starts it
// automatically when a mirroring session begins (and then does
// NOT launch mpv or the audio-only companion). It exits when the
// video stream ends or after 120 s without a video frame, and
// when its window is closed.

import Foundation
import AppKit
import VideoToolbox
import CoreMedia
import CoreVideo
import AudioToolbox

func logLine(_ s: String) {
    FileHandle.standardError.write(Data(("MirrorLab-Player: " + s + "\n").utf8))
}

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

// MARK: - Audio (AAC-ELD over UDP 6022, CoreAudio decode)

// The converter's input hand-off goes through this raw allocated
// struct on purpose: the input callback touches only pointee
// fields, so no Swift exclusivity checking can ever fire inside
// the C callback (the failure mode that killed the standalone
// companion's first decode).
struct AudioFeed {
    var data: UnsafeMutableRawPointer? = nil
    var len: Int = 0
    var pktDesc = AudioStreamPacketDescription(
        mStartOffset: 0, mVariableFramesInPacket: 0, mDataByteSize: 0)
}

let audioInputProc: AudioConverterComplexInputDataProc = {
    (_, ioNumberDataPackets, ioData, outPacketDesc, userData) -> OSStatus in
    guard let userData = userData else { return -1 }
    let feed = userData.assumingMemoryBound(to: AudioFeed.self)
    guard let frameData = feed.pointee.data else {
        ioNumberDataPackets.pointee = 0
        return noErr
    }
    ioData.pointee.mNumberBuffers = 1
    ioData.pointee.mBuffers.mData = frameData
    ioData.pointee.mBuffers.mDataByteSize = UInt32(feed.pointee.len)
    feed.pointee.pktDesc.mStartOffset = 0
    feed.pointee.pktDesc.mVariableFramesInPacket = 0
    feed.pointee.pktDesc.mDataByteSize = UInt32(feed.pointee.len)
    if let outPacketDesc = outPacketDesc {
        outPacketDesc.pointee = withUnsafeMutablePointer(to: &feed.pointee.pktDesc) { $0 }
    }
    ioNumberDataPackets.pointee = 1
    feed.pointee.data = nil // consumed
    return noErr
}

let audioQueueCallback: AudioQueueOutputCallback = { (userData, _, buffer) in
    guard let userData = userData else { return }
    let engine = Unmanaged<AudioEngine>.fromOpaque(userData).takeUnretainedValue()
    engine.markBufferFree(buffer)
}

final class AudioEngine {
    private var queue: AudioQueueRef?
    private var buffers: [AudioQueueBufferRef] = []
    private var inUse: [Bool] = []
    private let lock = NSLock()
    private var started = false

    func start() {
        let t = Thread { self.run() }
        t.start()
    }

    func markBufferFree(_ buf: AudioQueueBufferRef) {
        lock.lock()
        defer { lock.unlock() }
        for i in buffers.indices where buffers[i] == buf {
            inUse[i] = false
        }
    }

    private func inUseCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return inUse.filter { $0 }.count
    }

    private func takeFree() -> Int? {
        lock.lock()
        defer { lock.unlock() }
        for i in inUse.indices where !inUse[i] {
            inUse[i] = true
            return i
        }
        return nil
    }

    private func pcmFormat() -> AudioStreamBasicDescription {
        AudioStreamBasicDescription(
            mSampleRate: 44100,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
            mBytesPerPacket: 4,
            mFramesPerPacket: 1,
            mBytesPerFrame: 4,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 16,
            mReserved: 0)
    }

    // AudioSpecificConfig for AAC-ELD, 44100 Hz, 2 ch (the ASC the
    // Windows FDK build accepts). CoreAudio's ELD converter
    // REJECTS this cookie ('!dat') in every combination tried and
    // instead derives the configuration from the format ID plus
    // the MPEG-4 object type in mFormatFlags (39 = AAC ELD), so
    // the working combination (flags=39, no cookie) comes first;
    // the others stay as fallbacks for other macOS versions.
    private let eldASC: [UInt8] = [0xF8, 0xE8, 0x50, 0x00]

    private func makeConverter(outDesc: UnsafePointer<AudioStreamBasicDescription>,
                               flags: UInt32, useCookie: Bool) -> AudioConverterRef? {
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
        var st = AudioConverterNew(&inDesc, outDesc, &conv)
        guard st == noErr, let conv = conv else {
            logLine("audio converter (flags=\(flags), cookie=\(useCookie)): AudioConverterNew failed: \(osStatusString(st))")
            return nil
        }
        if useCookie {
            st = eldASC.withUnsafeBytes { raw in
                AudioConverterSetProperty(conv, kAudioConverterDecompressionMagicCookie,
                                          UInt32(eldASC.count), raw.baseAddress!)
            }
            if st != noErr {
                logLine("audio converter (flags=\(flags), cookie=\(useCookie)): magic cookie rejected: \(osStatusString(st))")
                AudioConverterDispose(conv)
                return nil
            }
        }
        logLine("audio converter ready (flags=\(flags), cookie=\(useCookie))")
        return conv
    }

    private func run() {
        logLine("audio: thread up")
        let port: UInt16 = 6022
        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        if sock < 0 {
            logLine("audio disabled: socket() failed")
            return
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
            logLine("audio disabled: bind udp 127.0.0.1:\(port) failed (a stale companion may be holding it)")
            close(sock)
            return
        }

        logLine("audio: udp 127.0.0.1:\(port) bound")
        var outDesc = pcmFormat()
        var converter: AudioConverterRef?
        for (flags, useCookie) in [(UInt32(39), false), (UInt32(39), true), (UInt32(0), false)] {
            converter = makeConverter(outDesc: &outDesc, flags: flags, useCookie: useCookie)
            if converter != nil { break }
        }
        if converter == nil {
            logLine("audio disabled: no working AAC-ELD converter configuration")
            close(sock)
            return
        }

        let status = AudioQueueNewOutput(&outDesc, audioQueueCallback,
                                         Unmanaged.passUnretained(self).toOpaque(),
                                         nil, nil, 0, &queue)
        if status != noErr || queue == nil {
            logLine("audio disabled: AudioQueueNewOutput failed: \(osStatusString(status))")
            close(sock)
            return
        }
        let framesPerBuffer = 480 * 4
        let bytesPerBuffer = framesPerBuffer * 4
        for _ in 0..<8 {
            var buf: AudioQueueBufferRef?
            AudioQueueAllocateBuffer(queue!, UInt32(bytesPerBuffer), &buf)
            if let buf = buf {
                buffers.append(buf)
                inUse.append(false)
            }
        }
        if buffers.isEmpty {
            logLine("audio disabled: AudioQueueAllocateBuffer failed")
            close(sock)
            return
        }
        logLine("audio listening on udp 127.0.0.1:\(port)")

        let feed = UnsafeMutablePointer<AudioFeed>.allocate(capacity: 1)
        feed.initialize(to: AudioFeed())
        defer {
            feed.deinitialize(count: 1)
            feed.deallocate()
        }
        let feedRaw = UnsafeMutableRawPointer(feed)
        let decodeBufSize = 480 * 4
        let decodeBuf = UnsafeMutableRawPointer.allocate(byteCount: decodeBufSize, alignment: 16)
        defer { decodeBuf.deallocate() }

        var pcmAccum = Data()
        var framesDecoded = 0
        var recvBuf = [UInt8](repeating: 0, count: 4096)
        let noDataMarker: [UInt8] = [0x00, 0x68, 0x34, 0x00]
        var lastRecv = Date()
        var gapHandled = false
        var trimCount = 0
        var underrunCount = 0
        var decodeErrCount = 0

        let recvCap = recvBuf.count
        while true {
            let n = recvBuf.withUnsafeMutableBytes { raw in
                recvfrom(sock, raw.baseAddress, recvCap, 0, nil, nil)
            }
            if n < 0 {
                // 1 s timeout tick. A gap of a few seconds means the
                // mirroring session ended; the next session must
                // find the audio pipeline in the same state as a
                // fresh process (a queue/converter left over from
                // the previous session does not recover on its own -
                // that was the "no audio after reconnect" bug), so
                // reset it here, once per gap.
                if framesDecoded > 0 && !gapHandled
                    && Date().timeIntervalSince(lastRecv) > 3 {
                    gapHandled = true
                    logLine("audio: stream gap - resetting the audio pipeline")
                    pcmAccum.removeAll()
                    if let q = queue {
                        AudioQueueReset(q)
                        lock.lock()
                        for i in inUse.indices { inUse[i] = false }
                        lock.unlock()
                        started = false
                    }
                    if let c = converter {
                        AudioConverterDispose(c)
                        converter = nil
                    }
                    for (flags, useCookie) in [(UInt32(39), false), (UInt32(39), true), (UInt32(0), false)] {
                        converter = makeConverter(outDesc: &outDesc, flags: flags, useCookie: useCookie)
                        if converter != nil { break }
                    }
                    if converter == nil {
                        logLine("audio disabled: converter reset failed")
                        return
                    }
                }
                continue
            }
            lastRecv = Date()
            gapHandled = false
            if n <= 4 {
                continue
            }
            let frame = Array(recvBuf[4..<n])
            if frame == noDataMarker {
                continue
            }
            guard let conv = converter else { continue }
            let decoded: Int = frame.withUnsafeBytes { raw in
                feed.pointee.data = UnsafeMutableRawPointer(mutating: raw.baseAddress!)
                feed.pointee.len = frame.count
                var ioFrames: UInt32 = 480
                var abl = AudioBufferList(
                    mNumberBuffers: 1,
                    mBuffers: AudioBuffer(
                        mNumberChannels: 2,
                        mDataByteSize: UInt32(decodeBufSize),
                        mData: decodeBuf))
                let st = AudioConverterFillComplexBuffer(
                    conv, audioInputProc, feedRaw, &ioFrames, &abl, nil)
                if st != noErr {
                    decodeErrCount += 1
                    if decodeErrCount == 1 || decodeErrCount % 500 == 0 {
                        logLine("audio decode error x\(decodeErrCount): \(osStatusString(st))")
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
            if started && inUseCount() == 0 {
                // The queue had nothing left to play when this
                // frame arrived: an audible gap just happened.
                underrunCount += 1
                if underrunCount == 1 || underrunCount % 100 == 0 {
                    logLine("audio: queue underrun x\(underrunCount)")
                }
            }
            if framesDecoded % 5000 == 0 {
                logLine("audio: stats frames=\(framesDecoded) inUse=\(inUseCount()) underruns=\(underrunCount) trims=\(trimCount) decodeErrs=\(decodeErrCount)")
            }
            pcmAccum.append(Data(bytes: decodeBuf, count: decoded))

            while pcmAccum.count >= bytesPerBuffer {
                if inUseCount() >= 6 && pcmAccum.count >= bytesPerBuffer + 1920 {
                    // The sender clock runs slightly fast against
                    // the DAC, so decoded audio piles up over a
                    // long session. Shed one frame (~11 ms) at a
                    // time instead of letting the backlog grow
                    // until whole 43 ms chunks have to drop (the
                    // crackle after long use).
                    pcmAccum.removeFirst(1920)
                    trimCount += 1
                    if trimCount == 1 || trimCount % 100 == 0 {
                        logLine("audio: drift trim x\(trimCount)")
                    }
                    continue
                }
                guard let idx = takeFree() else {
                    // Queue full: drop the oldest chunk rather
                    // than stall the stream.
                    pcmAccum.removeFirst(bytesPerBuffer)
                    break
                }
                let buf = buffers[idx]
                let chunk = pcmAccum.prefix(bytesPerBuffer)
                _ = chunk.withUnsafeBytes { raw in
                    memcpy(buf.pointee.mAudioData, raw.baseAddress!, bytesPerBuffer)
                }
                buf.pointee.mAudioDataByteSize = UInt32(bytesPerBuffer)
                pcmAccum.removeFirst(bytesPerBuffer)
                AudioQueueEnqueueBuffer(queue!, buf, 0, nil)
                if !started {
                    started = true
                    AudioQueueStart(queue!, nil)
                    logLine("audio playback started")
                }
            }
        }
    }
}

// MARK: - Video (raw Annex-B over TCP 6023, VideoToolbox decode)

let videoOutputCallback: VTDecompressionOutputCallback = {
    (refCon, _, status, _, imageBuffer, _, _) in
    guard let refCon = refCon, let imageBuffer = imageBuffer, status == noErr else { return }
    let engine = Unmanaged<VideoEngine>.fromOpaque(refCon).takeUnretainedValue()
    engine.handleDecoded(imageBuffer)
}

final class VideoEngine {
    var onFrame: ((CGImage, Int, Int) -> Void)?
    var onEnd: ((String) -> Void)?

    private var session: VTDecompressionSession?
    private var formatDesc: CMVideoFormatDescription?
    private var curSPS: Data?
    private var curPPS: Data?
    private var ciContext: CIContext?
    private var fed = 0
    private var decoded = 0

    func start() {
        let t = Thread { self.run() }
        t.start()
    }

    private func run() {
        var fd: Int32 = -1
        for _ in 0..<50 {
            fd = socket(AF_INET, SOCK_STREAM, 0)
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = in_port_t(6023).bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc == 0 { break }
            close(fd)
            fd = -1
            usleep(100_000)
        }
        guard fd >= 0 else {
            onEnd?("video: could not connect to the receiver's raw stream (127.0.0.1:6023)")
            return
        }
        logLine("video: connected to raw stream 127.0.0.1:6023")
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var lastAU = Date()
        // NOTE: the receive buffer is a plain [UInt8], not Data.
        // Data keeps slice-relative indices after removeFirst, so
        // subscripting it with a 0-based range traps at runtime
        // (Data._Representation.subscript.getter) - that was the
        // crash that killed the player on its first access unit.
        var pending = [UInt8]()
        var auLen = -1
        var chunk = [UInt8](repeating: 0, count: 65536)
        let chunkCap = chunk.count
        while true {
            let n = chunk.withUnsafeMutableBytes { raw in
                recv(fd, raw.baseAddress, chunkCap, 0)
            }
            if n == 0 {
                onEnd?("video stream ended - exiting")
                return
            }
            if n < 0 {
                if Date().timeIntervalSince(lastAU) > 120 {
                    onEnd?("no video for 120 s - exiting")
                    return
                }
                continue
            }
            pending.append(contentsOf: chunk[0..<n])
            while true {
                if auLen < 0 {
                    if pending.count < 4 { break }
                    auLen = Int(pending[0]) << 24 | Int(pending[1]) << 16
                        | Int(pending[2]) << 8 | Int(pending[3])
                    pending.removeFirst(4)
                }
                if pending.count < auLen { break }
                let au = Array(pending[0..<auLen])
                pending.removeFirst(auLen)
                auLen = -1
                lastAU = Date()
                if fed == 0 {
                    logLine("video: first AU received (\(au.count) bytes)")
                }
                processAU(au)
            }
        }
    }

    // Split an Annex-B access unit into (type, payloadStart, payloadEnd).
    private func annexBNALs(_ bytes: [UInt8]) -> [(type: Int, start: Int, end: Int)] {
        var starts: [(codeStart: Int, payloadStart: Int)] = []
        var i = 0
        while i + 3 < bytes.count {
            if bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1 {
                starts.append((i, i + 3))
                i += 3
            } else if i + 4 < bytes.count && bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 1 {
                starts.append((i, i + 4))
                i += 4
            } else {
                i += 1
            }
        }
        var out: [(type: Int, start: Int, end: Int)] = []
        for (idx, s) in starts.enumerated() {
            let end = idx + 1 < starts.count ? starts[idx + 1].codeStart : bytes.count
            if s.payloadStart < end {
                out.append((type: Int(bytes[s.payloadStart] & 0x1F), start: s.payloadStart, end: end))
            }
        }
        return out
    }

    private func processAU(_ au: [UInt8]) {
        let nals = annexBNALs(au)
        var sps: Data?
        var pps: Data?
        for nal in nals {
            if nal.type == 7 { sps = Data(au[nal.start..<nal.end]) }
            if nal.type == 8 { pps = Data(au[nal.start..<nal.end]) }
        }
        if let sps = sps, let pps = pps {
            if sps != curSPS || pps != curPPS {
                logLine("video: SPS/PPS seen (\(sps.count)/\(pps.count) bytes)")
                curSPS = sps
                curPPS = pps
                rebuildSession()
            }
        }
        guard let session = session, let formatDesc = formatDesc else { return }

        var avcc = Data()
        for nal in nals where nal.type != 7 && nal.type != 8 {
            var len = UInt32(nal.end - nal.start).bigEndian
            avcc.append(Data(bytes: &len, count: 4))
            avcc.append(Data(au[nal.start..<nal.end]))
        }
        if avcc.isEmpty { return }
        fed += 1
        if fed == 1 {
            logLine("video: first frame fed (\(avcc.count) bytes)")
        }

        var blockBuffer: CMBlockBuffer?
        var st = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault, memoryBlock: nil,
            blockLength: avcc.count, blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil, offsetToData: 0, dataLength: avcc.count,
            flags: 0, blockBufferOut: &blockBuffer)
        guard st == noErr, let bb = blockBuffer else { return }
        st = avcc.withUnsafeBytes { raw in
            CMBlockBufferReplaceDataBytes(with: raw.baseAddress!, blockBuffer: bb,
                                          offsetIntoDestination: 0, dataLength: avcc.count)
        }
        guard st == noErr else { return }
        var timing = CMSampleTimingInfo(
            duration: CMTime.invalid, presentationTimeStamp: CMTime.invalid,
            decodeTimeStamp: CMTime.invalid)
        var sampleBuffer: CMSampleBuffer?
        st = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault, dataBuffer: bb,
            formatDescription: formatDesc, sampleCount: 1,
            sampleTimingEntryCount: 1, sampleTimingArray: &timing,
            sampleSizeEntryCount: 1, sampleSizeArray: [avcc.count],
            sampleBufferOut: &sampleBuffer)
        guard st == noErr, let sb = sampleBuffer else { return }
        var info = VTDecodeInfoFlags(rawValue: 0)
        let dst = VTDecompressionSessionDecodeFrame(
            session, sampleBuffer: sb,
            flags: [],
            frameRefcon: nil, infoFlagsOut: &info)
        if fed == 1 {
            logLine("video: first sample submitted (status \(osStatusString(dst)))")
        }
        if dst != noErr && fed <= 2 {
            logLine("video: decode frame failed: \(osStatusString(dst))")
        }
    }

    private func rebuildSession() {
        if let s = session {
            VTDecompressionSessionInvalidate(s)
            session = nil
        }
        formatDesc = nil
        guard let sps = curSPS, let pps = curPPS else { return }
        let descPtr = UnsafeMutablePointer<CMVideoFormatDescription?>.allocate(capacity: 1)
        descPtr.initialize(to: nil)
        defer {
            descPtr.deinitialize(count: 1)
            descPtr.deallocate()
        }
        let st = sps.withUnsafeBytes { sRaw in
            pps.withUnsafeBytes { pRaw in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: kCFAllocatorDefault, parameterSetCount: 2,
                    parameterSetPointers: [
                        sRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        pRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    ],
                    parameterSetSizes: [sps.count, pps.count],
                    nalUnitHeaderLength: 4, formatDescriptionOut: descPtr)
            }
        }
        guard st == noErr, let desc = descPtr.pointee else {
            logLine("video: format description failed: \(osStatusString(st))")
            return
        }
        formatDesc = desc
        let dims = CMVideoFormatDescriptionGetDimensions(desc)
        var record = VTDecompressionOutputCallbackRecord()
        record.decompressionOutputCallback = videoOutputCallback
        record.decompressionOutputRefCon = Unmanaged.passUnretained(self).toOpaque()
        let attrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA,
            kCVPixelBufferCGImageCompatibilityKey: kCFBooleanTrue as Any,
            kCVPixelBufferCGBitmapContextCompatibilityKey: kCFBooleanTrue as Any,
        ]
        var sess: VTDecompressionSession?
        let st2 = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault, formatDescription: desc,
            decoderSpecification: nil, imageBufferAttributes: attrs as CFDictionary,
            outputCallback: &record, decompressionSessionOut: &sess)
        guard st2 == noErr, let sess = sess else {
            logLine("video: VTDecompressionSessionCreate failed: \(osStatusString(st2))")
            return
        }
        session = sess
        logLine("video: decoder ready: \(dims.width)x\(dims.height)")
    }

    func handleDecoded(_ pb: CVPixelBuffer) {
        decoded += 1
        if decoded == 1 || decoded % 900 == 0 {
            logLine("video: frames decoded: \(decoded)")
        }
        if ciContext == nil {
            ciContext = CIContext(options: nil)
            logLine("video: CIContext created")
        }
        let ci = CIImage(cvPixelBuffer: pb)
        guard let cg = ciContext!.createCGImage(ci, from: ci.extent) else {
            if decoded == 1 {
                logLine("video: CGImage creation failed")
            }
            return
        }
        if decoded == 1 {
            logLine("video: first frame ready for display")
        }
        onFrame?(cg, CVPixelBufferGetWidth(pb), CVPixelBufferGetHeight(pb))
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var imageView: NSImageView!
    let video = VideoEngine()
    let audio = AudioEngine()
    var sized = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let rect = NSRect(x: 0, y: 0, width: 420, height: 740)
        window = NSWindow(contentRect: rect,
                          styleMask: [.titled, .closable, .resizable, .miniaturizable],
                          backing: .buffered, defer: false)
        window.title = "MirrorLab-Player"
        window.backgroundColor = .black
        imageView = NSImageView(frame: rect)
        imageView.imageScaling = .scaleProportionallyUpOrDown
        imageView.autoresizingMask = [.width, .height]
        window.contentView = imageView
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        video.onFrame = { [weak self] cg, w, h in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.imageView.image = NSImage(cgImage: cg, size: NSSize(width: w, height: h))
                if !self.sized {
                    self.sized = true
                    self.fitWindow(w: w, h: h)
                }
            }
        }
        video.onEnd = { reason in
            logLine(reason)
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
        video.start()
        audio.start()
        logLine("MirrorLab-Player (macOS) 1.3 - waiting for the receiver's streams")
    }

    private func fitWindow(w: Int, h: Int) {
        let scale = min(1100.0 / CGFloat(w), 800.0 / CGFloat(h), 1.0)
        let cw = max(320, CGFloat(w) * scale)
        let ch = max(240, CGFloat(h) * scale)
        window.setContentSize(NSSize(width: cw, height: ch))
        window.center()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

let appDelegate = AppDelegate()
let app = NSApplication.shared
app.delegate = appDelegate
app.setActivationPolicy(.regular)
app.run()
