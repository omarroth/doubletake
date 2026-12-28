package airplay

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	aeadchacha20poly1305 "github.com/aead/chacha20poly1305"
)

// AudioCodec identifies the codec used for audio streaming.
type AudioCodec int

type mediaSecurityMode int
type audioChaChaNonceMode int
type audioChaChaAADMode int

const (
	AudioCodecALAC   AudioCodec = 2 // ct=2, spf=352, audioFormat=0x40000
	AudioCodecAACELD AudioCodec = 8 // ct=8, spf=480, audioFormat=0x1000000

	mediaSecurityLegacyAES mediaSecurityMode = iota
	mediaSecurityChaCha

	audioChaChaNonceCounter audioChaChaNonceMode = iota
	audioChaChaNonceSeq
	audioChaChaNonceSeqZeroBased
	audioChaChaNonceRTP

	audioChaChaAADNone audioChaChaAADMode = iota
	audioChaChaAADRTPHeader
	audioChaChaAADTimestampSSRC

	audioChaChaNonceSize = 8

	audioSyncPayloadTypeNTP = 0xd4
	audioSyncPayloadTypePTP = 0xd7
	audioDataPayloadType    = 0x60
	audioREDPayloadType     = 0x61
	audioRedundancyCount    = 2

	// The RTP packet handler uses a 0x5c0-byte packet buffer. Keep the complete
	// UDP datagram within that bound, which also avoids IPv4 fragmentation on a
	// standard 1500-byte MTU. RFC 2198 history is reduced when it does not fit.
	maximumAudioRTPDatagramBytes = 1472

	// AirPlay receivers report missing audio on the control socket with the
	// classic RTP retransmit request/response payload types. Retain a bounded
	// 512-packet retransmission history.
	audioRetransmitRequestPayloadType  = 0xd5
	audioRetransmitResponsePayloadType = 0xd6
	audioRetransmitHistoryPackets      = 512

	// Timestamped capture can absorb a short scheduler stall without losing raw
	// PCM. This queue has no minimum threshold, so it does not add steady-state
	// latency; source PTS still decides whether a recovered frame is timely.
	audioCaptureStallBuffer = 250 * time.Millisecond
	audioPulseDeviceBuffer  = 50 * time.Millisecond

	// A diagnostic tone can reach speakers whose receiver resets to full volume
	// when an AirPlay session starts. Keep it safely below full scale: 0.01
	// linear amplitude is approximately -40 dBFS.
	audioTestToneVolume = "0.01"
)

// ErrAACELDUnavailable means the FDK-AAC encoder was omitted at build time, or
// its runtime library is missing or lacks AAC-ELD. Video remains usable without audio.
var ErrAACELDUnavailable = errors.New("AAC-ELD encoder is unavailable")

func newAudioChaCha64AEAD(key []byte) (cipher.AEAD, error) {
	return aeadchacha20poly1305.NewCipher(key)
}

func useAudioRedundancy(codec AudioCodec) bool {
	return codec == AudioCodecALAC || codec == AudioCodecAACELD
}

func defaultAudioChaChaNonceMode() audioChaChaNonceMode {
	return audioChaChaNonceCounter
}

func defaultAudioChaChaAADMode() audioChaChaAADMode {
	return audioChaChaAADTimestampSSRC
}

// Info returns SETUP parameters for the supported mirrored-audio codec.
func (c AudioCodec) Info() (ct int64, spf int64, audioFormat int64, latencyMin int64, latencyMax int64, latencySamples uint32) {
	latency := targetLatencySamples44k1()
	if c == AudioCodecAACELD {
		return int64(AudioCodecAACELD), 480, 0x1000000, 0, int64(latency), latency
	}
	return 2, 352, 0x40000, 0, int64(latency), latency
}

func audioLatencySamplesForCodec(ct byte, override uint32) uint32 {
	if override > 0 {
		return override
	}
	_ = ct
	return targetLatencySamples44k1()
}

// AudioCapture manages audio capture via GStreamer and local ALAC encoding.
type AudioCapture struct {
	encodedFrames   audioEncodedFrameReader
	outputVolume    *capturedOutputVolume
	stopShared      func()
	pcmPipe         io.ReadCloser
	pcmFrames       audioPCMFrameReader
	finite          bool
	cancel          context.CancelFunc
	waitCh          chan struct{}
	waitErr         error
	stopOnce        sync.Once
	codec           AudioCodec
	alac            *alacEncoder
	pcmLevelFrames  uint64
	pcmSamples      uint64
	pcmClipped      uint64
	pcmZero         uint64
	pcmSquared      uint64
	pcmPeak         int32
	pcmPrevious     [audioChannels]int32
	pcmHavePrevious bool
	pcmMaxStep      [audioChannels]int32
	pcmLargeSteps   [audioChannels]uint64
	pcmSilentFrames uint64
	pcmZeroRun      uint64
	pcmMaxZeroRun   uint64
	eldMu           sync.Mutex
	eld             *eldEncoder
}

var audioTimestampFallbackWarning sync.Once

func supportsTimestampedAudioOutput() bool {
	for _, element := range []string{"audiobuffersplit", "rtpL16pay", "rtponviftimestamp", "rtpstreampay"} {
		if !hasGstElement(element) {
			return false
		}
	}
	return true
}

func audioCaptureFragmentTime(codec AudioCodec) time.Duration {
	_, codecSPF, _, _, _, _ := codec.Info()
	// Pulse properties use whole microseconds. Round up so the requested source
	// callback never contains less than one codec frame.
	microseconds := (codecSPF*int64(time.Second/time.Microsecond) + audioSampleRate - 1) / audioSampleRate
	return time.Duration(microseconds) * time.Microsecond
}

func pulseMonitorSourceArgs(monitor string, codec AudioCodec) []string {
	fragmentTime := audioCaptureFragmentTime(codec)
	return []string{
		"pulsesrc",
		fmt.Sprintf("device=%s", monitor),
		// The timestamped downstream queue carries the longer scheduler-stall
		// reserve. Keep Pulse's device ring short so its callback batching does
		// not consume the receiver's playout lead before Go can send the frames.
		fmt.Sprintf("buffer-time=%d", audioPulseDeviceBuffer/time.Microsecond),
		fmt.Sprintf("latency-time=%d", fragmentTime/time.Microsecond),
	}
}

func selectAudioMonitorSource(hasPulse bool, monitor string, hasPipeWire bool, codec AudioCodec) ([]string, string) {
	// Pulse-on-PipeWire keeps a hardware monitor active while its sink is
	// suspended. That gives the sender silent frames immediately and lets later
	// playback enter the same stream. A pipewiresrc attached directly to the
	// suspended sink can remain idle permanently.
	if hasPulse && monitor != "" {
		return pulseMonitorSourceArgs(monitor, codec), "pulse"
	}
	if hasPipeWire {
		return []string{"pipewiresrc", "client-name=doubletake"}, "pipewire"
	}
	return nil, ""
}

func appendPCMConversion(args []string, timestamped bool) []string {
	format := "S16LE"
	if timestamped {
		// RTP L16 is network byte order. The framed reader restores S16LE before
		// handing samples to either local AirPlay encoder.
		format = "S16BE"
	}
	return append(args,
		"!", "audioconvert",
		"!", "audioresample",
		"!", fmt.Sprintf("audio/x-raw,rate=%d,channels=%d,format=%s,layout=interleaved", audioSampleRate, audioChannels, format),
	)
}

func audioCapturePipelineArgs(srcArgs []string, codec AudioCodec, timestamped bool) []string {
	_, codecSPF, _, _, _, _ := codec.Info()
	args := appendPCMConversion(append([]string{"--quiet"}, srcArgs...), timestamped)
	if timestamped {
		// The real-time sender is normally driven by one source callback per
		// codec frame. Give the Go side that same boundary instead of splitting a
		// sound-server buffer into smaller RTP packets and reconstructing a frame.
		args = append(args,
			"!", "audiobuffersplit", fmt.Sprintf("output-buffer-duration=%d/%d", codecSPF, audioSampleRate),
			"strict-buffer-size=true",
		)
		return appendTimestampedPCMOutput(args, codecSPF)
	} else {
		// The compatibility fallback has no source PTS with which to recognize a
		// backlog. Retain its small downstream-leaky queue so a stalled reader
		// cannot turn into permanent audio lag.
		args = append(args,
			"!", "queue", "max-size-buffers=2", "max-size-bytes=0", "max-size-time=0", "leaky=downstream",
		)
	}
	return append(args, "!", "fdsink", "fd=1", "sync=false", "async=false")
}

func appendTimestampedPCMOutput(args []string, codecSPF int64) []string {
	// Bound PCM retained during encoder or network stalls and keep a normal
	// codec frame within one packet. The reader also handles partial packets.
	maxPacketTime := (codecSPF*int64(time.Second) + audioSampleRate - 1) / audioSampleRate
	return append(args,
		"!", "queue", "max-size-buffers=0", "max-size-bytes=0",
		fmt.Sprintf("max-size-time=%d", audioCaptureStallBuffer), "leaky=no",
		"!", "rtpL16pay", "pt=96", "mtu=60000", "timestamp-offset=0", "seqnum-offset=0",
		// RTP follows the number of PCM samples. ONVIF preserves source PTS.
		"perfect-rtptime=true", fmt.Sprintf("max-ptime=%d", maxPacketTime),
		"!", "rtponviftimestamp", "ntp-offset=-1", "set-e-bit=false", "set-t-bit=false",
		"!", "rtpstreampay",
		"!", "fdsink", "fd=1", "sync=false", "async=false",
	)
}

func audioTestToneSourceArgs(codecSPF int64) []string {
	return []string{
		"audiotestsrc", "wave=sine", "freq=440", "volume=" + audioTestToneVolume,
		"is-live=true", fmt.Sprintf("samplesperbuffer=%d", codecSPF),
	}
}

// StartAudioCapture monitors the default local audio output. Test mode
// generates a tone without creating or connecting to a sound-server output.
func StartAudioCapture(ctx context.Context, testTone bool, codec AudioCodec) (*AudioCapture, error) {
	return StartAudioCaptureWithSource(ctx, testTone, codec, DefaultAudioSource)
}

// StartAudioCaptureWithSource captures the selected audio route. An empty
// source monitors the default local output.
func StartAudioCaptureWithSource(ctx context.Context, testTone bool, codec AudioCodec, source AudioSource) (*AudioCapture, error) {
	if err := ValidateAudioSource(string(source)); err != nil {
		return nil, err
	}
	if source == "" {
		source = DefaultAudioSource
	}
	captureCtx, cancel := context.WithCancel(ctx)
	if codec != AudioCodecALAC && codec != AudioCodecAACELD {
		cancel()
		return nil, fmt.Errorf("unsupported audio codec %d", codec)
	}
	if !HasInProcessGStreamer() {
		capture, err := startNativeAudio(captureCtx, cancel, testTone, codec, source)
		if err != nil {
			cancel()
		}
		return capture, err
	}
	_, codecSPF, _, _, _, _ := codec.Info()

	var releaseOutput func()
	started := false
	defer func() {
		if !started && releaseOutput != nil {
			releaseOutput()
		}
	}()
	// Detect audio source
	var srcArgs []string
	var outputVolume *capturedOutputVolume
	if testTone {
		srcArgs = audioTestToneSourceArgs(codecSPF)
		dbg("[AUDIO] using test tone (440 Hz sine wave, volume=%s, live, spf=%d)", audioTestToneVolume, codecSPF)
	} else if runtime.GOOS == "windows" {
		if source != AudioSourceMonitor || !hasGstElement("wasapi2src") {
			cancel()
			return nil, fmt.Errorf("Windows desktop audio requires the monitor route and GStreamer wasapi2src")
		}
		srcArgs = []string{"wasapi2src", "loopback=true", "low-latency=true"}
	} else if runtime.GOOS == "darwin" {
		if source != AudioSourceMonitor {
			cancel()
			return nil, fmt.Errorf("macOS desktop audio uses the monitor route")
		}
		srcArgs = []string{"appsrc", "name=doubletake-system-audio", "is-live=true", "format=time", "do-timestamp=true",
			"caps=audio/x-raw,format=F32LE,rate=48000,channels=2,layout=interleaved"}
	} else {
		hasPipeWireSource := hasGstElement("pipewiresrc")
		hasPulseSource := hasGstElement("pulsesrc")
		monitor := ""
		if source == AudioSourceOutput {
			if !hasPulseSource {
				cancel()
				return nil, fmt.Errorf("dedicated audio output requires GStreamer pulsesrc")
			}
			var err error
			monitor, releaseOutput, err = sharedAudioOutput.acquire(captureCtx)
			if err != nil {
				cancel()
				return nil, err
			}
		} else if hasPulseSource {
			monitor = detectPulseMonitor(captureCtx)
		}
		var backend string
		srcArgs, backend = selectAudioMonitorSource(hasPulseSource, monitor, hasPipeWireSource, codec)
		switch backend {
		case "pulse":
			outputVolume = &capturedOutputVolume{sink: strings.TrimSuffix(monitor, ".monitor"), alreadyApplied: source == AudioSourceOutput}
			fragmentTime := audioCaptureFragmentTime(codec)
			dbg("[AUDIO] using pulsesrc device=%s (buffer=%s fragment=%s)",
				monitor, audioPulseDeviceBuffer, fragmentTime)
		case "pipewire":
			dbg("[AUDIO] using default pipewiresrc")
		default:
			cancel()
			return nil, fmt.Errorf("no audio source available (need pulsesrc or pipewiresrc)")
		}
	}

	ac := &AudioCapture{
		cancel:       cancel,
		waitCh:       make(chan struct{}),
		codec:        codec,
		outputVolume: outputVolume,
	}
	if codec == AudioCodecALAC {
		ac.alac = &alacEncoder{}
		dbg("[AUDIO] using compressed ALAC")
	} else if codec == AudioCodecAACELD {
		var err error
		ac.eld, err = newELDEncoder()
		if err != nil {
			cancel()
			return nil, err
		}
	}

	timestamped := supportsTimestampedAudioOutput()
	if !timestamped {
		audioTimestampFallbackWarning.Do(func() {
			log.Printf("[AUDIO] warning: GStreamer RTP/ONVIF timestamp elements are unavailable; using read-time audio clock fallback")
		})
	}
	gstArgs := audioCapturePipelineArgs(srcArgs, codec, timestamped)
	dbg("[AUDIO] PCM capture graph: %s", strings.Join(gstArgs, " "))
	pipeline, err := launchAudioPipeline(captureCtx, gstArgs, !testTone && runtime.GOOS == "darwin")
	if err != nil {
		if ac.eld != nil {
			ac.eld.Close()
		}
		cancel()
		return nil, fmt.Errorf("start audio capture: %w", err)
	}
	ac.pcmPipe = pipeline.stdout
	if timestamped {
		ac.pcmFrames = newRTPL16PCMFrameReader(pipeline.stdout)
	}
	go func() {
		ac.waitErr = <-pipeline.waitResult
		if releaseOutput != nil {
			releaseOutput()
		}
		close(ac.waitCh)
	}()

	started = true
	return ac, nil
}

// ReadFrame reads one encoded audio frame. Timestamp-aware callers should use
// ReadFrameAt so the sample's capture time remains attached to its RTP epoch.
func (ac *AudioCapture) ReadFrame(buf []byte) (int, error) {
	n, _, err := ac.ReadFrameAt(buf)
	return n, err
}

// ReadFrameAt reads one encoded audio frame and returns the source PTS of its
// first sample. PTS is zero only for the transparent unframed fallback.
func (ac *AudioCapture) ReadFrameAt(buf []byte) (int, time.Time, error) {
	n, position, err := ac.readFramePosition(buf)
	return n, position.PTS, err
}

func (ac *AudioCapture) readFramePosition(buf []byte) (int, audioPCMFramePosition, error) {
	if ac.encodedFrames != nil {
		return ac.encodedFrames.readEncodedFrame(buf)
	}
	_, codecSPF, _, _, _, _ := ac.codec.Info()
	pcm := make([]byte, int(codecSPF)*audioBytesPerSampleFrame)
	position, err := ac.readPCMFramePosition(pcm)
	if err != nil {
		return 0, audioPCMFramePosition{}, err
	}
	if ac.codec == AudioCodecAACELD {
		ac.eldMu.Lock()
		defer ac.eldMu.Unlock()
		if ac.eld == nil {
			return 0, audioPCMFramePosition{}, io.EOF
		}
		n, err := ac.eld.Encode(pcm, buf)
		return n, position, err
	}
	if ac.alac == nil {
		ac.alac = &alacEncoder{}
	}
	n := ac.alac.Encode(buf, pcm)
	return n, position, nil
}

func (ac *AudioCapture) readPCMFramePosition(pcm []byte) (audioPCMFramePosition, error) {
	if !ac.finite {
		select {
		case <-ac.waitCh:
			if ac.waitErr != nil {
				return audioPCMFramePosition{}, fmt.Errorf("audio capture exited: %w", ac.waitErr)
			}
			return audioPCMFramePosition{}, io.EOF
		default:
		}
	}

	var position audioPCMFramePosition
	var err error
	if ac.pcmFrames != nil {
		if positioned, ok := ac.pcmFrames.(audioPCMFramePositionReader); ok {
			position, err = positioned.ReadPCMFramePosition(pcm)
		} else {
			position.PTS, err = ac.pcmFrames.ReadPCMFrame(pcm)
		}
	} else {
		_, err = io.ReadFull(ac.pcmPipe, pcm)
	}
	if err != nil {
		return audioPCMFramePosition{}, err
	}
	if DebugMode() {
		ac.recordPCMLevels(pcm)
	}
	return position, nil
}

func (ac *AudioCapture) recordPCMLevels(pcm []byte) {
	for offset := 0; offset+audioBytesPerSampleFrame <= len(pcm); offset += audioBytesPerSampleFrame {
		silent := true
		for channel := 0; channel < audioChannels; channel++ {
			sampleOffset := offset + channel*audioBytesPerSample
			sample := int32(int16(binary.LittleEndian.Uint16(pcm[sampleOffset : sampleOffset+audioBytesPerSample])))
			level := sample
			if level < 0 {
				level = -level
			}
			ac.pcmPeak = max(ac.pcmPeak, level)
			if level >= 32767 {
				ac.pcmClipped++
			}
			if sample == 0 {
				ac.pcmZero++
			} else {
				silent = false
			}
			if ac.pcmHavePrevious {
				step := sample - ac.pcmPrevious[channel]
				if step < 0 {
					step = -step
				}
				ac.pcmMaxStep[channel] = max(ac.pcmMaxStep[channel], step)
				if step >= 8192 {
					ac.pcmLargeSteps[channel]++
				}
			}
			ac.pcmPrevious[channel] = sample
			ac.pcmSquared += uint64(int64(sample) * int64(sample))
			ac.pcmSamples++
		}
		ac.pcmHavePrevious = true
		if silent {
			ac.pcmSilentFrames++
			ac.pcmZeroRun++
			ac.pcmMaxZeroRun = max(ac.pcmMaxZeroRun, ac.pcmZeroRun)
		} else {
			ac.pcmZeroRun = 0
		}
	}
	ac.pcmLevelFrames++
	if ac.pcmLevelFrames < 125 {
		return
	}
	rms := int(math.Round(math.Sqrt(float64(ac.pcmSquared) / float64(ac.pcmSamples))))
	dbg("[AUDIO-CAPTURE] levels peak=%d/32768 rms=%d/32768 zero=%d/%d clipped=%d/%d silent-frames=%d/%d longest-silence=%d samples max-step=%d/%d large-step=%d/%d",
		ac.pcmPeak, rms, ac.pcmZero, ac.pcmSamples, ac.pcmClipped, ac.pcmSamples,
		ac.pcmSilentFrames, ac.pcmSamples/audioChannels, ac.pcmMaxZeroRun,
		ac.pcmMaxStep[0], ac.pcmMaxStep[1], ac.pcmLargeSteps[0], ac.pcmLargeSteps[1])
	ac.pcmLevelFrames = 0
	ac.pcmSamples = 0
	ac.pcmClipped = 0
	ac.pcmZero = 0
	ac.pcmSquared = 0
	ac.pcmPeak = 0
	ac.pcmMaxStep = [audioChannels]int32{}
	ac.pcmLargeSteps = [audioChannels]uint64{}
	ac.pcmSilentFrames = 0
	ac.pcmMaxZeroRun = ac.pcmZeroRun
}

// DrainStale discards any PCM that buffered in the OS pipe between capture
// start and the first read. The capture pipeline starts producing audio
// immediately, but streaming does not begin until the first video frame is
// sent; during that gap the kernel pipe accumulates a FIFO backlog that would
// otherwise be read in order forever, leaving every frame permanently stale and
// audio lagging video. Draining once just before the read loop starts streaming
// from the freshest sample. It removes whatever backlog actually accumulated —
// no fixed latency value is assumed.
func (ac *AudioCapture) DrainStale() {
	if ac.encodedFrames != nil {
		return // framed fan-out retains source PTS; StreamAudio drops stale frames
	}
	if ac.pcmFrames != nil {
		// RFC4571 is a framed stream; arbitrary byte reads would corrupt it. The
		// timestamp-aware media loop catches up by discarding whole codec frames.
		return
	}
	type deadlineReader interface {
		SetReadDeadline(t time.Time) error
	}
	dr, ok := ac.pcmPipe.(deadlineReader)
	if !ok {
		return
	}
	buf := make([]byte, 32*1024)
	var discarded int
	for {
		// Re-arm a short idle timeout each read: while a backlog exists, reads
		// return buffered data immediately; once the pipe is empty the read
		// blocks and this deadline fires before the next live frame (~8ms)
		// arrives, ending the drain. This is a poll timeout, not a latency.
		if err := dr.SetReadDeadline(time.Now().Add(2 * time.Millisecond)); err != nil {
			break
		}
		n, err := ac.pcmPipe.Read(buf)
		discarded += n
		if err != nil {
			break
		}
	}
	// Restore blocking reads for steady-state streaming.
	_ = dr.SetReadDeadline(time.Time{})
	if discarded > 0 {
		const bytesPerSecond = 44100 * 2 * 2 // 44.1kHz, stereo, S16LE
		dbg("[AUDIO] drained %d bytes (~%.0fms) of startup backlog before streaming",
			discarded, float64(discarded)/bytesPerSecond*1000)
	}
}

func (ac *AudioCapture) Stop() {
	ac.stopOnce.Do(ac.stop)
}

func (ac *AudioCapture) stop() {
	if ac.stopShared != nil {
		ac.stopShared()
		return
	}
	if ac.cancel != nil {
		ac.cancel()
	}
	if ac.pcmPipe != nil {
		ac.pcmPipe.Close()
	}
	<-ac.waitCh
	ac.eldMu.Lock()
	if ac.eld != nil {
		ac.eld.Close()
		ac.eld = nil
	}
	ac.eldMu.Unlock()
}

// encodeALACVerbatim produces a verbatim (uncompressed) ALAC frame from
// interleaved S16LE PCM data. This is the simplest ALAC encoding mode —
// the frame contains raw samples with a minimal bit-level header.
//
// ALAC verbatim frame format (stereo, 16-bit):
//
//	tag(3)            = 1 (TYPE_CPE for stereo)
//	elementInstance(4)= 0
//	unused(12)        = 0
//	hasSize(1)        = 1 (include the packet's 32-bit sample count)
//	extraBytes(2)     = 0 (16-bit, no shift)
//	verbatim(1)       = 1
//	numSamples(32)    = frameSize
//	for each sample:
//	    left(16)      = big-endian signed 16-bit
//	    right(16)     = big-endian signed 16-bit
//	endTag(3)         = 7 (TYPE_END)
func encodeALACVerbatim(out, pcm []byte, frameSize, channels, bitDepth int) int {
	// Bit-level writer using a byte buffer
	var bw bitWriter
	bw.init(out)

	// Element header
	if channels == 2 {
		bw.write(1, 3) // TYPE_CPE (channel pair element)
	} else {
		bw.write(0, 3) // TYPE_SCE (single channel element)
	}
	bw.write(0, 4)  // elementInstanceTag
	bw.write(0, 12) // unused

	bw.write(1, 1) // hasSize = 1
	bw.write(0, 2) // extraBytes = 0 (16-bit)
	bw.write(1, 1) // verbatim = 1

	bw.write(uint32(frameSize), 32) // numSamples

	// Write raw samples: S16LE PCM → big-endian 16-bit
	for i := 0; i < frameSize*channels; i++ {
		off := i * 2
		// Read S16LE sample
		sample := uint16(pcm[off]) | uint16(pcm[off+1])<<8
		bw.write(uint32(sample), uint32(bitDepth))
	}

	// End tag
	bw.write(7, 3) // TYPE_END

	return bw.flush()
}

// bitWriter writes bits MSB-first into a byte buffer.
type bitWriter struct {
	buf    []byte
	pos    int    // byte position
	bitBuf uint32 // accumulated bits
	bitPos int    // number of bits in bitBuf (0-32)
}

func (w *bitWriter) init(buf []byte) {
	w.buf = buf
	w.pos = 0
	w.bitBuf = 0
	w.bitPos = 0
}

func (w *bitWriter) write(val uint32, nbits uint32) {
	// Write nbits (MSB first) from val
	for nbits > 0 {
		space := uint32(8 - w.bitPos)
		if nbits <= space {
			w.bitBuf |= (val & ((1 << nbits) - 1)) << (space - nbits)
			w.bitPos += int(nbits)
			if w.bitPos == 8 {
				w.buf[w.pos] = byte(w.bitBuf)
				w.pos++
				w.bitBuf = 0
				w.bitPos = 0
			}
			return
		}
		// Fill remaining space in current byte
		shift := nbits - space
		w.bitBuf |= (val >> shift) & ((1 << space) - 1)
		w.buf[w.pos] = byte(w.bitBuf)
		w.pos++
		w.bitBuf = 0
		w.bitPos = 0
		nbits = shift
		val &= (1 << shift) - 1
	}
}

func (w *bitWriter) flush() int {
	if w.bitPos > 0 {
		w.buf[w.pos] = byte(w.bitBuf)
		w.pos++
	}
	return w.pos
}

// detectPulseMonitor finds the default PulseAudio sink's monitor source name.
func detectPulseMonitor(ctx context.Context) string {
	sinkName, err := defaultPulseSink(ctx, runPulseCommand)
	if err != nil {
		dbg("[AUDIO] default output lookup failed: %v", err)
		return ""
	}
	return sinkName + ".monitor"
}

type audioPacketHistoryEntry struct {
	valid  bool
	seq    uint16
	packet []byte
}

// AudioStream manages the RTP audio channel to the AirPlay receiver.
type AudioStream struct {
	conn               net.PacketConn // local UDP socket for sending audio
	ctrlConn           net.PacketConn // control port for sync/resend
	remoteAddr         *net.UDPAddr   // receiver's audio data address
	ctrlAddr           *net.UDPAddr   // receiver's audio control address
	rtpTime            uint32
	ssrc               uint32
	cipher             cipher.Block // AES-128 for audio encryption (nil = no encryption)
	aesIV              []byte       // 16-byte IV for AES-CBC
	chachaCipher       cipher.AEAD  // ChaCha20-Poly1305 for modern Apple receivers
	securityMode       mediaSecurityMode
	chachaNonce        uint64
	chachaNonceMode    audioChaChaNonceMode
	chachaAADMode      audioChaChaAADMode
	rfc2198            bool
	ct                 byte   // AirPlay compression type (2=ALAC, 8=AAC-ELD)
	spf                uint16 // samples per frame
	latencySamples     uint32 // audio latency in samples (for sync packets)
	adaptiveLatency    bool
	latencyTiers       []uint32 // safest/highest latency first
	latencyTier        int
	latencyChanged     chan struct{}
	performanceReports []audioPerformanceReport
	mu                 sync.Mutex
	historyMu          sync.RWMutex
	markFirstPacket    bool
	announceFlags      uint16
	directPlayout      bool
	packetHistory      [audioRetransmitHistoryPackets]audioPacketHistoryEntry
}

func (as *AudioStream) currentLatencySamples() uint32 {
	as.mu.Lock()
	latency := as.latencySamples
	as.mu.Unlock()
	return latency
}

// AudioCodec returns the codec negotiated for this mirror session.
func (s *MirrorSession) AudioCodec() AudioCodec {
	if s == nil || s.audioStream == nil {
		return AudioCodecALAC
	}
	return AudioCodec(s.audioStream.ct)
}

// setupAudioStream creates the audio RTP stream state.
// Real AirPlay senders use two separate UDP sockets for audio:
//   - ctrlConn: the declared controlPort socket → sends sync/control to receiver's controlPort
//   - dataConn: a separate socket at controlPort+1 → sends audio data to receiver's dataPort
func (c *AirPlayClient) setupAudioStream(dataPort, controlPort int, aesKey, aesIV, chachaKey []byte, securityMode mediaSecurityMode, ct byte, latencyOverride uint32, rfc2198 bool, latencyTiers []uint32, ctrlConn, dataConn net.PacketConn) (*AudioStream, error) {
	remoteAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(c.sessionPeerHost(), fmt.Sprintf("%d", dataPort)))
	if err != nil {
		return nil, fmt.Errorf("resolve audio remote: %w", err)
	}

	ctrlAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(c.sessionPeerHost(), fmt.Sprintf("%d", controlPort)))
	if err != nil {
		return nil, fmt.Errorf("resolve audio control remote: %w", err)
	}

	dataLocalPort := dataConn.LocalAddr().(*net.UDPAddr).Port
	ctrlLocalPort := ctrlConn.LocalAddr().(*net.UDPAddr).Port

	var block cipher.Block
	if len(aesKey) == 16 {
		block, err = aes.NewCipher(aesKey)
		if err != nil {
			dataConn.Close()
			return nil, fmt.Errorf("aes cipher: %w", err)
		}
	}

	var aead cipher.AEAD
	if securityMode == mediaSecurityChaCha {
		aead, err = newAudioChaCha64AEAD(chachaKey)
		if err != nil {
			dataConn.Close()
			return nil, fmt.Errorf("audio chacha cipher: %w", err)
		}
	}

	_, codecSPF, _, _, _, _ := AudioCodec(ct).Info()
	spf := uint16(codecSPF)
	latencySamples := audioLatencySamplesForCodec(ct, latencyOverride)

	// Mirroring audio RTP uses SSRC=0.

	as := &AudioStream{
		conn:            dataConn, // separate socket for audio data
		ctrlConn:        ctrlConn, // declared control port for sync
		remoteAddr:      remoteAddr,
		ctrlAddr:        ctrlAddr,
		rtpTime:         0,
		ssrc:            0,
		cipher:          block,
		aesIV:           aesIV,
		chachaCipher:    aead,
		securityMode:    securityMode,
		chachaNonceMode: defaultAudioChaChaNonceMode(),
		chachaAADMode:   defaultAudioChaChaAADMode(),
		rfc2198:         rfc2198,
		ct:              ct,
		spf:             spf,
		latencySamples:  latencySamples,
		adaptiveLatency: len(latencyTiers) > 0,
		latencyTiers:    append([]uint32(nil), latencyTiers...),
	}
	if as.adaptiveLatency {
		as.latencyChanged = make(chan struct{}, 1)
	}

	securityName := "none"
	switch {
	case aead != nil:
		securityName = "chacha20-poly1305-64x64"
	case block != nil:
		securityName = "aes-128-cbc"
	}

	dbg("[AUDIO] stream setup: dataPort=%d controlPort=%d ct=%d spf=%d ssrc=0x%08x security=%s",
		dataPort, controlPort, ct, spf, as.ssrc, securityName)
	if aead != nil {
		dbg("[AUDIO] chacha config: nonce=%s aad=%s",
			as.chachaNonceMode.String(), as.chachaAADMode.String())
	}
	if latencyOverride > 0 {
		dbg("[AUDIO] audio latency: %d samples", latencySamples)
	}
	if as.adaptiveLatency {
		dbg("[AUDIO] dynamic latency profile enabled: maximum=%v minimum=%v tiers=%d",
			audioLatencyDuration(as.latencyTiers[0]), audioLatencyDuration(as.latencyTiers[len(as.latencyTiers)-1]), len(as.latencyTiers))
	}
	dbg("[AUDIO] local ports: data=%d (→remote %d) ctrl=%d (→remote %d)",
		dataLocalPort, dataPort, ctrlLocalPort, controlPort)

	return as, nil
}

func (m audioChaChaNonceMode) String() string {
	switch m {
	case audioChaChaNonceSeq:
		return "seq"
	case audioChaChaNonceSeqZeroBased:
		return "seq0"
	case audioChaChaNonceRTP:
		return "rtp"
	default:
		return "counter"
	}
}

func (m audioChaChaAADMode) String() string {
	switch m {
	case audioChaChaAADRTPHeader:
		return "rtp-header"
	case audioChaChaAADTimestampSSRC:
		return "timestamp-ssrc"
	default:
		return "none"
	}
}

func (as *AudioStream) nextAudioChaChaNonce(seq uint16, rtpTime uint32, reuse *uint64) (uint64, [audioChaChaNonceSize]byte) {
	var value uint64
	if reuse != nil {
		value = *reuse
	} else {
		switch as.chachaNonceMode {
		case audioChaChaNonceSeq:
			value = uint64(seq)
		case audioChaChaNonceSeqZeroBased:
			if seq > 0 {
				value = uint64(seq - 1)
			}
		case audioChaChaNonceRTP:
			value = uint64(rtpTime)
		default:
			value = as.chachaNonce
			as.chachaNonce++
		}
	}
	var nonce [audioChaChaNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[:], value)
	return value, nonce
}

func (as *AudioStream) audioChaChaAAD(header []byte, rtpTime uint32) []byte {
	switch as.chachaAADMode {
	case audioChaChaAADRTPHeader:
		return header
	case audioChaChaAADTimestampSSRC:
		// The authenticated data consists of the serialized timestamp and SSRC:
		// eight bytes beginning two bytes into the ten-byte audio-data header
		// (the RTP header without V/PT).
		return header[4:12]
	default:
		return nil
	}
}

type audioREDFrame struct {
	payload []byte
	rtpTime uint32
}

// composeAudioREDPayload builds the RFC 2198 payload used by receivers which
// advertise that redundancy format. The newest previous frames are preferred,
// then serialized in chronological order before the current frame.
func composeAudioREDPayload(primary []byte, primaryRTP uint32, previous []audioREDFrame, maximumPayloadBytes int) []byte {
	selected := make([]audioREDFrame, 0, audioRedundancyCount)
	used := 1 + len(primary)
	for index := len(previous) - 1; index >= 0 && len(selected) < audioRedundancyCount; index-- {
		frame := previous[index]
		offset := primaryRTP - frame.rtpTime
		if offset > 0x3fff || len(frame.payload) > 0x3ff || used+4+len(frame.payload) > maximumPayloadBytes {
			break
		}
		selected = append(selected, frame)
		used += 4 + len(frame.payload)
	}
	for left, right := 0, len(selected)-1; left < right; left, right = left+1, right-1 {
		selected[left], selected[right] = selected[right], selected[left]
	}

	payload := make([]byte, 0, used)
	for _, frame := range selected {
		offset := primaryRTP - frame.rtpTime
		length := len(frame.payload)
		payload = append(payload,
			0x80|audioDataPayloadType,
			byte(offset>>6),
			byte((offset&0x3f)<<2)|byte(length>>8),
			byte(length),
		)
	}
	payload = append(payload, audioDataPayloadType)
	for _, frame := range selected {
		payload = append(payload, frame.payload...)
	}
	return append(payload, primary...)
}

// audioREDHeaderLength returns the clear RFC 2198 header prefix. Receivers
// must parse this prefix before they can locate and decrypt the compound codec
// payload, so it is deliberately outside the encrypted region.
func audioREDHeaderLength(payload []byte) (int, error) {
	for offset := 0; ; offset += 4 {
		if offset >= len(payload) {
			return 0, fmt.Errorf("RFC 2198 payload is missing its primary header")
		}
		if payload[offset]&0x7f != audioDataPayloadType {
			return 0, fmt.Errorf("RFC 2198 block payload type is %d, want %d", payload[offset]&0x7f, audioDataPayloadType)
		}
		if payload[offset]&0x80 == 0 {
			return offset + 1, nil
		}
		if offset+4 > len(payload) {
			return 0, fmt.Errorf("RFC 2198 payload has a truncated redundant header")
		}
	}
}

func (as *AudioStream) maximumPlainAudioPayloadBytes() int {
	overhead := 12
	if as.chachaCipher != nil {
		overhead += as.chachaCipher.Overhead() + audioChaChaNonceSize
	}
	return maximumAudioRTPDatagramBytes - overhead
}

// sendAudioPacketWithSeq sends a single RTP audio packet with explicit seq and RTP timestamp.
// The caller manages sequence numbers (frame-based, not packet-based).
// payload is the raw encoded frame data.
func (as *AudioStream) sendAudioPacketWithSeq(payload []byte, rtpTime uint32, seq uint16) error {
	_, err := as.sendAudioPacketWithSeqAndNonce(payload, rtpTime, seq, nil)
	return err
}

func (as *AudioStream) sendAudioPacketWithSeqAndNonce(payload []byte, rtpTime uint32, seq uint16, reuseNonce *uint64) (uint64, error) {
	return as.sendAudioPacketWithPayloadTypeAndNonce(payload, rtpTime, seq, audioDataPayloadType, reuseNonce)
}

func (as *AudioStream) sendAudioPacketWithPayloadTypeAndNonce(payload []byte, rtpTime uint32, seq uint16, payloadType byte, reuseNonce *uint64) (uint64, error) {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.markFirstPacket {
		payloadType |= 0x80
		as.markFirstPacket = false
	}
	packet, usedNonce := as.buildAudioPacketLocked(payload, rtpTime, seq, payloadType, reuseNonce)
	if reuseNonce == nil {
		// Register the immutable message before network dispatch, matching the
		// sender's prepare/enqueue order and closing the lookup window before a
		// later packet can expose this sequence as missing.
		as.rememberAudioPacket(seq, packet)
	}
	if _, err := as.conn.WriteTo(packet, as.remoteAddr); err != nil {
		return usedNonce, err
	}
	as.advanceAudioRTPTimeLocked(rtpTime)
	return usedNonce, nil
}

// sendAudioREDPacket prepares both packet forms used by RFC 2198 receivers.
// Normal delivery uses the compound PT97 packet; receiver NACKs retrieve the
// separately encrypted PT96 primary packet from sequence history.
func (as *AudioStream) sendAudioREDPacket(redPayload, primary []byte, rtpTime uint32, seq uint16) error {
	as.mu.Lock()
	defer as.mu.Unlock()
	clearPrefix, err := audioREDHeaderLength(redPayload)
	if err != nil {
		return err
	}
	redPacket, _ := as.buildAudioPacketWithClearPrefixLocked(redPayload, clearPrefix, rtpTime, seq, audioREDPayloadType, nil)
	primaryPacket, _ := as.buildAudioPacketLocked(primary, rtpTime, seq, audioDataPayloadType, nil)
	as.rememberAudioPacket(seq, primaryPacket)
	if _, err := as.conn.WriteTo(redPacket, as.remoteAddr); err != nil {
		return err
	}
	as.advanceAudioRTPTimeLocked(rtpTime)
	return nil
}

func (as *AudioStream) buildAudioPacketLocked(payload []byte, rtpTime uint32, seq uint16, payloadType byte, reuseNonce *uint64) ([]byte, uint64) {
	return as.buildAudioPacketWithClearPrefixLocked(payload, 0, rtpTime, seq, payloadType, reuseNonce)
}

func (as *AudioStream) buildAudioPacketWithClearPrefixLocked(payload []byte, clearPrefix int, rtpTime uint32, seq uint16, payloadType byte, reuseNonce *uint64) ([]byte, uint64) {
	if clearPrefix < 0 || clearPrefix > len(payload) {
		panic("invalid clear audio payload prefix")
	}

	clearPayload := payload[:clearPrefix]
	protectedPayload := payload[clearPrefix:]
	wirePayloadBytes := len(payload)
	if as.chachaCipher != nil {
		wirePayloadBytes += as.chachaCipher.Overhead() + audioChaChaNonceSize
	}
	// Build directly in the immutable message-ring backing. This avoids separate
	// header, encrypted-payload, and final-datagram allocations on every frame.
	packet := make([]byte, 12, 12+wirePayloadBytes)
	packet[0] = 0x80
	packet[1] = payloadType
	binary.BigEndian.PutUint16(packet[2:4], seq)
	binary.BigEndian.PutUint32(packet[4:8], rtpTime)
	binary.BigEndian.PutUint32(packet[8:12], as.ssrc)

	// Encrypt payload according to the negotiated audio security mode.
	usedNonce := uint64(0)
	if as.chachaCipher != nil {
		var nonce [audioChaChaNonceSize]byte
		usedNonce, nonce = as.nextAudioChaChaNonce(seq, rtpTime, reuseNonce)
		aad := as.audioChaChaAAD(packet[:12], rtpTime)
		packet = append(packet, clearPayload...)
		sealedStart := len(packet)
		packet = as.chachaCipher.Seal(packet, nonce[:], protectedPayload, aad)
		sealed := packet[sealedStart:]
		packet = append(packet, nonce[:]...)
		if seq <= 3 {
			tagStart := len(sealed) - as.chachaCipher.Overhead()
			if tagStart < 0 {
				tagStart = 0
			}
			dbg("[AUDIO-CHACHA] seq=%d nonce=%d aad=%s clear=%d plain=%d sealed=%d tag=%02x tail=%02x",
				seq, usedNonce, as.chachaAADMode.String(), len(clearPayload), len(protectedPayload), len(sealed),
				sealed[tagStart:], packet[len(packet)-audioChaChaNonceSize:])
		}
	} else if as.cipher != nil && as.aesIV != nil {
		packet = append(packet, payload...)
		protectedStart := 12 + len(clearPayload)
		blockSize := as.cipher.BlockSize()
		encLen := (len(protectedPayload) / blockSize) * blockSize
		if encLen > 0 {
			encryptedPayload := packet[protectedStart:]
			enc := cipher.NewCBCEncrypter(as.cipher, as.aesIV)
			enc.CryptBlocks(encryptedPayload[:encLen], encryptedPayload[:encLen])
		}

		// Self-decrypt check on first packet to verify key/IV correctness
		if seq == 1 {
			encryptedPayload := packet[protectedStart:]
			if encLen > 0 {
				decrypted := append([]byte(nil), encryptedPayload...)
				dec := cipher.NewCBCDecrypter(as.cipher, as.aesIV)
				dec.CryptBlocks(decrypted[:encLen], decrypted[:encLen])
				match := true
				for i := 0; i < len(protectedPayload); i++ {
					if decrypted[i] != protectedPayload[i] {
						match = false
						break
					}
				}
				dbg("[AUDIO] *** SELF-DECRYPT CHECK: match=%v", match)
				dbg("[AUDIO] *** plaintext first 16: %02x", protectedPayload[:min(16, len(protectedPayload))])
				dbg("[AUDIO] *** encrypted first 16: %02x", encryptedPayload[:min(16, len(encryptedPayload))])
				dbg("[AUDIO] *** decrypted first 16: %02x", decrypted[:min(16, len(decrypted))])
				dbg("[AUDIO] *** IV: %02x", as.aesIV)
			}
		}
	} else {
		packet = append(packet, payload...)
	}

	return packet, usedNonce
}

func (as *AudioStream) advanceAudioRTPTimeLocked(rtpTime uint32) {
	// RTP timestamps wrap at 32 bits. A signed modular comparison keeps an old
	// retransmit from moving the clock backwards while still crossing rollover.
	if int32(rtpTime-as.rtpTime) >= 0 {
		as.rtpTime = rtpTime
	}
}

func (as *AudioStream) rememberAudioPacket(seq uint16, packet []byte) {
	// sendAudioPacketWithSeqAndNonce fully serializes each fresh allocation before
	// registering it and never mutates it afterward, so the ring can retain that
	// allocation directly. This keeps retransmission byte-identical without a copy.
	index := int(seq) % len(as.packetHistory)
	as.historyMu.Lock()
	as.packetHistory[index] = audioPacketHistoryEntry{valid: true, seq: seq, packet: packet}
	as.historyMu.Unlock()
}

func (as *AudioStream) audioPacketForRetransmit(seq uint16) []byte {
	index := int(seq) % len(as.packetHistory)
	as.historyMu.RLock()
	entry := as.packetHistory[index]
	as.historyMu.RUnlock()
	if !entry.valid || entry.seq != seq {
		return nil
	}
	// Replacing a ring slot never mutates its previous backing allocation. This
	// local slice keeps those immutable bytes alive after releasing the lock.
	return entry.packet
}

// resendRememberedAudioPacket sends the immutable wire datagram retained by
// the message ring. Redundant delivery is byte-identical to the original, so
// rebuilding and re-encrypting it only adds allocator and crypto jitter to the
// real-time sender path.
func (as *AudioStream) resendRememberedAudioPacket(seq uint16) error {
	packet := as.audioPacketForRetransmit(seq)
	if packet == nil {
		return fmt.Errorf("audio packet %d is no longer in retransmission history", seq)
	}
	_, err := as.conn.WriteTo(packet, as.remoteAddr)
	return err
}

type audioRetransmitRequest struct {
	requestSeq uint16
	firstSeq   uint16
	count      uint16
}

func parseAudioRetransmitRequest(packet []byte) (audioRetransmitRequest, bool) {
	if len(packet) != 8 || packet[0] != 0x80 || packet[1] != audioRetransmitRequestPayloadType {
		return audioRetransmitRequest{}, false
	}
	request := audioRetransmitRequest{
		requestSeq: binary.BigEndian.Uint16(packet[2:4]),
		firstSeq:   binary.BigEndian.Uint16(packet[4:6]),
		count:      binary.BigEndian.Uint16(packet[6:8]),
	}
	if request.count == 0 {
		return audioRetransmitRequest{}, false
	}
	return request, true
}

// handleAudioControlPacket answers a receiver retransmit request on the same
// control socket. A successful response is the four-byte 0xd6 wrapper followed
// by the exact original RTP datagram. If history has expired, the eight-byte
// form tells the receiver that retrying this sequence is futile.
func (as *AudioStream) handleAudioControlPacket(packet []byte, addr net.Addr) (handled bool, resent int, err error) {
	request, ok := parseAudioRetransmitRequest(packet)
	if !ok {
		return false, 0, nil
	}

	// At most one more lookup than the bounded history can succeed. This keeps a
	// malformed count from amplifying traffic while still producing the official
	// futile response at the first sequence we cannot serve.
	requestCount := int(request.count)
	if requestCount > len(as.packetHistory)+1 {
		requestCount = len(as.packetHistory) + 1
	}
	for offset := 0; offset < requestCount; offset++ {
		seq := request.firstSeq + uint16(offset)
		original := as.audioPacketForRetransmit(seq)
		if original == nil {
			response := make([]byte, 8)
			response[0] = 0x80
			response[1] = audioRetransmitResponsePayloadType
			binary.BigEndian.PutUint16(response[2:4], request.requestSeq)
			binary.BigEndian.PutUint16(response[4:6], seq)
			if _, writeErr := as.ctrlConn.WriteTo(response, addr); writeErr != nil {
				return true, resent, writeErr
			}
			dbg("[AUDIO] retransmit request id=%d first=%d count=%d: resent=%d, sequence %d expired",
				request.requestSeq, request.firstSeq, request.count, resent, seq)
			return true, resent, nil
		}

		response := make([]byte, 4+len(original))
		response[0] = 0x80
		response[1] = audioRetransmitResponsePayloadType
		binary.BigEndian.PutUint16(response[2:4], request.requestSeq)
		copy(response[4:], original)
		if _, writeErr := as.ctrlConn.WriteTo(response, addr); writeErr != nil {
			return true, resent, writeErr
		}
		resent++
	}

	dbg("[AUDIO] retransmit request id=%d first=%d count=%d: resent=%d",
		request.requestSeq, request.firstSeq, request.count, resent)
	return true, resent, nil
}

func (as *AudioStream) audioControlPacketFromReceiver(addr net.Addr) bool {
	if as.ctrlAddr == nil || len(as.ctrlAddr.IP) == 0 {
		return true
	}
	peer, ok := addr.(*net.UDPAddr)
	return ok && peer.IP.Equal(as.ctrlAddr.IP)
}

// aesEncryptAudioPayload encrypts audio data using AES-128-CBC.
// Only encrypts full 16-byte blocks; trailing bytes are sent in the clear.
// This matches the AirPlay receiver's decryption behavior.
func aesEncryptAudioPayload(block cipher.Block, iv, data []byte) []byte {
	blockSize := block.BlockSize()
	encLen := (len(data) / blockSize) * blockSize
	if encLen == 0 {
		return data
	}

	out := make([]byte, len(data))
	copy(out, data)

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(out[:encLen], out[:encLen])

	return out
}

// sendSyncPacket sends the last transmitted RTP position. It remains the
// fallback for un-timestamped capture and focused packet-format tests.
func (as *AudioStream) sendSyncPacket(timingProtocol string, networkTime, timelineID uint64, isFirst bool) error {
	as.mu.Lock()
	rtpNow := as.rtpTime
	as.mu.Unlock()
	return as.sendSyncPacketAt(timingProtocol, networkTime, timelineID, rtpNow, isFirst)
}

// sendSyncPacketAt maps the latency-adjusted playback position to the network
// time of a captured source boundary.
func (as *AudioStream) sendSyncPacketAt(timingProtocol string, networkTime, timelineID uint64, rtpNow uint32, isFirst bool) error {
	latencySamples := as.currentLatencySamples()

	packetSize := 0
	switch timingProtocol {
	case timingProtocolNTP:
		packetSize = 20
	case timingProtocolPTP:
		if timelineID == 0 {
			return fmt.Errorf("PTP TimeAnnounce requires a receiver timeline ID")
		}
		packetSize = 28
	default:
		return fmt.Errorf("unsupported audio timing protocol %q", timingProtocol)
	}
	packet := make([]byte, packetSize)
	if isFirst {
		packet[0] = 0x90 // V=2, X=1
	} else {
		packet[0] = 0x80 // V=2, X=0
	}
	// The legacy NTP media profile uses 7 here, and mirrors use 4.
	flags := as.announceFlags
	if flags == 0 {
		flags = 4
	}
	binary.BigEndian.PutUint16(packet[2:4], flags)
	playheadRTP := rtpNow - latencySamples

	if timingProtocol == timingProtocolPTP {
		// TimeAnnounce carries the same playback RTP value in rtpTime and
		// rtpApply. The sender constructs both fields from one audio-clock sample.
		packet[1] = audioSyncPayloadTypePTP
		binary.BigEndian.PutUint32(packet[4:8], playheadRTP)
		binary.BigEndian.PutUint64(packet[8:16], ptpNanoseconds(networkTime))
		binary.BigEndian.PutUint32(packet[16:20], playheadRTP)
		binary.BigEndian.PutUint64(packet[20:28], timelineID)
	} else {
		// Legacy NTP sync keeps the network-time anchor and the next media RTP
		// position distinct. Older receivers use their separation as the
		// advertised playout latency; collapsing both fields can leave audio
		// silent even though SETUP and packet delivery succeed.
		packet[1] = audioSyncPayloadTypeNTP
		binary.BigEndian.PutUint32(packet[4:8], playheadRTP)
		binary.BigEndian.PutUint64(packet[8:16], networkTime)
		if as.directPlayout {
			rtpNow = playheadRTP
		}
		binary.BigEndian.PutUint32(packet[16:20], rtpNow)
	}

	dbg("[AUDIO-SYNC] first=%t rtp=%d latency=%d network=0x%016x timeline=0x%016x",
		isFirst, playheadRTP, latencySamples, networkTime, timelineID)
	_, err := as.ctrlConn.WriteTo(packet, as.ctrlAddr)
	return err
}

func ptpNanoseconds(timestamp uint64) uint64 {
	seconds := timestamp >> 32
	fraction := timestamp & 0xffffffff
	return seconds*uint64(time.Second) + (fraction * uint64(time.Second) >> 32)
}

// audioClockAt converts a source PTS through the same session clock used by
// video. The NTP fallback keeps the monotonic component of the source time and
// adds the protocol's 1900 epoch to the sender's boot-relative clock.
func (s *MirrorSession) audioClockAt(local time.Time) (timestamp, timelineID uint64) {
	if local.IsZero() {
		return s.audioClockNow()
	}
	if s.mediaClock != nil {
		if timestamp, timelineID, ok := s.mediaClock.at(local, 0); ok {
			return timestamp, timelineID
		}
	}
	if presentation, ok := addDurationToBootTime(local.Sub(time.Now())); ok {
		return compactTimestamp(presentation) + (uint64(secondsFrom1900To1970) << 32), 0
	}
	return s.audioClockNow()
}

const (
	minimumAudioSendLead        = 5 * time.Millisecond
	maximumInitialCatchupFrames = 128
	// A queued burst can contain seconds of audio but take milliseconds
	// to drain. Bound recovery by elapsed time and guard frozen clocks.
	liveDrainTimeout            = 2 * time.Second
	maxLiveDrainFrames          = 2048
	audioSendBurstWindow        = 5 * time.Millisecond
	maximumAudioPacketsPerBurst = 12
)

// audioSendBurstLimiter bounds only catch-up bursts. At normal ALAC/AAC-ELD
// cadence every source frame arrives outside the five-millisecond window, so it
// adds no steady-state delay. Catch-up sends use a five-millisecond service
// window and a burst budget whose floor is 12.
type audioSendBurstLimiter struct {
	windowStart time.Time
	packets     int
}

func (limiter *audioSendBurstLimiter) reserveDelay(now time.Time) time.Duration {
	if now.IsZero() {
		return 0
	}
	elapsed := now.Sub(limiter.windowStart)
	if limiter.windowStart.IsZero() || elapsed < 0 || elapsed >= audioSendBurstWindow {
		limiter.windowStart = now
		limiter.packets = 0
	}
	if limiter.packets < maximumAudioPacketsPerBurst {
		limiter.packets++
		return 0
	}
	return audioSendBurstWindow - elapsed
}

func (limiter *audioSendBurstLimiter) wait(ctx context.Context) error {
	for {
		delay := limiter.reserveDelay(time.Now())
		if delay <= 0 {
			return nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func audioLatencyDuration(samples uint32) time.Duration {
	return audioSamplesDuration(uint64(samples))
}

func audioFrameIsStale(pts, now time.Time, latencySamples uint32, sendLead time.Duration) bool {
	if pts.IsZero() || now.IsZero() {
		return false
	}
	return !pts.Add(audioLatencyDuration(latencySamples)).After(now.Add(sendLead))
}

func (as *AudioStream) Close() {
	if as.conn != nil && as.conn != as.ctrlConn {
		as.conn.Close()
	}
	if as.ctrlConn != nil {
		as.ctrlConn.Close()
	}
}

type audioPlayback struct {
	ready          <-chan struct{}
	now            func() time.Time
	clockAt        func(time.Time) (uint64, uint64)
	timingProtocol string
	initialRTP     uint32
	initialSeq     uint16
	singleSend     bool
	keepStreamOpen bool
}

func audioRecoveryBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 4 {
		attempt = 4
	}
	return 250 * time.Millisecond * (1 << attempt)
}

// StreamAudio streams captured audio once the first video frame is sent.
func (s *MirrorSession) StreamAudio(ctx context.Context, capture *AudioCapture, stream *AudioStream) error {
	now := s.frameClockNow
	if now == nil {
		now = time.Now
	}
	ready := s.firstFrameSent
	if capture.finite {
		ready = nil // The file's preroll samples are part of the content.
	}
	return stream.play(ctx, capture, audioPlayback{
		ready: ready, now: now, clockAt: s.audioClockAt,
		timingProtocol: s.timingProtocol, initialSeq: 1, initialRTP: uint32(stream.spf),
	})
}

// StreamAudioWithRecovery keeps audio streaming across capture stalls,
// encoder failures, and late-packet backlogs without interrupting video.
func (s *MirrorSession) StreamAudioWithRecovery(ctx context.Context, acquire func(context.Context) (*AudioCapture, error), stream *AudioStream) error {
	if stream == nil {
		return nil
	}
	defer stream.Close()
	if acquire == nil {
		return fmt.Errorf("audio recovery: nil capture acquirer")
	}
	now := s.frameClockNow
	if now == nil {
		now = time.Now
	}
	backoffFor := s.audioRecoveryDelay
	if backoffFor == nil {
		backoffFor = audioRecoveryBackoff
	}

	nextSeq := uint16(1)
	nextRTP := uint32(stream.spf)
	attempt := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		capture, err := acquire(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			delay := backoffFor(attempt)
			attempt++
			log.Printf("[AUDIO] audio capture unavailable: %v (retrying in %v without interrupting video)", err, delay)
			if err := sleepWithContext(ctx, delay); err != nil {
				return err
			}
			continue
		}

		ready := s.firstFrameSent
		if capture.finite {
			ready = nil
		}
		startedAt := now()
		stopOnCancel := context.AfterFunc(ctx, capture.Stop)
		nextSeq, nextRTP, err = stream.playWithCursor(ctx, capture, audioPlayback{
			ready: ready, now: now, clockAt: s.audioClockAt,
			timingProtocol: s.timingProtocol, initialSeq: nextSeq, initialRTP: nextRTP,
			keepStreamOpen: true,
		})
		finite := capture.finite
		stopOnCancel()
		capture.Stop()

		if ctx.Err() != nil {
			return ctx.Err()
		}
		if finite && err == nil {
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if now().Sub(startedAt) >= 5*time.Second {
			attempt = 0
		}
		delay := backoffFor(attempt)
		attempt++
		log.Printf("[AUDIO] audio stream interrupted (%v); recovering in %v without interrupting video", err, delay)
		if err := sleepWithContext(ctx, delay); err != nil {
			return err
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (playback audioPlayback) waitForVideo(ctx context.Context, capture *AudioCapture) error {
	if playback.ready == nil {
		return nil
	}
	// Prewarm the capture while waiting for the first presentable video frame.
	// GStreamer starts producing PCM immediately; continuously consuming and
	// discarding complete frames prevents its internal queues and the stdout pipe
	// from preserving old samples throughout video encoder startup or the wait
	// for the next IDR. No audio clock mapping is published during this pre-roll.
	dbg("[AUDIO] prewarming capture while waiting for first video frame...")
	prewarmBuf := make([]byte, 8192)
	prewarmedFrames := 0
	for {
		select {
		case <-playback.ready:
			dbg("[AUDIO] first video frame sent after discarding %d pre-roll audio frames", prewarmedFrames)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if _, _, err := capture.ReadFrameAt(prewarmBuf); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("audio prewarm: %w", err)
		}
		prewarmedFrames++
	}
}

func (audioStream *AudioStream) play(ctx context.Context, capture *AudioCapture, playback audioPlayback) error {
	_, _, err := audioStream.playWithCursor(ctx, capture, playback)
	return err
}

func (audioStream *AudioStream) playWithCursor(ctx context.Context, capture *AudioCapture, playback audioPlayback) (uint16, uint32, error) {
	mediaNow := playback.now
	if mediaNow == nil {
		mediaNow = time.Now
	}
	nextSeq := playback.initialSeq
	nextRTP := playback.initialRTP
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		if !playback.keepStreamOpen {
			audioStream.Close()
		}
		workers.Wait()
	}()

	// A live source may block indefinitely without returning an error.
	// Stop only this capture, leaving video and negotiated sockets intact.
	var watchdog *time.Timer
	const stallLimit = 4 * time.Second
	if playback.keepStreamOpen && !capture.finite {
		watchdog = time.AfterFunc(stallLimit, capture.Stop)
		defer watchdog.Stop()
	}
	if err := playback.waitForVideo(ctx, capture); err != nil {
		return nextSeq, nextRTP, err
	}
	spf := uint32(audioStream.spf)

	// Discard any partial unframed pipe backlog between the final prewarm read and
	// the video-ready signal, then wait until one complete, fresh audio frame is in hand.
	// The RTP/network-clock mapping must be established at this point, not when
	// the capture process was merely started: GStreamer and the sound server can
	// take hundreds of milliseconds to deliver their first sample, which would
	// otherwise make audio lead video by the same amount.
	capture.DrainStale()
	frameBuf := make([]byte, 8192)
	firstFrameSize := 0
	var firstFramePosition audioPCMFramePosition
	var err error
	catchupFrames := 0
	var initialDrainStart time.Time
	for firstFrameSize == 0 {
		firstFrameSize, firstFramePosition, err = capture.readFramePosition(frameBuf)
		if watchdog != nil && firstFrameSize > 0 {
			watchdog.Reset(stallLimit)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nextSeq, nextRTP, ctx.Err()
			}
			return nextSeq, nextRTP, fmt.Errorf("audio read first frame: %w", err)
		}
		latencySamples := audioStream.currentLatencySamples()
		if firstFrameSize > 0 && audioFrameIsStale(firstFramePosition.PTS, mediaNow(), latencySamples, minimumAudioSendLead) {
			catchupFrames++
			exhausted := catchupFrames >= maximumInitialCatchupFrames
			if playback.keepStreamOpen && !capture.finite {
				if catchupFrames == 1 {
					initialDrainStart = mediaNow()
				}
				exhausted = catchupFrames >= maxLiveDrainFrames || mediaNow().Sub(initialDrainStart) >= liveDrainTimeout
			}
			if exhausted {
				age := mediaNow().Sub(firstFramePosition.PTS)
				return nextSeq, nextRTP, fmt.Errorf("audio capture cannot meet %v playout lead after discarding %d stale frames (source age %v)",
					audioLatencyDuration(latencySamples), catchupFrames, age)
			}
			firstFrameSize = 0
		}
	}
	if catchupFrames > 0 {
		dbg("[AUDIO] discarded %d timestamped startup frames to restore positive playout lead", catchupFrames)
	}
	timestampedAudio := !firstFramePosition.PTS.IsZero()
	if timestampedAudio {
		dbg("[AUDIO] timestamped capture: forwarding callback-ready frames immediately")
	} else {
		dbg("[AUDIO] fallback capture: forwarding callback-ready frames immediately")
	}
	if firstFramePosition.PTS.IsZero() {
		// Transparent raw fallback: preserve the historical read-time anchor.
		firstFramePosition.PTS = mediaNow()
	}
	// Keep one sample timeline for data and TimeAnnounce, starting at the
	// media position negotiated with this receiver.
	rtpClock := newAudioRTPClock(playback.initialRTP)
	firstFrameRTP, _ := rtpClock.mapFramePosition(firstFramePosition, spf)
	audioStream.mu.Lock()
	audioStream.rtpTime = firstFrameRTP
	audioStream.mu.Unlock()
	var announceMu sync.Mutex

	// Establish the initial mapping at the first sample's source PTS. The reset
	// bit is also used if the source clock later jumps backwards and is re-anchored.
	clockNow, timelineID := playback.clockAt(time.Time{})
	if timestampedAudio {
		clockNow, timelineID = playback.clockAt(firstFramePosition.PTS)
	}
	if err := audioStream.sendSyncPacketAt(playback.timingProtocol, clockNow, timelineID, firstFrameRTP, true); err != nil {
		return nextSeq, nextRTP, fmt.Errorf("audio initial clock mapping: %w", err)
	}
	dbg("[AUDIO] sent initial source clock mapping pts=%v sourceRTP=%d rtp=%d",
		firstFramePosition.PTS, firstFramePosition.SourceRTP, firstFrameRTP)

	// Refresh TimeAnnounce once per second and immediately after a dynamic
	// latency change so the receiver does not spend the rest of the interval
	// rendering against the old playhead mapping.
	workers.Add(1)
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-audioStream.latencyChanged:
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			if !timestampedAudio {
				clockNow, timelineID := playback.clockAt(time.Time{})
				if err := audioStream.sendSyncPacket(playback.timingProtocol, clockNow, timelineID, false); err != nil {
					dbg("[AUDIO] sync error: %v", err)
				}
				continue
			}
			announceMu.Lock()
			// Sample both clocks at the current host instant. Quantizing this
			// mapping to a codec-frame boundary makes successive one-second
			// announces jump by either 125 or 126 frames and invites receiver
			// phase corrections.
			announcedAt := mediaNow()
			rtpNow, ok := rtpClock.rtpAt(announcedAt)
			if !ok {
				announceMu.Unlock()
				continue
			}
			clockNow, timelineID := playback.clockAt(announcedAt)
			err := audioStream.sendSyncPacketAt(playback.timingProtocol, clockNow, timelineID, rtpNow, false)
			announceMu.Unlock()
			if err != nil {
				dbg("[AUDIO] sync error: %v", err)
			}
		}
	}()

	// Listen for control packets (primarily retransmit requests) in background.
	workers.Add(1)
	go func() {
		defer workers.Done()
		buf := make([]byte, 1024)
		for {
			if playback.keepStreamOpen {
				_ = audioStream.ctrlConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			}
			n, addr, err := audioStream.ctrlConn.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if playback.keepStreamOpen {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						continue
					}
				}
				dbg("[AUDIO] control read error: %v", err)
				return
			}
			if !audioStream.audioControlPacketFromReceiver(addr) {
				dbg("[AUDIO] ignoring control packet from unexpected peer %s", addr)
				continue
			}
			handled, _, handleErr := audioStream.handleAudioControlPacket(buf[:n], addr)
			if handleErr != nil {
				dbg("[AUDIO] retransmit response error for %s: %v", addr, handleErr)
				continue
			}
			if !handled {
				dbg("[AUDIO] control packet from %s: %d bytes: %02x", addr, n, buf[:n])
			}
		}
	}()

	useRedundancy := !playback.singleSend && useAudioRedundancy(AudioCodec(audioStream.ct))
	if !useRedundancy {
		dbg("[AUDIO] packet redundancy disabled for codec %d: each frame sent once", audioStream.ct)
	} else if audioStream.rfc2198 {
		dbg("[AUDIO] RFC 2198 packet redundancy enabled: current frame plus up to two recent frames")
	} else {
		dbg("[AUDIO] packet redundancy enabled: current frame plus two recent frames")
	}
	var burstLimiter audioSendBurstLimiter
	sendPacket := func(payload []byte, rtpTime uint32, seq uint16, payloadType byte, reuseNonce *uint64) (uint64, error) {
		if err := burstLimiter.wait(ctx); err != nil {
			return 0, err
		}
		return audioStream.sendAudioPacketWithPayloadTypeAndNonce(payload, rtpTime, seq, payloadType, reuseNonce)
	}

	// Each redundancy group contains the next unsent packet followed by the
	// negotiated number of prior packets. Match redundantAudio=2 with
	// [N, N-1, N-2]; an eight-frame interleave sends unrelated older packets
	// outside that negotiated window.
	const retransmitDepth = audioRedundancyCount + 1
	type audioFrame struct {
		payload []byte
		rtpTime uint32
		seq     uint16
	}
	var retransmitBuf [retransmitDepth]audioFrame
	redHistory := make([]audioREDFrame, 0, audioRedundancyCount)
	frameSeq := playback.initialSeq
	var frameCount int
	retransmitIdx := 0
	useFirstFrame := true
	framePosition := firstFramePosition
	framePTS := firstFramePosition.PTS
	frameRTP := firstFrameRTP
	nextRTP = firstFrameRTP + spf
	lateFrames := 0
	droppedLateFrames := 0
	var drainStart time.Time
	historySize := 0
	lastTimingReportAt := time.Time{}
	lastTimingReportRTP := firstFrameRTP
	lastFrameSentAt := time.Time{}
	minFrameSendGap := time.Duration(0)
	maxFrameSendGap := time.Duration(0)
	frameSendGaps := 0
	minPlayoutLead := time.Duration(0)
	lateInInterval := 0
	minRedundantFrames := audioRedundancyCount
	maxRedundantFrames := 0

	for {
		select {
		case <-ctx.Done():
			return frameSeq, nextRTP, ctx.Err()
		default:
		}

		n := firstFrameSize
		usingFirstFrame := useFirstFrame
		if usingFirstFrame {
			useFirstFrame = false
		} else {
			n, framePosition, err = capture.readFramePosition(frameBuf)
			if watchdog != nil && n > 0 {
				watchdog.Reset(stallLimit)
			}
			if err != nil {
				if ctx.Err() != nil {
					return frameSeq, nextRTP, ctx.Err()
				}
				return frameSeq, nextRTP, fmt.Errorf("audio read frame: %w", err)
			}
			framePTS = framePosition.PTS
		}
		if n == 0 {
			continue
		}
		if framePTS.IsZero() {
			// Unframed fallback has no source clock. Preserve its historical fixed
			// SPF progression instead of turning read-scheduling jitter into RTP jitter.
			framePTS = firstFramePosition.PTS.Add(audioSamplesDuration(uint64(frameCount) * uint64(spf)))
			framePosition.PTS = framePTS
		}
		// Keep ordinary bursts intact. Only enter catch-up for severe lag.
		latencySamples := audioStream.currentLatencySamples()
		lowHeadroom := !usingFirstFrame && timestampedAudio &&
			audioFrameIsStale(framePTS, mediaNow(), latencySamples, minimumAudioSendLead)
		if lowHeadroom && audioStream.restoreLatencyAfterSenderGlitch() {
			latencySamples = audioStream.currentLatencySamples()
		}
		// Drain complete frames before advancing the sender clock or
		// filling redundancy history. Once draining, wait for positive
		// playout lead instead of sending the tail of an expired queue.
		if playback.keepStreamOpen && !capture.finite && timestampedAudio && !usingFirstFrame {
			now := mediaNow()
			age := now.Sub(framePTS)
			if age > max(audioLatencyDuration(latencySamples)*2, 500*time.Millisecond) ||
				(droppedLateFrames > 0 && audioFrameIsStale(framePTS, now, latencySamples, minimumAudioSendLead)) {
				if droppedLateFrames == 0 {
					drainStart = now
				}
				droppedLateFrames++
				if droppedLateFrames >= maxLiveDrainFrames || now.Sub(drainStart) >= liveDrainTimeout {
					return frameSeq, nextRTP, fmt.Errorf("persistent stale audio backlog: %d frames in %v, age %v", droppedLateFrames, now.Sub(drainStart), age)
				}
				continue
			}
		}
		if frameCount > 0 {
			if timestampedAudio {
				announceMu.Lock()
				var reset bool
				frameRTP, reset = rtpClock.mapFramePosition(framePosition, spf)
				if droppedLateFrames > 0 {
					// Announce the fresh sample's position, preserving the real
					// source gap. Never replay pre-stall redundancy across it.
					reset = true
					historySize = 0
					redHistory = redHistory[:0]
					dbg("[AUDIO] resumed live audio after draining %d frames in %v", droppedLateFrames, mediaNow().Sub(drainStart))
					droppedLateFrames = 0
				}
				if reset {
					clockNow, timelineID := playback.clockAt(framePTS)
					err := audioStream.sendSyncPacketAt(playback.timingProtocol, clockNow, timelineID, frameRTP, true)
					announceMu.Unlock()
					if err != nil {
						return frameSeq, frameRTP + spf, fmt.Errorf("audio reset clock mapping: %w", err)
					}
					dbg("[AUDIO] reset source clock mapping pts=%v rtp=%d", framePTS, frameRTP)
				} else {
					announceMu.Unlock()
				}
			} else {
				frameRTP += spf
			}
		}
		nextRTP = frameRTP + spf

		payload := make([]byte, n)
		copy(payload, frameBuf[:n])

		frameCount++
		// Apple's real-time sender transcodes and sends data directly from its
		// source callback. Do the same here: deliberately staging even a few codec
		// frames spends receiver playout lead and turns an otherwise harmless
		// capture callback delay into a render deadline miss. The burst limiter
		// above still bounds pathological catch-up without delaying normal input.
		latencySamples = audioStream.currentLatencySamples()
		sentAt := mediaNow()
		late := timestampedAudio && audioFrameIsStale(framePTS, sentAt, latencySamples, 0)
		if late && audioStream.restoreLatencyAfterSenderGlitch() {
			latencySamples = audioStream.currentLatencySamples()
			late = audioFrameIsStale(framePTS, sentAt, latencySamples, 0)
		}
		if late {
			lateFrames++
			if lateFrames == 1 || lateFrames%100 == 0 {
				dbg("[AUDIO] sending late source frame %v old (latency=%v, late=%d)",
					sentAt.Sub(framePTS), audioLatencyDuration(latencySamples), lateFrames)
			}
		} else if lateFrames > 0 {
			dbg("[AUDIO] source caught up after %d late frames", lateFrames)
			lateFrames = 0
		}
		redundantFrames := 0
		if !useRedundancy {
			// Single-send: send each frame once
			if _, err := sendPacket(payload, frameRTP, frameSeq, audioDataPayloadType, nil); err != nil {
				return frameSeq, nextRTP, fmt.Errorf("audio send: %w", err)
			}
		} else if audioStream.rfc2198 {
			redPayload := composeAudioREDPayload(payload, frameRTP, redHistory, audioStream.maximumPlainAudioPayloadBytes())
			clearPrefix, headerErr := audioREDHeaderLength(redPayload)
			if headerErr != nil {
				return frameSeq, nextRTP, fmt.Errorf("compose audio redundancy: %w", headerErr)
			}
			redundantFrames = (clearPrefix - 1) / 4
			if err := burstLimiter.wait(ctx); err != nil {
				return frameSeq, nextRTP, err
			}
			if err := audioStream.sendAudioREDPacket(redPayload, payload, frameRTP, frameSeq); err != nil {
				return frameSeq, nextRTP, fmt.Errorf("audio send: %w", err)
			}
			if len(redHistory) == audioRedundancyCount {
				copy(redHistory, redHistory[1:])
				redHistory = redHistory[:audioRedundancyCount-1]
			}
			redHistory = append(redHistory, audioREDFrame{payload: payload, rtpTime: frameRTP})
		} else {
			retransmitBuf[retransmitIdx] = audioFrame{payload: payload, rtpTime: frameRTP, seq: frameSeq}
			retransmitIdx = (retransmitIdx + 1) % retransmitDepth
			historySize = min(historySize+1, retransmitDepth)
			// Apple's APMessageRingCopyNextBurst starts with the next unsent
			// message, then walks backward through its configured payload
			// redundancy. Send the deadline-sensitive current frame before its
			// recovery copies so congestion cannot make new audio wait behind old
			// packets.
			for age := 0; age < historySize; age++ {
				index := (retransmitIdx - 1 - age + retransmitDepth) % retransmitDepth
				frame := &retransmitBuf[index]
				if age == 0 {
					if _, err := sendPacket(frame.payload, frame.rtpTime, frame.seq, audioDataPayloadType, nil); err != nil {
						return frameSeq, nextRTP, fmt.Errorf("audio send: %w", err)
					}
				} else {
					if err := burstLimiter.wait(ctx); err != nil {
						return frameSeq, nextRTP, err
					}
					if err := audioStream.resendRememberedAudioPacket(frame.seq); err != nil {
						return frameSeq + 1, nextRTP, fmt.Errorf("audio redundancy send: %w", err)
					}
				}
			}
		}
		if audioStream.rfc2198 {
			minRedundantFrames = min(minRedundantFrames, redundantFrames)
			maxRedundantFrames = max(maxRedundantFrames, redundantFrames)
		}

		frameSeq++
		now := mediaNow()
		sourceAge := now.Sub(framePTS)
		playoutLead := audioLatencyDuration(latencySamples) - sourceAge
		if frameSendGaps == 0 || playoutLead < minPlayoutLead {
			minPlayoutLead = playoutLead
		}
		if timestampedAudio && playoutLead <= 0 {
			lateInInterval++
		}
		if !lastFrameSentAt.IsZero() {
			gap := now.Sub(lastFrameSentAt)
			if frameSendGaps == 0 || gap < minFrameSendGap {
				minFrameSendGap = gap
			}
			maxFrameSendGap = max(maxFrameSendGap, gap)
			frameSendGaps++
		}
		lastFrameSentAt = now
		if lastTimingReportAt.IsZero() || frameCount%125 == 0 {
			elapsed := time.Duration(0)
			mediaDuration := time.Duration(0)
			if !lastTimingReportAt.IsZero() {
				elapsed = now.Sub(lastTimingReportAt)
				mediaDuration = audioSamplesDuration(uint64(frameRTP - lastTimingReportRTP))
			}
			dbg("[AUDIO-TIMING] frame=%d rtp=%d source-age=%v playout-lead=%v min-playout-lead=%v late=%d interval=%v media=%v skew=%v send-gap=%v..%v encoded=%d redundancy=%d..%d",
				frameCount, frameRTP, sourceAge, playoutLead, minPlayoutLead, lateInInterval,
				elapsed, mediaDuration, elapsed-mediaDuration, minFrameSendGap, maxFrameSendGap, n,
				minRedundantFrames, maxRedundantFrames)
			lastTimingReportAt = now
			lastTimingReportRTP = frameRTP
			minFrameSendGap = 0
			maxFrameSendGap = 0
			frameSendGaps = 0
			lateInInterval = 0
			minRedundantFrames = audioRedundancyCount
			maxRedundantFrames = 0
		}

		if frameCount <= 10 || frameCount%100 == 0 {
			hexStart := n
			if hexStart > 16 {
				hexStart = 16
			}
			dbg("[AUDIO] sent frame %d: seq=%d payload=%d rtp=%d hex=%02x",
				frameCount, frameSeq-1, n, frameRTP, payload[:hexStart])
		}
	}
}
