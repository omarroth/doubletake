package airplay

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strconv"
	"sync"
	"time"

	"howett.net/plist"
)

const bufferedAudioType = 103

type bufferedAudioFormat struct {
	bit, sampleRate, bitDepth int
}

func selectBufferedAudioFormat(info *ReceiverInfo) (bufferedAudioFormat, error) {
	// The extended table lists format indices. The older table stores those
	// same indices as a bitmask, including bit 63 on some Apple receivers.
	formats := uint64(info.SupportedFormats.BufferStream)
	if advertised, ok := info.SupportedAudioFormatsExtended["bufferStream"]; ok {
		formats = 0
		for _, index := range advertised {
			if index < 64 {
				formats |= 1 << index
			}
		}
	}
	for _, format := range []bufferedAudioFormat{
		{21, 48000, 24}, {19, 44100, 24}, {20, 48000, 16}, {18, 44100, 16},
	} {
		if formats&(1<<format.bit) != 0 {
			return format, nil
		}
	}
	return bufferedAudioFormat{}, errors.New("receiver does not advertise stereo ALAC for buffered AirPlay 2 audio")
}

type bufferedAudioStream struct {
	data    net.Conn
	control net.PacketConn
	clock   *sharedPTPClock
	format  bufferedAudioFormat
	lead    time.Duration
	cipher  cipher.AEAD
	seq     uint16
	rtp     uint32
	nonce   uint64
}

func (c *AirPlayClient) setupBufferedAudio(ctx context.Context, uri string, clock *sharedPTPClock, format bufferedAudioFormat, lead time.Duration, control net.PacketConn, key []byte, sessionID, rtp uint32, seq uint16) (*bufferedAudioStream, error) {
	aead, err := newAudioChaCha64AEAD(key)
	if err != nil {
		return nil, err
	}
	// An anchor supplies the render latency. Realtime latencyMin/Max and a
	// sender UDP data port have no place in the buffered stream descriptor.
	descriptor := map[string]any{
		"type": bufferedAudioType, "ct": int(AudioCodecALAC), "spf": alacScreenFrameSamples,
		"sr": format.sampleRate, "audioFormat": uint64(1) << format.bit,
		"audioMode": "default", "isMedia": true, "shk": key, "streamConnectionID": sessionID,
		"controlPort": control.LocalAddr().(*net.UDPAddr).Port, "supportsDynamicStreamID": false,
	}
	replies, err := c.setupDirectAudio(uri, map[string]any{"streams": []any{descriptor}}, nil)
	if err != nil {
		return nil, fmt.Errorf("buffered audio stream SETUP: %w", err)
	}
	streams, _ := replies["streams"].([]any)
	if len(streams) != 1 {
		return nil, errors.New("buffered audio SETUP omitted the stream")
	}
	reply, _ := streams[0].(map[string]any)
	port := plistInt(reply["dataPort"])
	if plistInt(reply["type"]) != bufferedAudioType || port < 1 || port > 65535 {
		return nil, errors.New("buffered audio SETUP returned an invalid TCP endpoint")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	data, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.sessionPeerHost(), strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("dial buffered audio data port: %w", err)
	}
	return &bufferedAudioStream{data: data, control: control, clock: clock, format: format,
		lead: lead, cipher: aead, rtp: rtp, seq: seq}, nil
}

func (b *bufferedAudioStream) close() {
	_ = b.data.Close()
	_ = b.control.Close()
}

// StreamBufferedSource decodes the selected audio track locally and sends
// lossless frames to the receiver ahead of the scheduled render time.
func (s *AudioOnlySession) StreamBufferedSource(ctx context.Context, source string) error {
	return s.StreamBufferedSourceWithControls(ctx, source, nil)
}

func (s *AudioOnlySession) StreamBufferedSourceWithControls(ctx context.Context, source string, controls <-chan PlaybackControl) error {
	if s.buffered == nil {
		return errors.New("media sources require a buffered audio session")
	}
	if !HasInProcessGStreamer() {
		return ErrMediaPlaybackRequiresGStreamer
	}
	format := s.buffered.format
	ctx, cancel := context.WithCancel(ctx)
	var args []string
	if source == "-" {
		args = []string{"fdsrc", "fd=0", "!", "decodebin"}
	} else {
		args = []string{"uridecodebin", "uri=" + strconv.Quote(mediaSourceURI(source))}
	}
	args = append(args, "!", "audio/x-raw", "!", "audioconvert", "!", "audioresample", "!",
		fmt.Sprintf("audio/x-raw,rate=%d,channels=2,format=S%dLE,layout=interleaved", format.sampleRate, format.bitDepth),
		"!", "fdsink", "fd=1", "sync=false", "async=false")
	pipeline, err := launchAudioPipeline(ctx, args, false)
	if err != nil {
		cancel()
		return fmt.Errorf("start buffered audio decoder: %w", err)
	}
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			_ = pipeline.stdout.Close()
		})
	}
	timeline := newBufferedTimeline(format.sampleRate, s.buffered.rtp)
	controlDone, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(controlDone)
		timeline.serveControls(ctx, controls, s.bufferedControls, s.setBufferedAudioRate, func() {
			close(stopped)
			stop()
		})
	}()
	err = s.runAudioStream(ctx, stop, nil, func(ctx context.Context) error {
		return s.buffered.play(ctx, pipeline.stdout, timeline, s.setBufferedAudioRate)
	})
	stop()
	<-controlDone
	decodeErr := <-pipeline.waitResult
	select {
	case <-stopped:
		return nil
	default:
	}
	if decodeErr != nil && err == nil {
		return fmt.Errorf("decode buffered audio source: %w", decodeErr)
	}
	return err
}

func (s *AudioOnlySession) setBufferedAudioRate(rate int, rtp uint32, start time.Time) (bufferedRateReply, error) {
	b := s.buffered
	request := map[string]any{"rate": rate}
	var nanos uint64
	if rate == 1 {
		nanos = b.clock.nanosecondsAt(start)
		request = bufferedAudioAnchor(rtp, nanos, b.clock.clockID)
	}
	body, err := plist.Marshal(request, plist.BinaryFormat)
	if err != nil {
		return bufferedRateReply{}, err
	}
	reply, err := s.request("SETRATEANCHORTIME", s.uri, "application/x-apple-binary-plist", body)
	if err != nil {
		return bufferedRateReply{}, err
	}
	var response map[string]any
	if len(reply) > 0 {
		if _, err := plist.Unmarshal(reply, &response); err != nil {
			return bufferedRateReply{}, err
		}
		if status := plistInt(response["status"]); status != 0 {
			return bufferedRateReply{}, fmt.Errorf("receiver returned anchor status %d", status)
		}
	}
	start = bufferedRenderStart(response, start, nanos, b.clock.clockID)
	available, ok := response["firstAvailableSampleTS"]
	dbg("[AUDIO] buffered audio rate=%d rtp=%d lead=%v sampleRate=%d bitDepth=%d", rate, rtp, b.lead, b.format.sampleRate, b.format.bitDepth)
	return bufferedRateReply{start: start, firstAvailable: uint32(plistUint64(available)), hasFirstAvailable: ok}, nil
}

func bufferedRenderStart(response map[string]any, start time.Time, scheduledNanos, clockID uint64) time.Time {
	seconds, haveSeconds := response["renderStartNetworkTimeSecs"]
	fraction, haveFraction := response["renderStartNetworkTimeFrac"]
	if start.IsZero() || !haveSeconds || !haveFraction ||
		plistUint64(response["renderStartNetworkTimeTimelineID"]) != clockID ||
		plistUint64(response["renderStartNetworkTimeFlags"])&1 != 0 {
		return start
	}
	// The timestamp's seconds field is signed and wraps. Only the difference
	// from the requested time is needed to preserve the local monotonic clock.
	secondDelta := int32(uint32(plistUint64(seconds)) - uint32(scheduledNanos/uint64(time.Second)))
	fracNanos, _ := bits.Mul64(plistUint64(fraction), uint64(time.Second))
	return start.Add(time.Duration(secondDelta)*time.Second +
		time.Duration(fracNanos) - time.Duration(scheduledNanos%uint64(time.Second)))
}

func bufferedAudioAnchor(rtp uint32, nanos, clockID uint64) map[string]any {
	seconds, remainder := nanos/uint64(time.Second), nanos%uint64(time.Second)
	fraction, _ := bits.Div64(remainder, 0, uint64(time.Second))
	return map[string]any{
		"rate": 1, "rtpTime": rtp, "firstAudibleRTPTime": rtp,
		"networkTimeSecs": int32(seconds), "networkTimeFrac": int64(fraction),
		"networkTimeTimelineID": int64(clockID), "networkTimeFlags": 0,
	}
}

func (b *bufferedAudioStream) play(ctx context.Context, source io.Reader, timeline *bufferedTimeline, setRate bufferedRateCommand) error {
	stop := context.AfterFunc(ctx, func() { _ = b.data.Close() })
	defer stop()

	bytesPerSampleFrame := audioChannels * (b.format.bitDepth / 8)
	pcm := make([]byte, alacScreenFrameSamples*bytesPerSampleFrame)
	encoded := make([]byte, 4096)
	var alac alacEncoder
	var samples uint64
	anchorRTP := b.rtp
	for {
		n, err := io.ReadFull(source, pcm)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, io.EOF):
			if samples == 0 {
				return errors.New("media source produced no audio")
			}
			// TCP delivery can get ahead of render. Keep the session alive
			// until the final sample has played, including on short files.
			timeline.markEOF()
			return timeline.wait(ctx, samples, 0)
		case errors.Is(err, io.ErrUnexpectedEOF) && n%bytesPerSampleFrame == 0:
			clear(pcm[n:])
		case err != nil:
			return fmt.Errorf("read buffered audio PCM: %w", err)
		}

		// Do not let the decoder and TCP send buffer fill unboundedly when
		// playing a local file. The receiver may throttle reads on its own.
		if samples > 0 {
			if err := timeline.wait(ctx, samples, b.lead); err != nil {
				return err
			}
		}
		if b.format.bitDepth == 16 {
			n = alac.Encode(encoded, pcm)
		} else {
			n = encodeALACVerbatim(encoded, pcm, alacScreenFrameSamples, audioChannels, b.format.bitDepth)
		}
		if err := b.sendFrame(encoded[:n]); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("send buffered audio frame: %w", err)
		}
		if samples == 0 {
			start := time.Now().Add(b.lead)
			reply, err := setRate(1, anchorRTP, start)
			if err != nil {
				return fmt.Errorf("buffered audio SETRATEANCHORTIME: %w", err)
			}
			timeline.begin(reply.start)
		}
		samples += alacScreenFrameSamples
		timeline.recordSent(samples)
	}
}

func (b *bufferedAudioStream) sendFrame(alac []byte) error {
	length := 2 + 12 + len(alac) + b.cipher.Overhead() + audioChaChaNonceSize
	packet := make([]byte, 14, length)
	binary.BigEndian.PutUint16(packet[:2], uint16(length)) // Includes the length field.
	rtp := packet[2:]
	rtp[0], rtp[1] = 0x80, bufferedAudioType
	if b.nonce == 0 {
		rtp[1] |= 0x80
	}
	binary.BigEndian.PutUint16(rtp[2:4], b.seq)
	binary.BigEndian.PutUint32(rtp[4:8], b.rtp)
	binary.BigEndian.PutUint32(rtp[8:12], uint32(b.format.bit)<<24)
	var nonce [audioChaChaNonceSize]byte
	binary.LittleEndian.PutUint64(nonce[:], b.nonce)
	packet = b.cipher.Seal(packet, nonce[:], alac, rtp[4:12])
	packet = append(packet, nonce[:]...)
	b.nonce++
	for len(packet) > 0 {
		n, err := b.data.Write(packet)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		packet = packet[n:]
	}
	b.seq++
	b.rtp += alacScreenFrameSamples
	return nil
}
