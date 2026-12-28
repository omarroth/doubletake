package airplay

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type simulatedLossLoadPCMReader struct {
	mu       sync.Mutex
	now      *atomic.Int64
	base     time.Time
	spf      int
	step     int
	maxSteps int
	onStep   func(step int) (delay time.Duration, err error)
}

func (r *simulatedLossLoadPCMReader) ReadPCMFrame(dst []byte) (time.Time, error) {
	pos, err := r.ReadPCMFramePosition(dst)
	return pos.PTS, err
}

func (r *simulatedLossLoadPCMReader) ReadPCMFramePosition(dst []byte) (audioPCMFramePosition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.step >= r.maxSteps {
		return audioPCMFramePosition{}, io.EOF
	}
	step := r.step
	r.step++

	var extraDelay time.Duration
	if r.onStep != nil {
		var err error
		extraDelay, err = r.onStep(step)
		if err != nil {
			return audioPCMFramePosition{}, err
		}
	}

	frameDur := audioSamplesDuration(uint64(r.spf))
	pts := r.base.Add(time.Duration(step) * frameDur)
	if extraDelay > 0 {
		r.now.Store(pts.Add(extraDelay).UnixNano())
	} else {
		r.now.Store(pts.Add(2 * time.Millisecond).UnixNano())
	}
	for i := range dst {
		dst[i] = byte(step + i)
	}
	return audioPCMFramePosition{
		PTS:          pts,
		SourceRTP:    uint32(step * r.spf),
		HasSourceRTP: true,
	}, nil
}

func (r *simulatedLossLoadPCMReader) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (r *simulatedLossLoadPCMReader) Close() error {
	return nil
}

func TestStreamAudioWithRecoverySimulated60MinLossAndLoad(t *testing.T) {
	const (
		simDuration = 60 * time.Minute
		spf         = 352
	)
	tiers, ok := dynamicAudioLatencyTiers(samplesFor44k1(defaultAudioLatencyNormal))
	if !ok {
		t.Fatal("missing normal dynamic audio latency tiers")
	}
	minTier := tiers[len(tiers)-1]
	maxTier := tiers[0]

	ctrlConn := newAudioTestControlConn()
	ctrlConn.Close() // Test stub ignores deadlines. Let the control reader see EOF.
	dataConn := &recordingPacketConn{}
	stream := &AudioStream{
		conn:            dataConn,
		ctrlConn:        ctrlConn,
		remoteAddr:      &netUDPAddrForAudioTest,
		ctrlAddr:        &netUDPAddrForAudioTest,
		ct:              byte(AudioCodecALAC),
		spf:             spf,
		latencySamples:  tiers[0],
		adaptiveLatency: true,
		latencyTiers:    tiers,
		latencyChanged:  make(chan struct{}, 8),
	}

	firstVideo := make(chan struct{})
	close(firstVideo)

	startTime := time.Now()
	var clockNano atomic.Int64
	clockNano.Store(startTime.UnixNano())

	session := &MirrorSession{
		firstFrameSent:     firstVideo,
		timingProtocol:     timingProtocolNTP,
		timestampBias:      defaultVideoLatencyNormal,
		audioStream:        stream,
		frameClockNow:      func() time.Time { return time.Unix(0, clockNano.Load()) },
		audioRecoveryDelay: func(int) time.Duration { return 0 },
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Partition the 60-minute simulation into 120 30-second windows (total 3600s).
	// Each window injects realistic load/loss conditions in fast virtual time:
	// - clean windows -> adaptive latency promotes toward minTier
	// - glitch reports -> adaptive latency demotes/restores toward maxTier
	// - capture stalls / backlog errors / acquire errors -> audio-only recovery
	// - severely late packet bursts -> dropped without stalling live audio
	const windows = 120
	const framesPerWindow = 40 // representative frames advancing virtual clock 30s per window
	var acquireAttempt atomic.Int32
	var windowIdx atomic.Int32
	var recoveries atomic.Int32
	var lateDropped int

	acquire := func(ctx context.Context) (*AudioCapture, error) {
		attempt := acquireAttempt.Add(1)
		// Simulate an initial or mid-stream transient acquire failure.
		if attempt == 2 || attempt == 5 {
			return nil, errors.New("simulated transient PipeWire acquire failure")
		}
		w := int(windowIdx.Add(1)) - 1
		if w >= windows {
			cancel()
			return nil, context.Canceled
		}

		// Feed adaptive AV timing reports across the 60-minute span.
		if w%5 == 3 {
			stream.applyPerformanceReport(audioPerformanceReport{
				durationSecs:        30,
				renderDeadlineMinMS: 4,
				weightedGlitches:    1.5,
			})
		} else {
			stream.applyPerformanceReport(audioPerformanceReport{
				durationSecs:        60,
				renderDeadlineMinMS: 30,
				weightedGlitches:    0,
			})
		}

		// Verify latency remains strictly bounded at every point in the 60m run.
		lat := stream.currentLatencySamples()
		if lat < minTier || lat > maxTier {
			t.Errorf("window %d: latencySamples=%d outside [%d, %d]", w, lat, minTier, maxTier)
		}

		windowStart := startTime.Add(time.Duration(w) * (simDuration / windows))
		reader := &simulatedLossLoadPCMReader{
			now:      &clockNano,
			base:     windowStart,
			spf:      spf,
			maxSteps: framesPerWindow,
			onStep: func(step int) (time.Duration, error) {
				// Inject severely late frames in every 7th window.
				if w%7 == 2 && step >= 10 && step < 15 {
					lateDropped++
					return 700 * time.Millisecond, nil
				}
				// Inject capture stall / shared backlog error in every 10th window.
				if w%10 == 4 && step == 25 {
					recoveries.Add(1)
					return 0, errSharedAudioBacklog
				}
				if w%15 == 9 && step == 30 {
					recoveries.Add(1)
					return 0, errors.New("simulated capture stall")
				}
				return 0, nil
			},
		}
		return &AudioCapture{
			codec:      AudioCodecALAC,
			pcmFrames:  reader,
			pcmPipe:    reader,
			stopShared: func() { _ = reader.Close() },
		}, nil
	}

	err := session.StreamAudioWithRecovery(ctx, acquire, stream)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("StreamAudioWithRecovery = %v, want context.Canceled after 60m simulation", err)
	}

	if got := len(dataConn.packets); got == 0 {
		t.Fatal("expected audio packets to be sent during 60m simulation")
	}
	if recoveries.Load() == 0 {
		t.Fatal("expected simulated capture/backlog recoveries to be exercised")
	}
	if lateDropped == 0 {
		t.Fatal("expected severely late packets to be exercised")
	}
	// Verify monotonic sequence progression across recoveries.
	var prevSeq uint16
	for i, pkt := range dataConn.packets {
		seq := uint16(pkt[2])<<8 | uint16(pkt[3])
		if i > 0 && seq == prevSeq {
			continue // redundant retransmit copy of same seq
		}
		if i > 0 && seq < prevSeq && seq != 1 {
			// New packets should advance monotonically (redundancy sends N, N-1, N-2).
			if prevSeq-seq > audioRedundancyCount {
				t.Fatalf("packet %d seq=%d regressed below redundancy window from %d", i, seq, prevSeq)
			}
		}
		if seq > prevSeq {
			prevSeq = seq
		}
	}
	// Verify bounded final AV timing.
	_, videoLead, audioLead := session.PlayoutTiming()
	if videoLead <= 0 || videoLead > maxAdaptiveAudioLatency {
		t.Fatalf("videoLead=%v out of bounds", videoLead)
	}
	if audioLead != 0 && (audioLead < minAdaptiveAudioLatency || audioLead > maxAdaptiveAudioLatency) {
		t.Fatalf("audioLead=%v out of bounds", audioLead)
	}
}

func TestSharedAudioCodecRecoverEncoder(t *testing.T) {
	codecs := []AudioCodec{AudioCodecALAC}
	if aacELDEncoderAvailable {
		codecs = append(codecs, AudioCodecAACELD)
	}
	for _, codec := range codecs {
		g, err := newSharedAudioCodec(codec)
		if err != nil {
			t.Fatalf("newSharedAudioCodec(%v): %v", codec, err)
		}
		g.pcm = []byte{1, 2, 3, 4}
		g.haveRTP = true
		if err := g.recoverEncoder(); err != nil {
			t.Fatalf("recoverEncoder(%v): %v", codec, err)
		}
		if len(g.pcm) != 0 || g.haveRTP {
			t.Fatalf("recoverEncoder(%v) did not reset partial state", codec)
		}
		g.close()
	}
}

func TestVirtualPipeWireSinkCleanupAndMuteIndependence(t *testing.T) {
	pulse := &fakePulseOutput{}
	manager := audioOutputManager{run: pulse.run}
	monitor, release, err := manager.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire virtual sink: %v", err)
	}
	if monitor != "doubletake.monitor" {
		t.Fatalf("monitor = %q, want doubletake.monitor", monitor)
	}
	vol := &capturedOutputVolume{
		sink:           strings.TrimSuffix(monitor, ".monitor"),
		alreadyApplied: true,
		readLevel: func(context.Context) (float64, bool) {
			return airPlayMutedVolumeDB, true
		},
	}
	if db, ok := vol.read(context.Background()); !ok || db != 0 {
		t.Fatalf("virtual sink volume = (%v, %v), want (0, true) independent of speaker mute", db, ok)
	}
	release()
	if pulse.unloads != 1 {
		t.Fatalf("unloads = %d, want 1 after release", pulse.unloads)
	}
}

func TestLiveAudioBacklog(t *testing.T) {
	const spf = 352
	for _, persistent := range []bool{false, true} {
		t.Run(map[bool]string{false: "drain", true: "stuck"}[persistent], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			ctrl := newAudioTestControlConn()
			ctrl.Close()
			data := &recordingPacketConn{}
			stream := &AudioStream{conn: data, ctrlConn: ctrl, remoteAddr: &netUDPAddrForAudioTest,
				ctrlAddr: &netUDPAddrForAudioTest, ct: byte(AudioCodecALAC), spf: spf,
				latencySamples: samplesFor44k1(85 * time.Millisecond)}
			defer stream.Close()
			var now atomic.Int64
			base := time.Now()
			now.Store(base.UnixNano())
			reader := &simulatedLossLoadPCMReader{now: &now, base: base, spf: spf, maxSteps: 500,
				onStep: func(step int) (time.Duration, error) {
					if step == 0 {
						return 0, nil
					}
					if persistent {
						return 2 * time.Second, nil
					}
					// A scheduler stall leaves 240 frames queued. The source
					// drains at a fixed host instant before live audio resumes.
					if step <= 240 {
						return time.Duration(241-step) * audioSamplesDuration(spf), nil
					}
					if step == 243 {
						return 0, io.EOF
					}
					return 0, nil
				}}
			capture := &AudioCapture{codec: AudioCodecALAC, pcmFrames: reader, pcmPipe: reader, stopShared: func() { _ = reader.Close() }}
			defer capture.Stop()
			session := &MirrorSession{}
			_, _, err := stream.playWithCursor(ctx, capture, audioPlayback{
				now: func() time.Time { return time.Unix(0, now.Load()) }, clockAt: session.audioClockAt,
				timingProtocol: timingProtocolNTP, initialSeq: 1, initialRTP: spf, keepStreamOpen: true, singleSend: true})
			if persistent {
				if err == nil || !strings.Contains(err.Error(), "persistent stale audio backlog") || reader.step <= 200 || reader.step >= 500 {
					t.Fatalf("stuck source: step=%d err=%v", reader.step, err)
				}
				return
			}
			if !errors.Is(err, io.EOF) || len(data.packets) < 3 || len(data.packets) > 14 {
				t.Fatalf("did not resume: packets=%d err=%v", len(data.packets), err)
			}
			for i, pkt := range data.packets {
				if seq := int(pkt[2])<<8 | int(pkt[3]); seq != i+1 {
					t.Fatalf("packet %d seq=%d", i, seq)
				}
			}
		})
	}
}
