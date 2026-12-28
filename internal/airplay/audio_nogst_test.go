//go:build no_gstreamer

package airplay

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Exercise a shared native PCM clock and ALAC encoder with independent
// classic RAOP and AirPlay 2 sessions. Neither room needs an audio device.
func TestNativeAudioTwoRooms(t *testing.T) {
	modern, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{RealtimeAudio: true})
	device, ok := client.AudioOnlyEndpoint()
	if !ok {
		t.Fatal("missing AirPlay 2 audio endpoint")
	}
	ap2, err := OpenAudioOnly(ctx, device, AudioOnlyConfig{}, nil, device.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer ap2.Close()
	if !ap2.airPlay2 {
		t.Fatal("modern receiver did not use AirPlay 2")
	}
	classic, err := NewReceiverServer(ReceiverConfig{ListenAddress: "127.0.0.1:0", Profile: ReceiverProfileRAOP})
	if err != nil {
		t.Fatal(err)
	}
	defer classic.Close()
	go classic.Serve(ctx)
	raop, err := OpenRAOP(ctx, classic.RAOPDevice(), AudioOnlyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer raop.Close()

	var source SharedAudioCapture
	defer source.Close()
	start := func(session *AudioOnlySession) context.CancelFunc {
		t.Helper()
		mediaCtx, cancel := context.WithCancel(ctx)
		capture, err := source.Acquire(mediaCtx, true, session.AudioCodec(), AudioSourceMonitor)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- session.Stream(mediaCtx, capture) }()
		return sync.OnceFunc(func() {
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("audio stream ended with %v", err)
			}
			capture.Stop()
		})
	}
	stopModern := start(ap2)
	defer stopModern()
	stopClassic := start(raop)
	defer stopClassic()
	wait := func(rooms int, target uint64) {
		t.Helper()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			a, b := modern.mediaStats(), classic.mediaStats()
			if a.AudioRTPPackets >= target && b.AudioRTPPackets >= 16 && a.TimingReplies > 0 && b.TimingReplies > 0 {
				if stats := source.Stats(); stats != (SharedAudioStats{Sources: 1, Encoders: 1, Receivers: rooms}) {
					t.Fatalf("expected %d rooms sharing one encoder, got %+v", rooms, stats)
				}
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("missing audio in %d-room test: AirPlay 2 %+v, RAOP %+v", rooms, a, b)
			case <-tick.C:
			}
		}
	}
	wait(2, 16)
	stopClassic()
	wait(1, modern.mediaStats().AudioRTPPackets+16)
}
