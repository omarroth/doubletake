package airplay

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBufferedTimelinePauseFreezesPacingAndResumesAcrossRTPWrap(t *testing.T) {
	const sampleRate = 48000
	const pausedSample = 24000
	const outputHead = 3 * sampleRate
	firstRTP := ^uint32(0) - 700
	timeline := newBufferedTimeline(sampleRate, firstRTP)
	timeline.begin(time.Now().Add(-500 * time.Millisecond))
	timeline.recordSent(outputHead)
	timeline.markEOF()

	var requests []int
	var renderAt time.Time
	setRate := func(rate int, rtp uint32, start time.Time) (bufferedRateReply, error) {
		requests = append(requests, rate)
		switch rate {
		case 0:
			if !start.IsZero() {
				t.Errorf("pause requested a time anchor %v", start)
			}
			return bufferedRateReply{firstAvailable: firstRTP + pausedSample, hasFirstAvailable: true}, nil
		case 1:
			if start.IsZero() || rtp != firstRTP+pausedSample {
				t.Errorf("resume anchor = %d at %v, want frozen wrapped sample", rtp, start)
			}
			renderAt = start.Add(10 * time.Millisecond)
			return bufferedRateReply{start: renderAt}, nil
		default:
			return bufferedRateReply{}, errors.New("unexpected playback rate")
		}
	}
	if _, err := timeline.control(playbackPause, setRate); err != nil {
		t.Fatal(err)
	}
	state, err := timeline.control(PlaybackStatus, setRate)
	if err != nil || state.Rate != 0 || state.Position != .5 || !state.HasDuration || state.Duration != 3 {
		t.Fatalf("paused state = %+v, %v", state, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- timeline.wait(ctx, pausedSample, 0) }()
	select {
	case err := <-finished:
		t.Fatalf("paused timeline advanced: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := timeline.control(PlaybackToggle, setRate); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil || time.Now().Before(renderAt) {
		t.Fatalf("resumed timeline rendered before %v or failed: %v", renderAt, err)
	}
	if len(requests) != 2 || requests[0] != 0 || requests[1] != 1 {
		t.Fatalf("rate requests = %v", requests)
	}
}

func TestBufferedTimelineUsesReportedRenderStartOnSameClock(t *testing.T) {
	scheduled := time.Now()
	const now = 1_701_000_000_600_000_000
	const clockID = 0x8888000000000001
	anchor := bufferedAudioAnchor(10, now+175_000_000, clockID)
	response := map[string]any{
		"renderStartNetworkTimeSecs":       anchor["networkTimeSecs"],
		"renderStartNetworkTimeFrac":       anchor["networkTimeFrac"],
		"renderStartNetworkTimeTimelineID": anchor["networkTimeTimelineID"],
		"renderStartNetworkTimeFlags":      0,
	}
	if got := bufferedRenderStart(response, scheduled, now, clockID); got.Sub(scheduled.Add(175*time.Millisecond)).Abs() > time.Nanosecond {
		t.Fatalf("reported render start = %v, want 175 ms after the requested anchor", got.Sub(scheduled))
	}
	if got := bufferedRenderStart(response, scheduled, now, 2); got != scheduled {
		t.Fatalf("accepted a render start from a different clock: %v", got)
	}
}
