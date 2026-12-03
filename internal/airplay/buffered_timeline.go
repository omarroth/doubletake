package airplay

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The resume anchor refers to audio already held by the receiver. A short
// lead gives the receiver time to arm playback without rebuffering the file.
const bufferedResumeLead = 250 * time.Millisecond

type bufferedRateReply struct {
	start             time.Time
	firstAvailable    uint32
	hasFirstAvailable bool
}

type bufferedRateCommand func(rate int, rtp uint32, start time.Time) (bufferedRateReply, error)

// bufferedTimeline tracks render time separately from the TCP write head.
// All offsets are counted from the first sample and converted to RTP only
// when issuing an anchor, so pause and resume work across timestamp wrap.
type bufferedTimeline struct {
	mu         sync.Mutex
	changed    chan struct{}
	sampleRate uint64
	firstRTP   uint32
	start      time.Time // render time of the first sample on the current timeline
	paused     bool
	frozen     uint64
	sent       uint64
	eof        bool
}

func newBufferedTimeline(sampleRate int, firstRTP uint32) *bufferedTimeline {
	return &bufferedTimeline{changed: make(chan struct{}), sampleRate: uint64(sampleRate), firstRTP: firstRTP}
}

func (t *bufferedTimeline) begin(start time.Time) {
	t.mu.Lock()
	t.start = start
	t.mu.Unlock()
}

func (t *bufferedTimeline) recordSent(samples uint64) {
	t.mu.Lock()
	t.sent = samples
	t.mu.Unlock()
}

func (t *bufferedTimeline) markEOF() {
	t.mu.Lock()
	t.eof = true
	t.mu.Unlock()
}

func (t *bufferedTimeline) duration(samples uint64) time.Duration {
	return time.Duration(samples/t.sampleRate)*time.Second + time.Duration(samples%t.sampleRate)*time.Second/time.Duration(t.sampleRate)
}

func (t *bufferedTimeline) wait(ctx context.Context, sample uint64, lead time.Duration) error {
	for {
		t.mu.Lock()
		paused, changed := t.paused, t.changed
		target := t.start.Add(t.duration(sample)).Add(-lead)
		t.mu.Unlock()
		if paused {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
				continue
			}
		}
		delay := time.Until(target)
		if delay <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-changed:
		case <-ctx.Done():
		}
		timer.Stop()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (t *bufferedTimeline) position(now time.Time) uint64 {
	if t.paused {
		return t.frozen
	}
	elapsed := now.Sub(t.start)
	if elapsed <= 0 {
		return 0
	}
	samples := uint64(elapsed/time.Second)*t.sampleRate + uint64(elapsed%time.Second)*t.sampleRate/uint64(time.Second)
	if samples > t.sent {
		return t.sent
	}
	return samples
}

func (t *bufferedTimeline) serveControls(ctx context.Context, local, receiver <-chan PlaybackControl, setRate bufferedRateCommand, stop func()) {
	for {
		var control PlaybackControl
		var ok bool
		select {
		case <-ctx.Done():
			return
		case control, ok = <-local:
			if !ok {
				local = nil
				continue
			}
		case control, ok = <-receiver:
			if !ok {
				receiver = nil
				continue
			}
		}
		if control.Action == PlaybackStop {
			stop()
			return
		}
		state, err := t.control(control.Action, setRate)
		if control.Report != nil {
			control.Report(state, err)
		} else if err != nil {
			dbg("[AUDIO] buffered receiver command %d: %v", control.Action, err)
		}
	}
}

func (t *bufferedTimeline) control(action PlaybackAction, setRate bufferedRateCommand) (PlaybackState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.start.IsZero() {
		if action == PlaybackStatus {
			return PlaybackState{}, nil
		}
		return PlaybackState{}, errors.New("buffered audio is still preparing")
	}
	now := time.Now()
	if action == PlaybackStatus {
		rate := 1.0
		if t.paused {
			rate = 0
		}
		return PlaybackState{Position: t.duration(t.position(now)).Seconds(), Duration: t.duration(t.sent).Seconds(), Rate: rate,
			HasPosition: true, HasDuration: t.eof, HasRate: true}, nil
	}
	var paused bool
	switch action {
	case PlaybackToggle:
		paused = !t.paused
	case playbackPause:
		paused = true
	case playbackResume:
		paused = false
	default:
		return PlaybackState{}, fmt.Errorf("unsupported buffered playback action %d", action)
	}
	if paused == t.paused {
		return PlaybackState{}, nil
	}
	if paused {
		position := t.position(now)
		reply, err := setRate(0, t.firstRTP+uint32(position), time.Time{})
		if err != nil {
			return PlaybackState{}, err
		}
		if reply.hasFirstAvailable {
			delta := int32(reply.firstAvailable - (t.firstRTP + uint32(position)))
			available := int64(position) + int64(delta)
			if available >= 0 && uint64(available) <= t.sent {
				position = uint64(available)
			}
		}
		t.frozen = position
	} else {
		start := now.Add(bufferedResumeLead)
		reply, err := setRate(1, t.firstRTP+uint32(t.frozen), start)
		if err != nil {
			return PlaybackState{}, err
		}
		t.start = reply.start.Add(-t.duration(t.frozen))
	}
	t.paused = paused
	close(t.changed)
	t.changed = make(chan struct{})
	return PlaybackState{}, nil
}
