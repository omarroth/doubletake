package airplay

import (
	"context"
	"time"
)

// Apple configures the RFC 2198 payload target separately from the number
// of extra datagrams in a burst. Keep the normal two-frame protection on
// clean links. The feedback window and byte budget are sender policy.
const (
	maxAudioREDHistory     = 7
	redFeedbackWindow      = 2 * time.Second
	redExtraBytesPerSecond = 16_000
	redBurstBytes          = 2 * maximumAudioRTPDatagramBytes
)

// Protected by AudioStream.historyMu. A retry of the same missing range
// still gets a reply, but cannot keep extra protection on indefinitely.
type audioREDFeedback struct {
	latest, lastRepair uint16
	target             int
	until              time.Time
}

func (f *audioREDFeedback) repaired(first uint16, count int, now time.Time) {
	last := first + uint16(count-1)
	// Ignore old history and overlapping retries. Compare in sequence
	// space so requests crossing 65535 behave like any other range.
	if count < 1 || f.latest-first >= 64 || f.latest-last >= 64 {
		return
	}
	if now.Before(f.until) {
		if int16(last-f.lastRepair) <= 0 {
			return
		}
	} else {
		f.target = audioRedundancyCount
	}
	f.lastRepair = last
	f.target = min(maxAudioREDHistory, max(f.target, audioRedundancyCount+count))
	f.until = now.Add(redFeedbackWindow)
}

func (as *AudioStream) redTarget(now time.Time) int {
	as.historyMu.RLock()
	defer as.historyMu.RUnlock()
	if now.Before(as.redFeedback.until) {
		return as.redFeedback.target
	}
	return audioRedundancyCount
}

type audioREDFrame struct {
	payload []byte
	rtpTime uint32
	packet  []byte // immutable PT97 wire bytes, separate from PT96 resend history
	blocks  int    // primary plus embedded predecessors
}

// Owned by the media loop. Charge both extra blocks and packet copies to
// one byte budget. A capture backlog cannot replenish it at media speed.
type audioREDSender struct {
	history []audioREDFrame
	credit  int
	updated time.Time
}

func (s *audioREDSender) refill(now time.Time) {
	if s.updated.IsZero() || now.Sub(s.updated) >= time.Second {
		s.credit = redBurstBytes
	} else if now.After(s.updated) {
		s.credit = min(redBurstBytes, s.credit+int(now.Sub(s.updated)*redExtraBytesPerSecond/time.Second))
	}
	s.updated = now
}

func (s *audioREDSender) send(ctx context.Context, as *AudioStream, limiter *audioSendBurstLimiter, primary []byte, stamp uint32, seq uint16, lowHeadroom bool) (int, error) {
	if err := limiter.wait(ctx); err != nil {
		return 0, err
	}
	now := time.Now()
	s.refill(now)
	target := audioRedundancyCount
	if !lowHeadroom {
		target = as.redTarget(now)
	}
	history := s.history[max(0, len(s.history)-target):]
	// Preserve the two ordinary blocks even with no remaining credit.
	extra := 0
	for i := len(history) - audioRedundancyCount - 1; i >= 0; i-- {
		cost := 4 + len(history[i].payload)
		if extra+cost > s.credit {
			history = history[i+1:]
			break
		}
		extra += cost
	}
	payload := composeAudioREDPayload(primary, stamp, history, as.maximumPlainAudioPayloadBytes())
	packet, embedded, err := as.sendAudioREDPacket(payload, primary, stamp, seq)
	if err != nil {
		return 0, err
	}
	for i := audioRedundancyCount; i < embedded; i++ {
		s.credit -= 4 + len(history[len(history)-1-i].payload)
	}

	// A large primary may leave no room for history, or exceed the
	// ten-bit RED length itself on the next send. Walk back by payload
	// count just like APMessageRingCopyNextBurst. Only bridge holes in
	// the normal window, after the new audio, without delaying it.
	covered := embedded
	for target > audioRedundancyCount && covered < min(audioRedundancyCount, len(history)) {
		old := history[len(history)-1-covered]
		if len(old.packet) > s.credit || limiter.reserveDelay(time.Now()) != 0 {
			break
		}
		if _, err := as.conn.WriteTo(old.packet, as.remoteAddr); err != nil {
			return 0, err
		}
		s.credit -= len(old.packet)
		covered += old.blocks
	}
	if len(s.history) == maxAudioREDHistory {
		copy(s.history, s.history[1:])
		s.history = s.history[:maxAudioREDHistory-1]
	}
	s.history = append(s.history, audioREDFrame{payload: primary, rtpTime: stamp, packet: packet, blocks: embedded + 1})
	return embedded, nil
}
