package airplay

import (
	"testing"
	"time"
)

func TestAudioClockHour(t *testing.T) {
	for _, spf := range []uint32{352, 480} {
		const epoch uint32 = 0xffff0000
		clock := newAudioRTPClock(epoch)
		base := time.Unix(1, 0)
		tiers, ok := dynamicAudioLatencyTiers(samplesFor44k1(defaultAudioLatencyNormal))
		if !ok {
			t.Fatal("no latency tiers")
		}
		sent, lost, late := 0, 0, 0
		for pos := uint32(0); pos < 3600*audioSampleRate; pos += spf {
			i := pos / spf
			pts := base.Add(audioSamplesDuration(uint64(pos)))
			rtp, reset := clock.mapFramePosition(audioPCMFramePosition{PTS: pts, SourceRTP: pos, HasSourceRTP: true}, spf)
			if reset || rtp != epoch+pos {
				t.Fatalf("clock discontinuity at %d: %d", pos, rtp)
			}
			lead := clampAdaptiveAudioSamples(tiers[(i/500)%5], tiers)
			delay := 2 * time.Millisecond
			if i%1009 < 5 {
				delay = 700 * time.Millisecond
			}
			stale := audioFrameIsStale(pts, pts.Add(delay), lead, 0)
			if stale != (delay > 500*time.Millisecond) {
				t.Fatal("late classification", pos)
			}
			if stale {
				late++
				continue
			}
			if i%101 == 0 {
				lost++
				continue
			}
			sent++
			if at, valid := clock.rtpAt(pts); !valid || at != rtp {
				t.Fatalf("mapping after gap %d: %d vs %d", pos, at, rtp)
			}
		}
		if sent == 0 || lost == 0 || late == 0 {
			t.Fatal("missing scenario")
		}
		t.Logf("spf=%d packets delivered=%d simulated loss=%d late=%d", spf, sent, lost, late)
	}
}
