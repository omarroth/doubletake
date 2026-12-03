package airplay

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestBroadcastVideoRecoversOneSinkAtIndependentPicture(t *testing.T) {
	capture := &ScreenCapture{
		frames: &sliceVideoAccessUnitReader{}, format: CaptureFormat{Codec: VideoCodecH264},
		requestSourceKeyFrame: func() error { return nil },
	}
	broadcast := NewBroadcastCapture(capture)
	slow, healthy := broadcast.AddSink(), broadcast.AddSink()
	defer slow.Close()
	defer healthy.Close()
	slow.maxQueuedChunks = 1
	first := time.Now()
	predicted := []byte{0, 0, 0, 1, 0x61, 1}
	missingConfig := []byte{0, 0, 0, 1, 0x65, 2}
	accessPoint := []byte{0, 0, 0, 1, 0x67, 1, 0, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3}
	for index, data := range [][]byte{predicted, predicted, missingConfig, predicted, accessPoint} {
		frame := VideoAccessUnit{AnnexB: data, PTS: first.Add(time.Duration(index) * time.Second / 30)}
		if err := slow.enqueueFrame(frame); err != nil {
			t.Fatal(err)
		}
		if err := healthy.enqueueFrame(frame); err != nil {
			t.Fatal(err)
		}
		got, err := healthy.ReadVideoAccessUnit()
		if err != nil || !bytes.Equal(got.AnnexB, data) || got.PTS != frame.PTS || got.RefreshDecoder {
			t.Fatalf("healthy sink changed on frame %d: %+v, %v", index, got, err)
		}
	}
	select {
	case <-broadcast.keyFrames:
	default:
		t.Fatal("the overflowing sink did not request an encoder keyframe")
	}
	got, err := slow.ReadVideoAccessUnit()
	if err != nil || !bytes.Equal(got.AnnexB, accessPoint) || !got.RefreshDecoder || got.PTS != first.Add(4*time.Second/30) {
		t.Fatalf("slow sink did not restart at the independent picture: %+v, %v", got, err)
	}
	if err := slow.enqueueFrame(VideoAccessUnit{AnnexB: predicted}); err != nil {
		t.Fatal(err)
	}
	got, err = slow.ReadVideoAccessUnit()
	if err != nil || got.RefreshDecoder || !bytes.Equal(got.AnnexB, predicted) {
		t.Fatalf("recovered sink did not resume normal delivery: %+v, %v", got, err)
	}
}

func TestBroadcastVideoRecoveryTimeoutReleasesSink(t *testing.T) {
	broadcast := NewBroadcastCapture(&ScreenCapture{
		frames: &sliceVideoAccessUnitReader{}, requestSourceKeyFrame: func() error { return nil },
	})
	sink := broadcast.AddSink()
	defer sink.Close()
	sink.maxQueuedChunks = 1
	for range 2 {
		if err := sink.enqueueFrame(VideoAccessUnit{AnnexB: []byte{0, 0, 0, 1, 0x61}}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-sink.done:
	case <-time.After(broadcastSinkRecoveryTimeout + time.Second):
		t.Fatal("stalled sink stayed attached without an access point")
	}
	if _, err := sink.ReadVideoAccessUnit(); !errors.Is(err, errBroadcastSinkBacklog) {
		t.Fatalf("recovery timeout = %v, want backlog error", err)
	}
}

func TestHEVCRelayRejectsOpenGOPRestart(t *testing.T) {
	config := []byte{0, 0, 0, 1, 64, 1, 0, 0, 0, 1, 66, 1, 0, 0, 0, 1, 68, 1}
	for _, tc := range []struct {
		typ  byte
		want bool
	}{{20, true}, {19, true}, {21, false}, {16, false}, {1, false}} {
		frame := append(append([]byte(nil), config...), 0, 0, 0, 1, tc.typ<<1, 1)
		if got := isRelayAccessPoint(VideoCodecHEVC, frame); got != tc.want {
			t.Errorf("HEVC NAL type %d restart = %t, want %t", tc.typ, got, tc.want)
		}
	}
}
