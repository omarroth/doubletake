//go:build no_gstreamer && cgo && (darwin || windows)

package airplay

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestNativeDesktopPattern(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	capture, err := StartTestCapture(ctx, CaptureConfig{
		VideoCodec: VideoCodecH264, FPS: 15, Bitrate: 800,
		MaxWidth: 320, MaxHeight: 192,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Stop()
	if got := capture.Format(); got.Width != 320 || got.Height != 192 || got.Codec != VideoCodecH264 {
		t.Fatalf("native capture format = %+v", got)
	}
	var previous time.Time
	for i := 0; i < 8; i++ {
		unit, err := capture.ReadVideoAccessUnit()
		if err != nil {
			t.Fatal(err)
		}
		if len(unit.AnnexB) == 0 || !unit.PTS.After(previous) || time.Since(unit.PTS) < -20*time.Millisecond {
			t.Fatalf("invalid native frame %d at %v", i, unit.PTS)
		}
		previous = unit.PTS
	}
	if err := capture.SetFrameRate(8); err != nil {
		t.Fatal(err)
	}
	if got := capture.Format().FPS; got != 8 {
		t.Fatalf("native capture rate = %d", got)
	}
	cancel()
	capture.Stop()
}

// Exercise the native capability check and negotiated encoder together.
// Hosted macOS runners may have no hardware VideoToolbox encoder.
func TestNativeAutomaticVideo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	p, err := PrepareTestCapture(ctx, CaptureConfig{VideoCodec: VideoCodecAuto, FPS: 30, HWAccel: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	receiver := ReceiverInfo{
		Features: uint64(1) << featureScreenMultiCodec,
		Displays: []DisplayInfo{{WidthPixels: 1280, HeightPixels: 720, WidthPixelsMax: 3840, HeightPixelsMax: 2160}},
	}
	selection, err := receiver.selectVideo(VideoCodecAuto, p.AutomaticHEVCAvailable())
	if err != nil {
		t.Fatal(err)
	}
	capture, err := p.StartWithCodec(selection.width, selection.height, selection.codec)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Stop()
	f := capture.Format()
	t.Logf("selected %s %dx%d on %s, hardware=%v, measured lead=%v", f.Codec, f.Width, f.Height, f.Encoder, f.HardwareEncoded, p.MeasuredVideoLatency())
	if p.AutomaticHEVCAvailable() {
		if runtime.GOOS != "darwin" || !f.HardwareEncoded || p.MeasuredVideoLatency() <= 0 ||
			f.Codec != VideoCodecHEVC || f.Width != 3840 || f.Height != 2160 {
			t.Fatalf("unexpected automatic HEVC format: %+v", f)
		}
	} else if f.Codec != VideoCodecH264 || f.Width != 1280 || f.Height != 720 {
		t.Fatalf("unexpected H.264 fallback: %+v", f)
	}
}
