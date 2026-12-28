package airplay

import (
	"context"
	"fmt"
	"runtime"
	"time"
)

// A native build registers the capture paths supported by its operating system.
var openNativeVideo func(startup, lifetime context.Context, cfg CaptureConfig, test bool) (*ScreenCapture, error)

func prepareNativeVideo(ctx context.Context, cfg CaptureConfig, test bool) (*CapturePreparation, error) {
	if openNativeVideo == nil {
		return nil, fmt.Errorf("desktop video on this platform requires a GStreamer build")
	}
	if cfg.X11WindowID != 0 || cfg.X11WindowName != "" {
		return nil, fmt.Errorf("X11 window options require the X11 capture backend")
	}
	if cfg.HWAccel != "" && cfg.HWAccel != "auto" && cfg.HWAccel != "none" {
		return nil, fmt.Errorf("this native capture backend accepts -hwaccel auto or none")
	}
	if runtime.GOOS == "windows" && cfg.VideoCodec == VideoCodecHEVC {
		return nil, fmt.Errorf("native Windows capture supports H.264")
	}
	kind := capturePreparationNativeDesktop
	if test {
		kind = capturePreparationTest
	}
	p := &CapturePreparation{ctx: ctx, cfg: cfg, kind: kind, timestampedOutput: true}
	if runtime.GOOS == "darwin" && cfg.VideoCodec == VideoCodecAuto && cfg.HWAccel != "none" {
		p.automaticHEVCAvail, p.measuredVideoLatency = cachedAutomaticHEVCProfile(cfg.FPS, probeNativeHEVC)
	}
	return p, nil
}

// Exercise the same native encoder as a real session without requesting
// desktop access. The live encoder must still pass the hardware check below.
func probeNativeHEVC(fps int) (bool, time.Duration) {
	return probe4KHEVC(fps, "auto", func(ctx context.Context, cfg CaptureConfig) (*ScreenCapture, error) {
		return startNativeCapture(ctx, ctx, cfg, true, true)
	})
}

func startNativeCapture(startup, lifetime context.Context, cfg CaptureConfig, test, automatic bool) (*ScreenCapture, error) {
	capture, err := openNativeVideo(startup, lifetime, cfg, test)
	if err != nil {
		return nil, err
	}
	if automatic && cfg.VideoCodec == VideoCodecHEVC && !capture.Format().HardwareEncoded {
		capture.Stop()
		return nil, fmt.Errorf("automatic HEVC requires a hardware encoder")
	}
	return capture, nil
}
