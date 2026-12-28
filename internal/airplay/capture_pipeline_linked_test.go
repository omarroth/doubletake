//go:build cgo && (linux || darwin || windows) && !no_gstreamer

package airplay

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

func TestLinkedBuildReportsInProcessGStreamer(t *testing.T) {
	if !HasInProcessGStreamer() {
		t.Fatal("linked build did not report in-process GStreamer support")
	}
}

func TestLinkedPipelineArgumentsNameControllableElements(t *testing.T) {
	got, err := linkedPipelineArguments([]string{
		"--quiet", "videotestsrc", "!", "x264enc", "bitrate=1000", "!",
		"h264parse", "!", "fdsink", "fd=1", "sync=false", "async=false",
	}, "x264enc")
	if err != nil {
		t.Fatal(err)
	}
	pipeline := strings.Join(got, " ")
	if !strings.Contains(pipeline, "x264enc name="+linkedEncoderName+" bitrate=1000") {
		t.Fatalf("encoder was not named in %q", pipeline)
	}
	if !strings.HasSuffix(pipeline, "appsink name="+linkedOutputName+" sync=false async=false max-buffers=8 drop=false wait-on-eos=false") {
		t.Fatalf("fdsink was not replaced in %q", pipeline)
	}
	if strings.Contains(pipeline, "fd=1") || strings.Contains(pipeline, "--quiet") {
		t.Fatalf("gst-launch-only arguments remain in %q", pipeline)
	}
}

func TestLinkedEncoderBitrateUnitsCoverSelectedBackends(t *testing.T) {
	tests := []struct {
		encoder string
		value   uint64
		v4l2    bool
	}{
		{"x264enc", 2500, false},
		{"x265enc", 2500, false},
		{"vulkanh264enc", 2500, false},
		{"nvh264enc", 2500, false},
		{"nvh265enc", 2500, false},
		{"vah264enc", 2500, false},
		{"openh264enc", 2_500_000, false},
		{"v4l2h264enc", 2_500_000, true},
	}
	for _, test := range tests {
		value, v4l2, err := linkedEncoderBitrateValue(test.encoder, 2500)
		if err != nil {
			t.Fatalf("%s: %v", test.encoder, err)
		}
		if value != test.value || v4l2 != test.v4l2 {
			t.Errorf("%s setting = (%d, %t), want (%d, %t)", test.encoder, value, v4l2, test.value, test.v4l2)
		}
	}
}

func TestLinkedTestCaptureChangesBitrateAndRequestsKeyFrame(t *testing.T) {
	if !hasGstElement("x264enc") || !supportsTimestampedVideoOutput(VideoCodecH264) {
		t.Skip("GStreamer H.264 timestamp pipeline is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	capture, err := StartTestCapture(ctx, CaptureConfig{
		FPS: 10, Bitrate: 1000, HWAccel: "none", VideoCodec: VideoCodecH264,
		MaxWidth: 320, MaxHeight: 180,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Stop()
	if !capture.SupportsRuntimeVideoControl() {
		t.Fatal("linked capture did not advertise runtime video control")
	}

	if err := capture.SetBitrateKbps(700); err != nil {
		t.Fatalf("change live x264 bitrate: %v", err)
	}
	if got := capture.Format().BitrateKbps; got != 700 {
		t.Fatalf("reported bitrate = %d kbps, want 700", got)
	}
	if err := capture.SetFrameRate(5); err != nil {
		t.Fatalf("change live pipeline frame rate: %v", err)
	}
	if got := capture.Format().FPS; got != 5 {
		t.Fatalf("reported frame rate = %d, want 5", got)
	}
	if err := capture.RequestKeyFrame(); err != nil {
		t.Fatalf("request live x264 key frame: %v", err)
	}

	for frame := 0; frame < 20; frame++ {
		unit, err := capture.ReadVideoAccessUnit()
		if err != nil {
			t.Fatal(err)
		}
		for _, wrapped := range splitAnnexBAccessUnit(unit.AnnexB) {
			raw := stripStartCode(wrapped)
			if len(raw) != 0 && raw[0]&0x1f == 5 {
				return
			}
		}
	}
	t.Fatal("encoder did not produce an IDR after force-key-unit request")
}

func TestMain10MediaNegotiation(t *testing.T) {
	if !hasGstElement("x265enc") || !supportsTimestampedVideoOutput(VideoCodecHEVC) {
		t.Skip("needs x265 and RTP timestamps")
	}
	enc, err := selectGstHEVCEncoder(CaptureConfig{}, hasGstElement, false, "none", 800, 10)
	if err != nil {
		t.Fatal(err)
	}
	hdr := DisplayHDRInfo{HDRMode: "HDR10", CodecStrings: []string{"hvc1.2.4.L120.B0"}}
	session := &MirrorSession{events: &mirrorEvents{info: &ReceiverInfo{Displays: []DisplayInfo{{HDRSupportedModes: []DisplayHDRInfo{hdr}}}}}}
	if got := session.mediaEncoder(enc); got.rawFormat != "I420" {
		t.Fatal("inactive HDR mode changed the pipeline")
	}
	session.events.info.Displays[0].HDRInfo = hdr
	enc = session.mediaEncoder(enc)
	// Independently exercise a fixed 10-bit path without videoconvert.
	// Main-only plugins must still encode the HDR source through the 8-bit path.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe := []string{"videotestsrc", "num-buffers=1", "!", "video/x-raw,format=I420_10LE,width=160,height=90,framerate=5/1",
		"!", "x265enc", "tune=zerolatency", "!", "video/x-h265,profile=main-10", "!", "fakesink"}
	hdrDepth := byte(2)
	if err := probeGstPipeline(ctx, probe); err != nil {
		if ctx.Err() != nil || enc.rawFormat != "I420" {
			t.Fatalf("Main 10 probe failed with selected format %s: %v", enc.rawFormat, err)
		}
		t.Logf("checking 8-bit fallback on Main-only x265: %v", err)
		hdrDepth = 0
	}
	for _, tc := range []struct {
		caps  string
		depth byte
	}{
		{"I420,colorimetry=bt709", 0},
		{"I420_10LE,colorimetry=bt2100-pq", hdrDepth},
	} {
		t.Run(tc.caps, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			args := buildGstVideoPipeline(gstStage{"videotestsrc", "num-buffers=3"}, []gstStage{{"video/x-raw,width=160,height=90,framerate=5/1,format=" + tc.caps}}, nil, enc, 160, 90, true)
			pipeline, err := launchGStreamerPipeline(ctx, args, enc, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer pipeline.stdout.Close()
			reader := newRTPVideoAccessUnitReader(pipeline.stdout, VideoCodecHEVC)
			unit, err := reader.ReadVideoAccessUnit()
			if err != nil {
				t.Fatal(err)
			}
			for _, nal := range splitAnnexBAccessUnit(unit.AnnexB) {
				raw := stripStartCode(nal)
				if hevcNALType(raw) != 33 {
					continue
				}
				info, ok := parseHEVCSPS(raw)
				if !ok || info.bitDepthLumaMinus8 != tc.depth || info.bitDepthChromaMinus8 != tc.depth {
					t.Fatalf("unexpected HEVC SPS %+v", info)
				}
				return
			}
			t.Fatal("missing HEVC SPS")
		})
	}
}

func TestLinkedLiveCanvas(t *testing.T) {
	for _, tc := range []struct {
		codec           VideoCodec
		encoder, method string
	}{
		{VideoCodecH264, "x264enc", "none"},
		{VideoCodecHEVC, "x265enc", "none"},
		{VideoCodecH264, "openh264enc", "openh264"},
	} {
		t.Run(tc.encoder, func(t *testing.T) {
			codec := tc.codec
			if !hasGstElement(tc.encoder) || !supportsTimestampedVideoOutput(codec) {
				t.Skip("missing software encoder or timestamps")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			capture, err := StartTestCapture(ctx, CaptureConfig{FPS: 10, Bitrate: 800, HWAccel: tc.method, VideoCodec: codec, MaxWidth: 320, MaxHeight: 180})
			if err != nil {
				t.Fatal(err)
			}
			defer capture.Stop()
			if capture.canvas == nil {
				t.Fatal("no live canvas")
			}
			events := &mirrorEvents{}
			if _, err := events.prepare(&ReceiverInfo{Features: 1 << featureScreenMultiCodec}); err != nil {
				t.Fatal(err)
			}
			session := &MirrorSession{events: events, videoCodec: codec}
			capture.canvas.attach(session)
			defer capture.canvas.detach(session)
			packetizer := mirrorVideoPacketizer{codec: codec}
			var last time.Time
			for _, size := range [][2]int{{320, 180}, {640, 360}, {320, 180}} {
				if !last.IsZero() {
					body, err := plist.Marshal(map[string]any{"type": "updateDisplayInfo", "displays": []any{map[string]any{"widthPixels": size[0], "heightPixels": size[1]}}}, plist.BinaryFormat)
					if err != nil {
						t.Fatal(err)
					}
					keys := make(chan struct{}, 1)
					if err := handleMirrorEvent(eventRequest{method: "POST", path: "/command", body: body}, nil, keys, time.Now(), events); err != nil || len(keys) != 1 {
						t.Fatalf("display event: %v", err)
					}
					capture.canvas.refresh(session)
					if f := capture.Format(); f.Width != size[0] || f.Height != size[1] {
						t.Fatalf("capture format %+v", f)
					}
					if err := capture.RequestKeyFrame(); err != nil {
						t.Fatal(err)
					}
				}
				for {
					unit, err := capture.ReadVideoAccessUnit()
					if err != nil {
						t.Fatalf("waiting for %v: %v", size, err)
					}
					if unit.PTS.IsZero() || !unit.PTS.After(last) {
						t.Fatalf("timestamp step %v to %v", last, unit.PTS)
					}
					last = unit.PTS
					frame := packetizer.packetize(unit.AnnexB)
					if !frame.keyframe || !packetizer.ready(frame) || !packetizer.needsConfiguration() {
						continue
					}
					_, w, h, err := packetizer.configuration()
					if err != nil {
						t.Fatal(err)
					}
					packetizer.configured()
					if w == size[0] && h == size[1] {
						break
					}
				}
			}
		})
	}
}

func TestLiveWaylandCanvas(t *testing.T) {
	if !hasGstElement("x264enc") || !hasGstProperty("compositor", "force-live") || !supportsTimestampedVideoOutput(VideoCodecH264) {
		t.Skip("missing x264, live compositor or timestamps")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cfg := CaptureConfig{FPS: 10, Bitrate: 800, HWAccel: "none", VideoCodec: VideoCodecH264}
	enc, err := selectGstEncoderWithProbe(cfg, hasGstElement, false)
	if err != nil {
		t.Fatal(err)
	}
	// Substitute a live pixel source at the PipeWire boundary.
	pipelineArgs := buildSystemWaylandVideoPipeline(3, 42, 10, enc, 320, 180, true)
	args := []string{"--quiet", "videotestsrc", "is-live=true", "!", "video/x-raw,width=800,height=450,framerate=10/1", "!", "identity"}
	for i, arg := range pipelineArgs {
		if arg == "!" {
			args = append(args, pipelineArgs[i:]...)
			break
		}
	}
	pipeline, err := launchGStreamerPipeline(ctx, args, enc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pipeline.stdout.Close()
	reader := newRTPVideoAccessUnitReader(pipeline.stdout, VideoCodecH264)
	for i, want := range []int{320, 640, 320} {
		if i != 0 {
			if err := pipeline.runtime.(canvasRuntime).setCanvas(want, want*9/16); err != nil {
				t.Fatal(err)
			}
		}
		for {
			unit, err := reader.ReadVideoAccessUnit()
			if err != nil {
				t.Fatalf("waiting for width %d: %v", want, err)
			}
			found := false
			for _, nal := range splitAnnexBAccessUnit(unit.AnnexB) {
				raw := stripStartCode(nal)
				if len(raw) > 0 && raw[0]&31 == 7 {
					if w, _, ok := spsDimensions(raw); ok && w == want {
						found = true
					}
				}
			}
			if found {
				break
			}
		}
	}
}

// A short clip can reach EOS while the first appsink pull is still pending.
func TestLinkedShortAudioDrain(t *testing.T) {
	if !hasGstElement("wavparse") {
		t.Skip("requires GStreamer WAV parsing")
	}
	source := filepath.Join(t.TempDir(), "short.wav")
	pcm := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6}, 765)
	writeBufferedAudioWAV(t, source, pcm)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range 12 {
		pipeline, err := launchAudioPipeline(ctx, []string{
			"uridecodebin", "uri=" + strconv.Quote(mediaSourceURI(source)), "!", "audio/x-raw", "!", "audioconvert", "!", "audioresample", "!",
			"audio/x-raw,rate=48000,channels=2,format=S24LE,layout=interleaved", "!", "fdsink", "fd=1",
		}, false)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(pipeline.stdout)
		pipeline.stdout.Close()
		if decodeErr := <-pipeline.waitResult; decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if err != nil || !bytes.Equal(got, pcm) {
			t.Fatalf("iteration %d read %d bytes, want %d, err=%v", i, len(got), len(pcm), err)
		}
	}
}
