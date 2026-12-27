//go:build cgo && (linux || darwin || windows) && !no_gstreamer

package daemon

import (
	"context"
	"fmt"
	"io"
	"log"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"doubletake/internal/airplay"
)

func TestDaemonRAOPSharedAudioPlayout(t *testing.T) {
	testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileRAOP})
}

func TestDaemonRAOPAndMirrorSharedAudioPlayout(t *testing.T) {
	if err := exec.Command("gst-inspect-1.0", "openh264enc").Run(); err != nil {
		t.Skip("requires the OpenH264 encoder")
	}
	t.Run("speaker first", func(t *testing.T) {
		testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileUxPlay})
	})
	t.Run("display first", func(t *testing.T) {
		testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileUxPlay, displayFirst: true})
	})
}

func TestDaemonRAOPAndAirPlay2AudioSharedPlayout(t *testing.T) {
	testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileRoku})
}

func TestDaemonAirPlay2SpeakersSharedPlayout(t *testing.T) {
	testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileModern, airPlay2Speaker: true})
}

func TestDaemonAirPlay2SpeakerJoinsActiveMirror(t *testing.T) {
	if err := exec.Command("gst-inspect-1.0", "openh264enc").Run(); err != nil {
		t.Skip("requires the OpenH264 encoder")
	}
	testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileUxPlay, displayFirst: true, airPlay2Speaker: true})
}

func TestDaemonNoVideoStreamsAudioToDisplayRAOPEndpoint(t *testing.T) {
	testSharedAudioPlayout(t, sharedAudioPlayoutCase{other: airplay.ReceiverProfileRAOP, noVideo: true})
}

type sharedAudioPlayoutCase struct {
	other                                  airplay.ReceiverProfile
	noVideo, displayFirst, airPlay2Speaker bool
}

func testSharedAudioPlayout(t *testing.T, test sharedAudioPlayoutCase) {
	t.Helper()
	mirror := test.other == airplay.ReceiverProfileUxPlay
	classic := test.other == airplay.ReceiverProfileRAOP
	if err := exec.Command("gst-inspect-1.0", "rtponviftimestamp").Run(); err != nil {
		t.Skip("requires GStreamer ONVIF audio timestamps")
	}
	if err := exec.Command("gst-inspect-1.0", "alacdec").Run(); err != nil {
		if err := exec.Command("gst-inspect-1.0", "avdec_alac").Run(); err != nil {
			t.Skip("requires a GStreamer ALAC decoder")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	type playout struct {
		hash                uint64
		deadline, presented time.Time
	}
	events := [2]chan playout{make(chan playout, 2048), make(chan playout, 2048)}
	var receivers [2]*airplay.ReceiverServer
	devices := make([]airplay.AirPlayDevice, len(receivers))
	for i := range receivers {
		index := i
		cfg := airplay.ReceiverConfig{
			ListenAddress: fmt.Sprintf("127.0.0.%d:0", i+1),
			Profile:       airplay.ReceiverProfileRAOP, DecodeMedia: true,
			Logger: log.New(io.Discard, "", 0), AudioDropEvery: 13,
			AudioProbe: func(hash uint64, deadline, presented time.Time) {
				select {
				case events[index] <- playout{hash: hash, deadline: deadline, presented: presented}:
				default:
				}
			},
		}
		if i == 1 {
			cfg.Profile = test.other
			switch test.other {
			case airplay.ReceiverProfileUxPlay:
				cfg.DeviceID = "02:00:00:00:00:02"
				cfg.DisplayWidth, cfg.DisplayHeight = 320, 180
			case airplay.ReceiverProfileRAOP:
				cfg.Auth, cfg.Code = airplay.ReceiverAuthDigest, "fixture-password"
				cfg.RAOPAuthSetup = true
			default:
				cfg.RealtimeAudio = true
			}
		} else if test.airPlay2Speaker {
			cfg.Profile = airplay.ReceiverProfileRoku
			cfg.RealtimeAudio = true
		}
		server, err := airplay.NewReceiverServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		go server.Serve(ctx)
		receivers[i] = server
		if cfg.Profile == airplay.ReceiverProfileRAOP {
			devices[i] = server.RAOPDevice()
		} else {
			devices[i] = server.AirPlayDevice()
		}
		if i == 1 && classic {
			// A dual-advertised speaker uses the RAOP service port.
			devices[i].RAOPOnly = false
			devices[i].Port = 7000
			devices[i].Features = airplay.FeatureTransientPairing
			if test.noVideo {
				devices[i].Features |= airplay.FeatureScreen
			}
		}
	}
	// Deliberately do not run background mDNS or start a desktop session.
	d, err := New(Config{
		CredFile: filepath.Join(t.TempDir(), "credentials.json"), TestMode: true, NoVideo: test.noVideo, FPS: 10, Bitrate: 500, HWAccel: "openh264",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	d.devices = devices
	if !classic && !mirror {
		// Connect to the AirPlay 2 speaker by address, without a discovery entry.
		d.devices = devices[:1]
	}

	wait := func(label string, condition func() bool) {
		t.Helper()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for !condition() {
			select {
			case <-ctx.Done():
				t.Fatalf("%s: %v, daemon=%+v, room1=%+v, room2=%+v",
					label, ctx.Err(), d.handleStatus(), receivers[0].Stats(), receivers[1].Stats())
			case <-ticker.C:
			}
		}
	}

	connect := func(index int, code string) {
		t.Helper()
		device := devices[index]
		req := Request{Target: device.IP, DeviceID: device.DeviceID, Pin: code}
		if index == 1 && !classic && !mirror {
			req.Port = device.Port
		}
		reply := d.handleConnect(req)
		if !reply.OK {
			t.Fatalf("connect receiver %d: %+v", index, reply)
		}
	}
	first, second := 0, 1
	if test.displayFirst {
		first, second = second, first
	}
	connect(first, "")
	wait("first receiver started", func() bool { return receivers[first].Stats().AudioPackets > 10 })
	connect(second, "")
	if classic {
		wait("second receiver requests Digest password", func() bool {
			status := d.handleStatus()
			return status.NeedsCredential && status.CredentialKind == CredentialKindPassword
		})
		connect(1, "fixture-password")
	}

	wait("both receivers played with successful retransmits", func() bool {
		for _, server := range receivers {
			a := server.Stats().Playback
			if a.AudioPlayedSamples < 50*352 || a.AudioRecovered == 0 {
				return false
			}
		}
		return true
	})

	status := d.handleStatus()
	wantVideoEncoders := 0
	if mirror {
		wantVideoEncoders = 1
	}
	if status.SharedAudio.Sources != 1 || status.SharedAudio.Encoders != 1 || status.VideoEncoders != wantVideoEncoders || len(status.Streams) != 2 {
		t.Fatalf("capture/encoder sharing: %+v", status)
	}
	wantLead := int64(2000)
	if test.displayFirst {
		wantLead = 250
	}
	for i, entry := range status.Streams {
		protocol, videoLead := "raop", int64(0)
		if i == 1 && mirror {
			protocol, videoLead = "airplay-mirror", wantLead
		} else if devices[i].SupportsAirPlay2Audio() {
			protocol = "airplay2-audio"
		}
		if entry.AudioOnly != (videoLead == 0) || !entry.HasAudio || entry.AudioLeadMS != wantLead || entry.VideoLeadMS != videoLead ||
			entry.Protocol != protocol || entry.TimingProtocol != "NTP" || entry.State != StateStreaming {
			t.Fatalf("unexpected stream status: %+v", entry)
		}
	}
	for i, server := range receivers {
		stats := server.Stats()
		playback := stats.Playback
		if (i == 0 && !test.airPlay2Speaker || classic) && stats.TimingReplies != 3 ||
			(i == 0 || !mirror) && stats.VideoPackets != 0 ||
			i == 1 && mirror && playback.VideoPlayed == 0 ||
			playback.AudioPeak == 0 || playback.AudioMissingSamples != 0 || playback.AudioLost != 0 ||
			playback.DecodeErrors != 0 || playback.AudioCryptoErrors != 0 || playback.TimestampErrors != 0 || playback.QueueOverruns != 0 {
			t.Fatalf("invalid headless audio playback: %+v", stats)
		}
	}

	firstRoom := make(map[uint64]playout)
	for range len(events[0]) {
		event := <-events[0]
		firstRoom[event.hash] = event
	}
	overlap := 0
	var maxDeadlineSkew, maxPlayoutSkew time.Duration
	for range len(events[1]) {
		event := <-events[1]
		if first, ok := firstRoom[event.hash]; ok {
			overlap++
			maxDeadlineSkew = max(maxDeadlineSkew, event.deadline.Sub(first.deadline).Abs())
			maxPlayoutSkew = max(maxPlayoutSkew, event.presented.Sub(first.presented).Abs())
		}
	}
	t.Logf("compared %d identical PCM frames: max deadline skew %v, max simulated playout skew %v",
		overlap, maxDeadlineSkew, maxPlayoutSkew)
	if overlap < 20 || maxDeadlineSkew > 2*time.Millisecond || maxPlayoutSkew > 35*time.Millisecond {
		t.Fatalf("expected at least 20 common frames aligned across both rooms")
	}
	if classic {
		firstBefore := receivers[0].Stats().ParameterRequests
		secondBefore := receivers[1].Stats().ParameterRequests
		if firstBefore != 2 || secondBefore != 2 {
			t.Fatal("both speakers must initialize playback with their current volume")
		}
		if response := d.handleSetMute(Request{Target: devices[1].IP}, true); !response.OK {
			t.Fatalf("mute: %+v", response)
		}
		if response := d.handleSetMute(Request{Target: devices[1].IP}, false); !response.OK {
			t.Fatalf("unmute: %+v", response)
		}
		if receivers[0].Stats().ParameterRequests != firstBefore || receivers[1].Stats().ParameterRequests != secondBefore+3 {
			t.Fatal("targeted mute must read, mute and restore only the second room")
		}
	}

	req := Request{Cmd: "volume", Target: devices[1].IP}
	checkVolume := func(want float64) {
		t.Helper()
		resp := d.handleRequest(Request{Cmd: "volume", Target: req.Target})
		if !resp.OK || resp.VolumeDB == nil || *resp.VolumeDB != want {
			t.Fatalf("receiver volume: got %+v, want %v dB", resp, want)
		}
	}
	firstBefore := receivers[0].Stats().ParameterRequests
	level := -12.5
	req.VolumeDB = &level
	if reply := d.handleRequest(req); !reply.OK {
		t.Fatal(reply.Error)
	}
	checkVolume(level)
	if reply := d.handleSetMute(req, true); !reply.OK {
		t.Fatal(reply.Error)
	}
	level = -18
	if reply := d.handleRequest(req); !reply.OK {
		t.Fatal(reply.Error)
	}
	checkVolume(-144)
	if reply := d.handleSetMute(req, false); !reply.OK {
		t.Fatal(reply.Error)
	}
	checkVolume(level)
	if got := receivers[0].Stats().ParameterRequests; got != firstBefore {
		t.Fatal("volume controls reached the other room")
	}

	if response := d.handleDisconnect(Request{Target: devices[0].IP}); !response.OK {
		t.Fatalf("disconnect first room: %+v", response)
	}
	// Buffered playout alone can continue after the sender has stopped.
	// Require new packets on the surviving connection as well.
	before := receivers[1].Stats()
	wait("remaining room keeps playing on the same source", func() bool {
		after := receivers[1].Stats()
		status := d.handleStatus()
		return after.AudioPackets >= before.AudioPackets+10 && after.Playback.AudioPlayedSamples > before.Playback.AudioPlayedSamples &&
			len(status.Streams) == 1 && status.SharedAudio.Sources == 1 && status.SharedAudio.Encoders == 1
	})
	if response := d.handleDisconnect(Request{}); !response.OK {
		t.Fatalf("disconnect all: %+v", response)
	}
	wait("released audio capture and both sessions", func() bool {
		status := d.handleStatus()
		return status.SharedAudio.Sources == 0 && len(status.Streams) == 0 &&
			receivers[0].Stats().TeardownRequests == 1 && receivers[1].Stats().TeardownRequests == 1
	})
}
