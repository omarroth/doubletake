package airplay

import (
	"bufio"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestRAOPProbesAdvertisedReceiverTimingPort(t *testing.T) {
	receiver, err := NewReceiverServer(ReceiverConfig{
		ListenAddress: "127.0.0.1:0", Profile: ReceiverProfileRAOP, RAOPSenderTiming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go receiver.Serve(ctx)
	session, err := OpenRAOP(ctx, receiver.RAOPDevice(), AudioOnlyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if receiver.Stats().TimingReplies == 3 {
			return
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatalf("receiver observed %d timing replies, want 3", receiver.Stats().TimingReplies)
		}
	}
}

func TestRAOPMatchesLocalVolumeAndPreservesDaemonMute(t *testing.T) {
	receiver, err := NewReceiverServer(ReceiverConfig{
		ListenAddress: "127.0.0.1:0", Profile: ReceiverProfileRAOP,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go receiver.Serve(ctx)
	session, err := OpenRAOP(ctx, receiver.RAOPDevice(), AudioOnlyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	assertVolume := func(want float64) {
		t.Helper()
		body, err := session.request("GET_PARAMETER", session.uri, "text/parameters", []byte("volume\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseReceiverVolume(body)
		if err != nil || got != want {
			t.Fatalf("receiver volume = %v, %v, want %v", got, err, want)
		}
	}
	if err := session.matchOutputVolume(-8); err != nil {
		t.Fatal(err)
	}
	assertVolume(-8)
	if err := session.SetAudioMuted(true); err != nil {
		t.Fatal(err)
	}
	if err := session.matchOutputVolume(-12); err != nil {
		t.Fatal(err)
	}
	assertVolume(airPlayMutedVolumeDB)
	if err := session.SetAudioMuted(false); err != nil {
		t.Fatal(err)
	}
	assertVolume(-12)
	if err := session.matchOutputVolume(airPlayMutedVolumeDB); err != nil {
		t.Fatal(err)
	}
	assertVolume(airPlayMutedVolumeDB)
}

func TestRAOPTransportPortOverflow(t *testing.T) {
	if _, _, _, err := parseRAOPTransport("RTP/AVP/UDP;server_port=65536;control_port=5001"); err == nil {
		t.Fatal("out-of-range media port was accepted")
	}
	data, control, timing, err := parseRAOPTransport("RTP/AVP/UDP;server_port=65535;control_port=5001;timing_port=65536")
	if err != nil || data != 65535 || control != 5001 || timing != 0 {
		t.Fatalf("unexpected transport %d/%d/%d, %v", data, control, timing, err)
	}
}

func TestAudioSessionKeepAliveBeforeCapture(t *testing.T) {
	for _, tc := range []struct {
		name, method, uri string
		airPlay2          bool
	}{
		{"RAOP", "OPTIONS", "*", false},
		{"AirPlay 2", "POST", "/feedback", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control, receiver := net.Pipe()
			defer control.Close()
			defer receiver.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			receiver.SetDeadline(deadline)
			client := &AirPlayClient{conn: control}
			client.rtspSession.update("room;timeout=1")
			session := &AudioOnlySession{client: client, airPlay2: tc.airPlay2, rtspTimeout: time.Second, failure: make(chan error, 1)}
			session.startKeepAlive(ctx)
			reader := bufio.NewReader(receiver)
			for _, status := range []int{200, 454} {
				req, err := readRTSPTestRequest(reader)
				if err != nil {
					t.Fatal(err)
				}
				if req.method != tc.method || req.uri != tc.uri || req.headers["session"] != "room" {
					t.Fatalf("unexpected keepalive %+v", req)
				}
				if err := writeRTSPTestResponse(receiver, status, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-session.keepAliveDone:
			case <-ctx.Done():
				t.Fatal("keepalive continued after session loss")
			}
			stopped := false
			err := session.runAudioStream(ctx, func() { stopped = true }, nil, func(context.Context) error {
				t.Error("started media after session loss")
				return nil
			})
			var failure *HTTPStatusError
			if !stopped || !errors.As(err, &failure) || failure.StatusCode != 454 {
				t.Fatalf("capture stopped=%v, session error=%v", stopped, err)
			}
		})
	}
}

func TestAirPlay2AudioUsesConfiguredDigestPassword(t *testing.T) {
	server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
		RealtimeAudio: true, Auth: ReceiverAuthDigest, Code: "fixture-password",
	})
	device, ok := client.AudioOnlyEndpoint()
	if !ok || device.Port != server.Addr().(*net.TCPAddr).Port || !device.SupportsAirPlay2Audio() {
		t.Fatal("/info did not identify the audio-only endpoint")
	}
	if _, err := OpenAudioOnly(ctx, device, AudioOnlyConfig{}, nil, device.DeviceID); !errors.Is(err, ErrCredentialsRequired) {
		t.Fatalf("AirPlay 2 without password = %v, want Digest challenge", err)
	}
	session, err := OpenAudioOnly(ctx, device, AudioOnlyConfig{Password: "fixture-password"}, nil, device.DeviceID)
	if err != nil {
		t.Fatalf("AirPlay 2 with configured password: %v", err)
	}
	defer session.Close()
	if !session.airPlay2 || server.Stats().PairVerify != 0 {
		t.Fatal("configured password did not use transient AirPlay 2 audio pairing")
	}
}
