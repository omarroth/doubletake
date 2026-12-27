package airplay

import (
	"context"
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

func TestRAOPSessionTimeout(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"abc", 20 * time.Second},
		{"abc;timeout=60", 20 * time.Second},
		{" abc ;extra=value; Timeout = 15 ", 7500 * time.Millisecond},
		{"abc;timeout=1", 500 * time.Millisecond},
		{"abc;timeout=0", 20 * time.Second},
		{"abc;timeout=invalid", 20 * time.Second},
		{"abc;timeout=99999999999999999999", 20 * time.Second},
	} {
		id, interval := parseRAOPSession(tc.header)
		if id != "abc" || interval != tc.want {
			t.Fatalf("%q yielded %q and %v, want abc and %v", tc.header, id, interval, tc.want)
		}
	}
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
