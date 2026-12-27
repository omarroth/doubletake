package airplay

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"testing"
	"time"
)

// Exercise the optional Apple mirroring PTP path without exposing a sender flag.
func setupMirrorWithPTPForTest(ctx context.Context, client *AirPlayClient, cfg StreamConfig) (*MirrorSession, error) {
	timing := client.info.preferredTiming(clockPlayback, client.encrypted)
	return client.setupMirrorWithTiming(ctx, cfg, nil, false, timing)
}

func TestReceiverWithoutPTPTimelineFallsBackToNTP(t *testing.T) {
	// Transient pairing must be redone on the new connection; a PIN pairing
	// is re-verified with the long-term keys it already holds.
	for _, test := range []struct {
		name           string
		auth           ReceiverAuthMode
		code           string
		profile        ReceiverProfile
		fairPlay       bool
		resetReconnect bool
	}{
		{name: "transient pairing", auth: ReceiverAuthNone, profile: ReceiverProfileLG},
		{name: "PIN pairing", auth: ReceiverAuthPIN, code: "1234", profile: ReceiverProfileLG},
		{name: "FairPlay transient pairing", auth: ReceiverAuthNone, profile: ReceiverProfileModern, fairPlay: true},
		{name: "FairPlay PIN pairing", auth: ReceiverAuthPIN, code: "1234", profile: ReceiverProfileModern, fairPlay: true},
		{name: "reset during replacement info", auth: ReceiverAuthPIN, code: "1234", profile: ReceiverProfileLG, resetReconnect: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testReceiverWithoutPTPTimelineFallsBackToNTP(t, test.auth, test.code, test.profile, test.fairPlay, test.resetReconnect)
		})
	}
}

func testReceiverWithoutPTPTimelineFallsBackToNTP(t *testing.T, auth ReceiverAuthMode, code string, profile ReceiverProfile, fairPlay, resetReconnect bool) {
	server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
		Profile:              profile,
		Auth:                 auth,
		Code:                 code,
		OmitPTPClockIdentity: true,
	}, func(server *ReceiverServer) {
		if resetReconnect {
			server.listener = &resetReplacementListener{Listener: server.listener}
		}
	})
	if auth == ReceiverAuthPIN {
		// Reusing a client for code pairing must clear its transient history.
		client.pairedTransient = true
	}
	if err := client.Pair(ctx, code); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if fairPlay {
		if err := client.FairPlaySetup(ctx); err != nil {
			t.Fatal(err)
		}
	}
	session, err := setupMirrorWithPTPForTest(ctx, client, StreamConfig{NoAudio: true})
	if err != nil {
		t.Fatalf("setup mirror: %v", err)
	}
	if session.timingProtocol != timingProtocolNTP || session.mediaClock != nil {
		t.Fatalf("session timing = %q (media clock %t), want NTP without a PTP clock",
			session.timingProtocol, session.mediaClock != nil)
	}
	deadline := time.Now().Add(time.Second)
	stats := server.Stats()
	for (stats.VideoConnections != 1 || stats.TimingReplies == 0) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		stats = server.Stats()
	}
	if err := session.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close mirror session: %v", err)
	}
	stats = server.Stats()
	// The PTP attempt is torn down on the first connection; NTP runs on a
	// second, re-verified one.
	wantConnections := uint64(2)
	if resetReconnect {
		wantConnections++
	}
	if stats.Connections != wantConnections || stats.TeardownRequests != 2 || stats.RecordRequests != 1 {
		t.Fatalf("control stats = %+v, want %d connections, 2 TEARDOWNs, 1 RECORD", stats, wantConnections)
	}
	if fairPlay && stats.FairPlayRequests != 4 {
		t.Fatalf("FairPlay requests = %d, want two complete handshakes", stats.FairPlayRequests)
	}
	if stats.VideoConnections != 1 || stats.TimingProbes == 0 || stats.TimingReplies == 0 {
		t.Fatalf("media stats = %+v, want one video stream timed over NTP", stats)
	}
}

type resetReplacementListener struct {
	net.Listener
	accepted int
}

func (l *resetReplacementListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted++
	if l.accepted == 2 {
		return &resetOnInfoResponse{TCPConn: conn.(*net.TCPConn)}, nil
	}
	return conn, nil
}

type resetOnInfoResponse struct {
	*net.TCPConn
}

func (c *resetOnInfoResponse) Write([]byte) (int, error) {
	// Reset only the socket that received the first replacement GET /info.
	_ = c.SetLinger(0)
	_ = c.Close()
	return 0, net.ErrClosed
}

func TestMirrorReconnectCancelsStalledInfo(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(2 * time.Second))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	done := make(chan error, 1)
	go func() {
		_, err := client.reopenMirrorControl(ctx)
		done <- err
	}()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	request, err := readReceiverRequest(bufio.NewReader(conn))
	if err != nil || request.method != "GET" || request.uri != "/info" {
		t.Fatalf("read replacement /info request: %s %s, %v", request.method, request.uri, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel reconnect: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reconnect did not cancel during /info")
	}
}

func TestMirrorStartsWithNTPWhenPTPAdvertised(t *testing.T) {
	for _, tt := range []struct {
		name    string
		profile ReceiverProfile
		noAudio bool
	}{
		{"modern with audio", ReceiverProfileModern, false},
		{"LG with audio", ReceiverProfileLG, false},
		{"LG without audio", ReceiverProfileLG, true},
		{"Roku with audio", ReceiverProfileRoku, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ReceiverConfig{Profile: tt.profile}
			if tt.profile == ReceiverProfileRoku {
				cfg.Auth, cfg.Code = ReceiverAuthCombined, "1234"
			}
			server, client, ctx := newReceiverServerTestPair(t, cfg)
			if err := client.Pair(ctx, cfg.Code); err != nil {
				t.Fatal(err)
			}
			if client.info.SupportsFairPlaySAP() {
				if err := client.FairPlaySetup(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if !client.encrypted || !client.info.supportsPTP() {
				t.Fatal("test requires a PTP-capable encrypted endpoint")
			}
			session, err := client.SetupMirror(ctx, StreamConfig{NoAudio: tt.noAudio})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if session.timingProtocol != timingProtocolNTP || session.mediaClock != nil {
				t.Fatalf("clock = %q (%t), want NTP", session.timingProtocol, session.mediaClock != nil)
			}
			if stats := server.Stats(); stats.Connections != 1 || stats.TeardownRequests != 0 {
				t.Fatalf("unexpected timing retry: %+v", stats)
			}
		})
	}
}

func TestTimingReconnectRejectsAReplacementReceiver(t *testing.T) {
	for _, changeID := range []bool{false, true} {
		t.Run(map[bool]string{false: "same ID new key", true: "changed ID"}[changeID], func(t *testing.T) {
			server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
				Profile: ReceiverProfileLG, Auth: ReceiverAuthPIN, Code: "1234",
			})
			if err := client.Pair(ctx, "1234"); err != nil {
				t.Fatal(err)
			}
			address, deviceID := server.Addr().String(), client.info.DeviceID
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			if changeID {
				deviceID = "another-device"
			}
			impostor, err := NewReceiverServer(ReceiverConfig{
				ListenAddress: address, DeviceID: deviceID, Profile: ReceiverProfileLG,
				Logger: log.New(io.Discard, "", 0),
			})
			if err != nil {
				t.Fatal(err)
			}
			serveCtx, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- impostor.Serve(serveCtx) }()
			t.Cleanup(func() { cancel(); _ = impostor.Close(); <-done })
			if err := client.reconnectMirrorControl(ctx); !errors.Is(err, ErrReceiverNotAuthenticated) {
				t.Fatalf("reconnect = %v, want refusal of replacement receiver", err)
			}
			if stats := impostor.Stats(); stats.PairSetup != 0 || stats.SetupRequests != 0 {
				t.Fatalf("replacement receiver reached pairing or stream setup: %+v", stats)
			}
		})
	}
}
