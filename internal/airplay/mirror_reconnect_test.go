package airplay

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"testing"
	"time"
)

func TestReceiverWithoutPTPTimelineFallsBackToNTP(t *testing.T) {
	// Transient pairing must be redone on the new connection; a PIN pairing
	// is re-verified with the long-term keys it already holds.
	for _, test := range []struct {
		name     string
		auth     ReceiverAuthMode
		code     string
		profile  ReceiverProfile
		fairPlay bool
	}{
		{name: "transient pairing", auth: ReceiverAuthNone, profile: ReceiverProfileLG},
		{name: "PIN pairing", auth: ReceiverAuthPIN, code: "1234", profile: ReceiverProfileLG},
		{name: "FairPlay transient pairing", auth: ReceiverAuthNone, profile: ReceiverProfileModern, fairPlay: true},
		{name: "FairPlay PIN pairing", auth: ReceiverAuthPIN, code: "1234", profile: ReceiverProfileModern, fairPlay: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testReceiverWithoutPTPTimelineFallsBackToNTP(t, test.auth, test.code, test.profile, test.fairPlay)
		})
	}
}

func testReceiverWithoutPTPTimelineFallsBackToNTP(t *testing.T, auth ReceiverAuthMode, code string, profile ReceiverProfile, fairPlay bool) {
	server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
		Profile:              profile,
		Auth:                 auth,
		Code:                 code,
		OmitPTPClockIdentity: true,
		AcceptNTPFallback:    true,
	})
	if auth == ReceiverAuthPIN {
		// Reusing a client for code pairing must clear its transient history.
		client.pairedTransient = true
	}
	// Without UDP 319/320 this sender cannot serve its own clock either.
	client.ptpPool = &ptpClockPool{bind: func() (*net.UDPConn, *net.UDPConn, error) {
		return nil, nil, errors.New("permission denied")
	}}
	if err := client.Pair(ctx, code); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if fairPlay {
		if err := client.FairPlaySetup(ctx); err != nil {
			t.Fatal(err)
		}
	}
	session, err := client.SetupMirror(ctx, StreamConfig{NoAudio: true})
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
	if stats.Connections != 2 || stats.TeardownRequests != 2 || stats.RecordRequests != 1 {
		t.Fatalf("control stats = %+v, want 2 connections, 2 TEARDOWNs, 1 RECORD", stats)
	}
	if fairPlay && stats.FairPlayRequests != 4 {
		t.Fatalf("FairPlay requests = %d, want two complete handshakes", stats.FairPlayRequests)
	}
	if stats.VideoConnections != 1 || stats.TimingProbes == 0 || stats.TimingReplies == 0 {
		t.Fatalf("media stats = %+v, want one video stream timed over NTP", stats)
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

// A receiver that accepts PTP but advertises no ClockID of its own follows the
// sender's grandmaster. The session must stay on its first connection: tearing
// it down for an NTP retry has left such receivers unreachable.
func TestReceiverWithoutPTPTimelineFollowsSenderClock(t *testing.T) {
	listen := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	senderEvent, senderGeneral := listen(), listen()
	peerEvent, peerGeneral := listen(), listen()
	pool := &ptpClockPool{
		bind:            func() (*net.UDPConn, *net.UDPConn, error) { return senderEvent, senderGeneral, nil },
		peerEventPort:   uint16(peerEvent.LocalAddr().(*net.UDPAddr).Port),
		peerGeneralPort: uint16(peerGeneral.LocalAddr().(*net.UDPAddr).Port),
	}
	followCtx, stopFollowing := context.WithCancel(context.Background())
	defer stopFollowing()
	var peers []string
	server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
		Profile:              ReceiverProfileLG,
		OmitPTPClockIdentity: true,
		AcceptNTPFallback:    true,
		senderPTPPeers: func(addresses []string) error {
			peers = addresses
			// Exchange timing with the grandmaster the way a following receiver does.
			go func() {
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				for sequence := uint16(0); ; sequence++ {
					var request [44]byte
					request[0], request[1] = 0x10|ptpMessageDelayRequest, 2
					binary.BigEndian.PutUint16(request[2:4], uint16(len(request)))
					binary.BigEndian.PutUint64(request[20:28], 0x7465737470656572)
					binary.BigEndian.PutUint16(request[30:32], sequence)
					_, _ = peerEvent.WriteToUDP(request[:], senderEvent.LocalAddr().(*net.UDPAddr))
					select {
					case <-followCtx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
			return nil
		},
	})
	client.ptpPool = pool
	if err := client.Pair(ctx, ""); err != nil {
		t.Fatalf("pair: %v", err)
	}
	session, err := client.SetupMirror(ctx, StreamConfig{NoAudio: true})
	if err != nil {
		t.Fatalf("setup mirror: %v", err)
	}
	if session.timingProtocol != timingProtocolPTP || session.mediaClock == nil {
		t.Fatalf("session timing = %q (media clock %t), want PTP", session.timingProtocol, session.mediaClock != nil)
	}
	pool.mu.Lock()
	grandmaster := pool.clock
	pool.mu.Unlock()
	if grandmaster == nil || session.mediaClock.identity() != grandmaster.clockID {
		t.Fatalf("media timeline = 0x%016x, want the sender grandmaster", session.mediaClock.identity())
	}
	if len(peers) != 2 || peers[0] != "127.0.0.1" || peers[1] != "127.0.0.1" {
		t.Fatalf("SETPEERS = %q, want receiver and sender addresses", peers)
	}
	timestamp, timeline, ok := session.mediaClock.at(time.Now(), 0)
	want, _ := grandmaster.mediaTimeAt(time.Now())
	if !ok || timeline != grandmaster.clockID || want-timestamp > compactTimestamp(time.Second) {
		t.Fatalf("media time = %d on 0x%016x, want about %d on the sender timeline", timestamp, timeline, want)
	}
	if err := session.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close mirror session: %v", err)
	}
	pool.mu.Lock()
	users := pool.users
	pool.mu.Unlock()
	if users != 0 {
		t.Fatalf("PTP clock users after close = %d, want 0", users)
	}
	if stats := server.Stats(); stats.Connections != 1 || stats.TeardownRequests != 1 || stats.TimingProbes != 0 {
		t.Fatalf("control stats = %+v, want one PTP session without NTP", stats)
	}
}

// When the receiver does not acknowledge TEARDOWN of a failed PTP attempt, no
// second session is opened on a new connection.
func TestUnacknowledgedTeardownSkipsNTPReconnect(t *testing.T) {
	server, client, ctx := newReceiverServerTestPair(t, ReceiverConfig{
		Profile:              ReceiverProfileLG,
		OmitPTPClockIdentity: true,
		AcceptNTPFallback:    true,
		// Answer only after the sender's bounded cleanup wait has expired.
		teardownDelay: failedMirrorSetupTeardownTimeout + 500*time.Millisecond,
	})
	client.ptpPool = &ptpClockPool{bind: func() (*net.UDPConn, *net.UDPConn, error) {
		return nil, nil, errors.New("permission denied")
	}}
	if err := client.Pair(ctx, ""); err != nil {
		t.Fatalf("pair: %v", err)
	}
	_, err := client.SetupMirror(ctx, StreamConfig{NoAudio: true})
	if !errors.Is(err, errPTPClockUnavailable) {
		t.Fatalf("setup mirror = %v, want PTP unavailable", err)
	}
	if stats := server.Stats(); stats.Connections != 1 {
		t.Fatalf("connections = %d, want no NTP reconnect", stats.Connections)
	}
}
