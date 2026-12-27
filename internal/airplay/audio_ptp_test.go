package airplay

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"howett.net/plist"
)

func TestPassiveAudioPTPSetup(t *testing.T) {
	peer := map[string]any{"ID": "speaker"}
	passive := map[string]any{"timingPeerInfo": peer}
	for _, tc := range []struct {
		name           string
		setup          map[string]any
		buffered, want bool
	}{
		{"passive", passive, false, true},
		{"synchronous", map[string]any{"timingPeerInfo": peer, "asyncPTPClockConfig": false}, false, true},
		{"buffered", passive, true, false},
		{"missing", nil, false, false},
		{"empty", map[string]any{"timingPeerInfo": map[string]any{}}, false, false},
		{"async", map[string]any{"timingPeerInfo": peer, "asyncPTPClockConfig": true}, false, false},
		{"invalid async", map[string]any{"timingPeerInfo": peer, "asyncPTPClockConfig": "false"}, false, false},
		{"active", map[string]any{"timingPeerInfo": map[string]any{"ClockID": uint64(5)}}, false, false},
		{"malformed", map[string]any{"timingPeerInfo": map[string]any{"ClockID": "unknown"}}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := newAudioTimingPeer(tc.setup, tc.buffered, netip.MustParseAddr("192.0.2.2")).canListenPassively(); got != tc.want {
				t.Fatalf("canListenPassively = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPassiveAudioPTPLiveness(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	for _, name := range []string{"passive", "unknown", "partial", "late", "unresponsive", "cancelled", "clock closed", "released"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clockCtx, closeClock := context.WithCancel(context.Background())
			defer closeClock()
			clock := &sharedPTPClock{ctx: clockCtx, peers: map[netip.Addr]int{peer: 1, other: 1}, exchanges: make(map[netip.Addr]ptpPeerExchange)}
			clock.trackExchange(other, 1)
			switch name {
			case "unknown":
				delete(clock.peers, peer)
			case "partial":
				clock.trackExchange(peer, 1)
			case "clock closed":
				closeClock()
			}
			probes := 0
			failure := errors.New("unresponsive")
			err := clock.checkPassiveAudioPeer(ctx, peer, func() error {
				probes++
				switch name {
				case "late":
					clock.trackExchange(peer, 1)
				case "unresponsive":
					return failure
				case "cancelled":
					cancel()
				case "released":
					delete(clock.peers, peer)
				}
				return nil
			})
			wantProbes := 1
			if name == "unknown" || name == "partial" || name == "clock closed" {
				wantProbes = 0
			}
			if (err == nil) != (name == "passive") || probes != wantProbes {
				t.Fatalf("error = %v, probes = %d", err, probes)
			}
			if name == "unresponsive" && !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if name == "passive" && len(clock.exchanges) != 1 {
				t.Fatal("probe manufactured an exchange")
			}
		})
	}
}

func TestRealtimeAudioFallbackRequiresMissingStreamAfterBindFailure(t *testing.T) {
	valid := map[string]any{"type": uint64(96)}
	for _, tc := range []struct {
		name              string
		reply             map[string]any
		fallback, success bool
	}{
		{"missing", map[string]any{}, true, false},
		{"nil", nil, false, false},
		{"error response", map[string]any{"error": uint64(2)}, false, false},
		{"empty", map[string]any{"streams": []any{}}, true, false},
		{"wrong type", map[string]any{"streams": "none"}, false, false},
		{"invalid stream", map[string]any{"streams": []any{nil}}, false, false},
		{"buffered", map[string]any{"streams": []any{map[string]any{"type": uint64(103)}}}, false, false},
		{"multiple", map[string]any{"streams": []any{valid, valid}}, false, false},
		{"realtime", map[string]any{"streams": []any{valid}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, bindErr := range []error{nil, errAudioPTPUnavailable} {
				_, err := realtimeAudioReply(tc.reply, bindErr)
				if (err == nil) != tc.success || errors.Is(err, errAudioPTPUnavailable) != (tc.fallback && bindErr != nil) {
					t.Fatalf("reply after %v: %v", bindErr, err)
				}
			}
		})
	}
}

func TestClassicAudioFallbackMatchesDirectTarget(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	service := RAOPAdvertisement{IP: "::ffff:192.0.2.1", Port: 5000, DeviceID: "02:AA:BB:CC:DD:EE"}
	matches := func(r *RAOPAdvertisement) bool { return matchesClassicAudio(addr, "02aabbccddee", r) }
	if !matches(&service) || matches(nil) {
		t.Fatal("expected the matching advertised audio service only")
	}
	for _, bad := range []RAOPAdvertisement{
		{IP: service.IP, Port: 0, DeviceID: service.DeviceID},
		{IP: service.IP, Port: 5000, DeviceID: "02:AA:BB:CC:DD:FF"},
		{IP: "192.0.2.2", Port: 5000, DeviceID: service.DeviceID},
	} {
		if matches(&bad) {
			t.Fatalf("selected unrelated endpoint %+v", bad)
		}
	}
}

func TestAsyncAudioPeerReadiness(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.5")
	clock := &sharedPTPClock{ctx: context.Background(), peers: map[netip.Addr]int{peer: 1}, exchanges: make(map[netip.Addr]ptpPeerExchange)}
	state := newAudioTimingPeer(map[string]any{"asyncPTPClockConfig": true}, false, peer)
	if state.acceptsExchange(7) || state.canListenPassively() {
		t.Fatal("accepted pending async peer")
	}
	if state.update(map[string]any{"ClockID": "invalid"}) == nil || state.acceptsExchange(7) {
		t.Fatal("accepted malformed peer")
	}
	clock.trackExchange(peer, 6)
	clock.trackExchange(peer, 7)
	if clock.exchanges[peer].count != 1 {
		t.Fatal("combined different PTP source clocks")
	}
	now := time.Now()
	clock.exchanges[peer] = ptpPeerExchange{first: now.Add(-ptpClockLockInterval), last: now, count: 3, clockID: 7}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- clock.waitPeerReady(ctx, peer, state, nil) }()
	if err := state.update(map[string]any{"ClockID": uint64(7)}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if state.acceptsExchange(6) || state.canListenPassively() {
		t.Fatal("accepted stale or passive peer")
	}
}

func TestAudioPeerUpdateDuringPassiveProbe(t *testing.T) {
	state := newAudioTimingPeer(map[string]any{"timingPeerInfo": map[string]any{"ID": "speaker"}}, false, netip.MustParseAddr("192.0.2.2"))
	if !state.canListenPassively() {
		t.Fatal("expected synchronous listener")
	}
	if err := state.update(map[string]any{"ClockID": uint64(8)}); err != nil {
		t.Fatal(err)
	}
	if state.canListenPassively() {
		t.Fatal("passive exception survived timing update")
	}
}

func TestAudioPeerNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		extended bool
		status   int
		retry    bool
	}{
		{"legacy", false, 200, false},
		{"extended", true, 200, false},
		{"unsupported", true, 501, true},
		{"method denied", true, 405, true},
		{"wrong state", true, 455, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			_ = remote.SetDeadline(time.Now().Add(3 * time.Second))
			client := &AirPlayClient{conn: local}
			info := &ReceiverInfo{}
			if tc.extended {
				info.Features = 1 << featureSetPeersExtended
			}
			peer := newAudioTimingPeer(map[string]any{"asyncPTPClockConfig": true}, false, netip.MustParseAddr("192.0.2.2"))
			done := make(chan error, 1)
			go func() {
				done <- client.setAudioPeers("rtsp://sender/1", info, []map[string]any{{"ID": "sender", "ClockID": uint64(77), "Addresses": []string{"192.0.2.1"}}}, net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.1"), peer)
			}()
			reader := bufio.NewReader(remote)
			for attempt := 0; ; attempt++ {
				req, err := readRTSPTestRequest(reader)
				if err != nil {
					t.Fatal(err)
				}
				value := map[string]any{"ClockID": uint64(42)}
				if tc.extended && attempt == 0 {
					var list []map[string]any
					if _, err := plist.Unmarshal(req.body, &list); err != nil || req.method != "SETPEERSX" || len(list) != 1 || list[0]["ID"] != "sender" {
						t.Fatalf("extended request %s %v: %v", req.method, list, err)
					}
				} else {
					var addresses []string
					if _, err := plist.Unmarshal(req.body, &addresses); err != nil || req.method != "SETPEERS" || len(addresses) != 2 || addresses[0] != "192.0.2.2" || addresses[1] != "192.0.2.1" {
						t.Fatalf("legacy request %s %v: %v", req.method, addresses, err)
					}
					value = map[string]any{"timingPeerInfo": value}
				}
				if attempt == 0 && tc.status != 200 {
					if err := writeRTSPTestResponse(remote, tc.status, nil, nil); err != nil {
						t.Fatal(err)
					}
					if tc.retry {
						continue
					}
				} else {
					reply, err := plist.Marshal(value, plist.BinaryFormat)
					if err != nil {
						t.Fatal(err)
					}
					if err := writeRTSPTestResponse(remote, 200, nil, reply); err != nil {
						t.Fatal(err)
					}
				}
				break
			}
			_ = remote.Close()
			err := <-done
			if tc.status != 200 && !tc.retry {
				var status *HTTPStatusError
				if !errors.As(err, &status) || status.StatusCode != tc.status {
					t.Fatalf("lost status: %v", err)
				}
			} else if err != nil || !peer.acceptsExchange(42) || peer.acceptsExchange(77) {
				t.Fatalf("peer reply was not applied: %v", err)
			}
		})
	}
}

func TestAudioTimingPeerAddresses(t *testing.T) {
	remote := netip.MustParseAddr("192.0.2.2")
	wrong := map[string]any{"Addresses": []any{"192.0.2.3"}}
	state := newAudioTimingPeer(map[string]any{"asyncPTPClockConfig": true, "timingPeerInfo": wrong}, false, remote)
	if state.acceptsExchange(7) || state.canListenPassively() {
		t.Fatal("unrelated address resolved pending configuration")
	}
	for _, invalid := range []any{wrong, map[string]any{"Addresses": []any{7, "invalid"}}, map[string]any{"Addresses": []any{"192.0.2.2"}, "ClockID": "invalid"}} {
		if state.update(invalid) == nil || state.acceptsExchange(7) {
			t.Fatalf("accepted invalid peer %v", invalid)
		}
	}
	// Exercise the same array representation as SETPEERS and updateTimingPeerInfo.
	body, err := plist.Marshal(map[string]any{"Addresses": []string{"192.0.2.3", "::ffff:192.0.2.2"}}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if _, err := plist.Unmarshal(body, &reply); err != nil {
		t.Fatal(err)
	}
	if err := state.update(reply); err != nil || !state.acceptsExchange(7) || state.canListenPassively() {
		t.Fatalf("matching peer did not unblock active timing: %v", err)
	}
	if err := state.update(map[string]any{"ClockID": uint64(7)}); err != nil {
		t.Fatal(err)
	}
	if err := state.update(reply); err != nil || state.acceptsExchange(8) || !state.acceptsExchange(7) {
		t.Fatalf("address update lost established clock identity: %v", err)
	}
}

func TestAudioDowngradeDuringPTPLock(t *testing.T) {
	remote := netip.MustParseAddr("192.0.2.2")
	clock := &sharedPTPClock{ctx: context.Background()}
	for _, buffered := range []bool{false, true} {
		state := newAudioTimingPeer(map[string]any{"timingPeerInfo": map[string]any{"ID": "receiver"}}, buffered, remote)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		downgrade := make(chan error, 1)
		result := make(chan error, 1)
		go func() { result <- clock.waitPeerReady(ctx, remote, state, downgrade) }()
		failure := &SessionDowngradeError{ReasonCode: 4}
		downgrade <- failure
		err := <-result
		cancel()
		if err != failure {
			t.Fatalf("buffered=%v: expected downgrade, got %v", buffered, err)
		}
	}
}
