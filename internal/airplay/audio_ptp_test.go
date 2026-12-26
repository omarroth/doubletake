package airplay

import (
	"context"
	"errors"
	"net/netip"
	"testing"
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
			if got := allowsPassiveAudioPTP(tc.setup, tc.buffered); got != tc.want {
				t.Fatalf("allowsPassiveAudioPTP = %v, want %v", got, tc.want)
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
			clock.trackExchange(other)
			switch name {
			case "unknown":
				delete(clock.peers, peer)
			case "partial":
				clock.trackExchange(peer)
			case "clock closed":
				closeClock()
			}
			probes := 0
			failure := errors.New("unresponsive")
			err := clock.checkPassiveAudioPeer(ctx, peer, func() error {
				probes++
				switch name {
				case "late":
					clock.trackExchange(peer)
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
