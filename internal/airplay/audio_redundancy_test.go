package airplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestAudioREDFeedback(t *testing.T) {
	now := time.Unix(100, 0)
	var stream AudioStream
	f := &stream.redFeedback
	f.latest = 3
	f.repaired(65535, 2, now)
	if got := stream.redTarget(now); got != 4 {
		t.Fatalf("target across sequence rollover = %d", got)
	}
	for _, first := range []uint16{65535, 65534, 65400, 4} {
		f.repaired(first, 2, now.Add(time.Second))
	}
	if got := stream.redTarget(now.Add(redFeedbackWindow)); got != 2 {
		t.Fatalf("retries, future or expired history kept target at %d", got)
	}
	f.latest = 12
	f.repaired(1, 10, now.Add(3*time.Second))
	if got := stream.redTarget(now.Add(3 * time.Second)); got != 7 {
		t.Fatalf("large gap target = %d", got)
	}
	f.repaired(12, 1, now.Add(6*time.Second))
	if got := stream.redTarget(now.Add(6 * time.Second)); got != 3 {
		t.Fatalf("small gap kept previous peak = %d", got)
	}
}

func TestAudioREDBudget(t *testing.T) {
	now := time.Unix(100, 0)
	var s audioREDSender
	s.refill(now)
	if s.credit != redBurstBytes {
		t.Fatal(s.credit)
	}
	s.credit = 0
	s.refill(now)
	if s.credit != 0 {
		t.Fatal("catchup replenished budget")
	}
	s.refill(now.Add(10 * time.Millisecond))
	if s.credit != 160 {
		t.Fatal(s.credit)
	}
	s.refill(now.Add(500 * time.Millisecond))
	if s.credit != redBurstBytes {
		t.Fatal(s.credit)
	}
}

func TestAudioREDRepairAdaptsOnlySubsequentBursts(t *testing.T) {
	data, ctrl := &recordingPacketConn{}, &recordingPacketConn{}
	as := &AudioStream{conn: data, ctrlConn: ctrl, remoteAddr: &netUDPAddrForAudioTest, rfc2198: true}
	var err error
	as.chachaCipher, err = newAudioChaCha64AEAD(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	as.chachaNonceMode = defaultAudioChaChaNonceMode()
	as.chachaAADMode = defaultAudioChaChaAADMode()
	var s audioREDSender
	var limiter audioSendBurstLimiter
	send := func(i int, size int, late bool, want int) {
		t.Helper()
		// Each callback gets its own service window.
		limiter = audioSendBurstLimiter{}
		got, err := s.send(context.Background(), as, &limiter, bytes.Repeat([]byte{byte(i)}, size), uint32((i-9)*352+128), uint16(i-4), late)
		if err != nil || got != want {
			t.Fatalf("frame %d history=%d want %d: %v", i, got, want, err)
		}
	}
	for i := 0; i < 7; i++ {
		send(i, 100, false, min(i, 2))
	}
	request := []byte{0x80, 0xd5, 0x12, 0x34, 0xff, 0xff, 0, 2}
	if ok, n, err := as.handleAudioControlPacket(request, &netUDPAddrForAudioTest); !ok || n != 2 || err != nil {
		t.Fatal(ok, n, err)
	}
	if len(ctrl.packets) != 2 || len(data.packets) != 7 {
		t.Fatal("unexpected repair count")
	}
	for i, p := range ctrl.packets {
		if !bytes.Equal(p[:4], []byte{0x80, 0xd6, 0x12, 0x34}) || !bytes.Equal(p[4:], as.audioPacketForRetransmit(uint16(i-1))) || p[5] != 96 {
			t.Fatal("wrong PT96 repair", i)
		}
	}
	send(7, 100, false, 4)
	send(8, 1416, false, 0)
	send(9, 100, false, 0)
	// Slot 8 cannot contain slot 7. Slot 9 cannot embed slot 8.
	// Use the exact old PT97 bytes, skipping predecessors they already carry.
	for copyIndex, original := range map[int]int{9: 7, 11: 8, 12: 7} {
		if len(data.packets) <= copyIndex || !bytes.Equal(data.packets[copyIndex], data.packets[original]) {
			t.Fatalf("copy %d did not match packet %d", copyIndex, original)
		}
	}
	if as.chachaNonce != 20 {
		t.Fatalf("new nonce on redundant send: %d", as.chachaNonce)
	}
	send(10, 100, true, 1)
	send(11, 100, true, 2)
	send(12, 100, true, 2)
	if len(data.packets) != 16 {
		t.Fatalf("late callback sent extra packets: %d", len(data.packets))
	}
	// Exhaust the budget without advancing wall time.
	s.credit = 0
	s.updated = time.Now().Add(time.Second)
	send(13, 100, false, 2)
	for _, p := range data.packets {
		if len(p) > maximumAudioRTPDatagramBytes || p[1] != 97 {
			t.Fatalf("bad data packet: %d bytes PT%d", len(p), p[1])
		}
	}
	if got := binary.BigEndian.Uint16(data.packets[len(data.packets)-1][2:4]); got != 9 {
		t.Fatal(got)
	}
}

func TestAudioREDIgnoresIncompleteAndUnrelatedRepairs(t *testing.T) {
	sender := &AudioStream{rfc2198: true, ctrlConn: &recordingPacketConn{}}
	peer := &AudioStream{rfc2198: true, ctrlConn: &recordingPacketConn{}}
	for _, stream := range []*AudioStream{sender, peer} {
		stream.rememberAudioPacket(1, []byte{1})
		stream.rememberAudioPacket(3, []byte{3})
	}
	request := []byte{0x80, 0xd5, 0, 1, 0, 1, 0, 2}
	if _, n, err := sender.handleAudioControlPacket(request, &netUDPAddrForAudioTest); n != 1 || err != nil {
		t.Fatalf("partial repair = %d, %v", n, err)
	}
	if got := sender.redTarget(time.Now()); got != audioRedundancyCount {
		t.Fatalf("partial repair increased target to %d", got)
	}
	request[7] = 1
	if _, n, err := sender.handleAudioControlPacket(request, &netUDPAddrForAudioTest); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if sender.redTarget(time.Now()) != 3 || peer.redTarget(time.Now()) != 2 {
		t.Fatal("unexpected per-receiver protection")
	}
}

func TestAudioREDRolloverRepairOrder(t *testing.T) {
	for _, tt := range []struct {
		name           string
		stamp          uint32
		previousSize   int
		feedback, late bool
		want           []uint16
	}{
		{"wrap", 128, 1416, true, false, []uint16{65535, 0}},
		{"zero", 0, 1416, true, false, []uint16{65535, 0}},
		{"ordinary", 5000, 1416, true, false, []uint16{0, 65535}},
		{"embedded", 128, 100, true, false, []uint16{0}},
		{"low headroom", 128, 1416, true, true, []uint16{0}},
		{"no feedback", 128, 1416, false, false, []uint16{0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := &recordingPacketConn{}
			as := &AudioStream{conn: data, remoteAddr: &netUDPAddrForAudioTest, rfc2198: true, spf: 352}
			var s audioREDSender
			var limiter audioSendBurstLimiter
			if _, err := s.send(context.Background(), as, &limiter, make([]byte, tt.previousSize), tt.stamp-352, 65535, false); err != nil {
				t.Fatal(err)
			}
			if tt.feedback {
				as.redFeedback.repaired(65535, 1, time.Now())
			}
			if _, err := s.send(context.Background(), as, &limiter, make([]byte, 100), tt.stamp, 0, tt.late); err != nil {
				t.Fatal(err)
			}
			packets := data.packets[1:]
			if len(packets) != len(tt.want) {
				t.Fatalf("sent %d packets, want %d", len(packets), len(tt.want))
			}
			for i, seq := range tt.want {
				if binary.BigEndian.Uint16(packets[i][2:4]) != seq || seq == 65535 && !bytes.Equal(packets[i], data.packets[0]) {
					t.Fatalf("packet %d: expected sequence %d with original bytes", i, seq)
				}
			}
			wantCredit := redBurstBytes - (len(tt.want)-1)*len(data.packets[0])
			if s.credit != wantCredit {
				t.Fatalf("credit %d want %d", s.credit, wantCredit)
			}
		})
	}
}
