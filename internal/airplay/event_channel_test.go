package airplay

import (
	"bufio"
	"context"
	"crypto/cipher"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

func TestEncryptedEventChannelAcknowledgesSplitCommand(t *testing.T) {
	clientConn, receiverConn := net.Pipe()
	defer clientConn.Close()
	defer receiverConn.Close()

	secret := []byte("0123456789abcdef0123456789abcdef")
	clientChannel, err := newEventChannel(clientConn, true, secret)
	if err != nil {
		t.Fatalf("create client event channel: %v", err)
	}
	receiverChannel := newTestReceiverEventChannel(t, receiverConn, secret)

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveEventRequests(ctx, clientChannel, nil)
	}()

	commandBody := []byte(strings.Repeat("x", 2200))
	request := eventTestRequest(41, commandBody)
	separator := strings.Index(string(request), "\r\n\r\n")
	if separator < 0 {
		t.Fatal("test request has no header separator")
	}
	// End the first encrypted frame one byte before the final LF. This verifies
	// that RTSP parsing is independent of HAP frame boundaries. The large body
	// also makes the second write span multiple 1024-byte frames.
	split := separator + 3
	if _, err := receiverChannel.Write(request[:split]); err != nil {
		t.Fatalf("write first request fragment: %v", err)
	}
	if _, err := receiverChannel.Write(request[split:]); err != nil {
		t.Fatalf("write second request fragment: %v", err)
	}

	readEventTestResponse(t, bufio.NewReader(receiverChannel), 41)

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve event channel after cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("event server did not stop after cancellation")
	}
}

func TestPlaintextEventChannelPreservesPipelinedRequests(t *testing.T) {
	clientConn, receiverConn := net.Pipe()
	defer clientConn.Close()
	defer receiverConn.Close()

	clientChannel, err := newEventChannel(clientConn, false, nil)
	if err != nil {
		t.Fatalf("create plaintext event channel: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveEventRequests(ctx, clientChannel, nil)
	}()

	body1 := []byte("first")
	body2 := []byte("second")
	requests := append(eventTestRequest(7, body1), eventTestRequest(8, body2)...)
	writeErr := make(chan error, 1)
	go func() {
		_, err := receiverConn.Write(requests)
		writeErr <- err
	}()

	reader := bufio.NewReader(receiverConn)
	readEventTestResponse(t, reader, 7)
	readEventTestResponse(t, reader, 8)
	if err := <-writeErr; err != nil {
		t.Fatalf("write pipelined requests: %v", err)
	}
	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve plaintext event channel after cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("plaintext event server did not stop after cancellation")
	}
}

func TestEventChannelUpdatesTimingPeerAndStillAcknowledges(t *testing.T) {
	clientConn, receiverConn := net.Pipe()
	defer clientConn.Close()
	defer receiverConn.Close()

	clientChannel, err := newEventChannel(clientConn, false, nil)
	if err != nil {
		t.Fatalf("create plaintext event channel: %v", err)
	}
	anchorLocal := time.Now().Add(-time.Second)
	anchorTimestamp := compactTimestamp(10 * time.Second)
	clock := &mediaClock{
		anchorLocal:     anchorLocal,
		anchorTimestamp: anchorTimestamp,
		timelineID:      1,
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveEventRequests(ctx, clientChannel, func(request eventRequest, receivedAt time.Time) error {
			return handleEventRequest(request, clock, nil, receivedAt)
		})
	}()

	const timeline = uint64(0x48e15caa8da00008)
	body, err := plist.Marshal(map[string]interface{}{
		"type": "updateTimingPeerInfo",
		"value": map[string]interface{}{
			"ClockID":   timeline,
			"Addresses": []interface{}{"192.0.2.1"},
		},
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("encode timing peer update: %v", err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := receiverConn.Write(eventTestRequest(19, body))
		writeErr <- err
	}()
	readEventTestResponse(t, bufio.NewReader(receiverConn), 19)
	if err := <-writeErr; err != nil {
		t.Fatalf("write timing peer update: %v", err)
	}

	clock.mu.RLock()
	gotTimeline := clock.timelineID
	gotAnchorLocal := clock.anchorLocal
	gotAnchorTimestamp := clock.anchorTimestamp
	clock.mu.RUnlock()
	if gotTimeline != timeline {
		t.Fatalf("timeline = 0x%016x, want 0x%016x", gotTimeline, timeline)
	}
	if !gotAnchorLocal.After(anchorLocal) {
		t.Fatalf("anchor local time = %v, want after %v", gotAnchorLocal, anchorLocal)
	}
	if gotAnchorTimestamp <= anchorTimestamp {
		t.Fatalf("anchor timestamp = 0x%016x, want after 0x%016x", gotAnchorTimestamp, anchorTimestamp)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve event channel after cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("event server did not stop after cancellation")
	}
}

func TestEncryptedEventChannelRejectsInvalidFrames(t *testing.T) {
	for _, test := range []struct {
		name  string
		frame []byte
		want  string
	}{
		{name: "zero length", frame: []byte{0, 0}, want: "invalid event frame size 0"},
		{name: "oversize", frame: []byte{1, 4}, want: "invalid event frame size 1025"},
		{name: "bad tag", frame: append([]byte{1, 0}, make([]byte, 17)...), want: "decrypt event frame 0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientConn, receiverConn := net.Pipe()
			defer clientConn.Close()
			defer receiverConn.Close()
			channel, err := newEventChannel(clientConn, true, []byte("0123456789abcdef0123456789abcdef"))
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_, _ = receiverConn.Write(test.frame)
			}()
			var dst [1]byte
			if _, err := channel.Read(dst[:]); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Read error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func newTestReceiverEventChannel(t *testing.T, conn net.Conn, secret []byte) *eventChannel {
	t.Helper()
	// Apple reverses the event transport relative to control: the receiver reads
	// the sender's Events-Read key and sends with Events-Write.
	readKey := hkdfSHA512(secret, []byte("Events-Salt"), []byte("Events-Read-Encryption-Key"), chacha20poly1305.KeySize)
	writeKey := hkdfSHA512(secret, []byte("Events-Salt"), []byte("Events-Write-Encryption-Key"), chacha20poly1305.KeySize)
	newCipher := func(key []byte) cipher.AEAD {
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			t.Fatalf("create test cipher: %v", err)
		}
		return aead
	}
	return &eventChannel{
		conn:        conn,
		readCipher:  newCipher(readKey),
		writeCipher: newCipher(writeKey),
	}
}

func eventTestRequest(cseq uint64, body []byte) []byte {
	header := fmt.Sprintf("POST /command RTSP/1.0\r\nCSeq: %d\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: %d\r\n\r\n", cseq, len(body))
	return append([]byte(header), body...)
}

func readEventTestResponse(t *testing.T, reader *bufio.Reader, wantCSeq uint64) {
	t.Helper()
	status, _, err := readEventLine(reader, eventHeaderSizeLimit)
	if err != nil {
		t.Fatalf("read event response status: %v", err)
	}
	if status != "RTSP/1.0 200 OK" {
		t.Fatalf("event response status = %q", status)
	}
	headers := make(map[string]string)
	for {
		line, _, err := readEventLine(reader, eventHeaderSizeLimit)
		if err != nil {
			t.Fatalf("read event response header: %v", err)
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("invalid response header %q", line)
		}
		headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	if got := headers["cseq"]; got != fmt.Sprint(wantCSeq) {
		t.Fatalf("event response CSeq = %q, want %d", got, wantCSeq)
	}
	if got := headers["content-length"]; got != "0" {
		t.Fatalf("event response content length = %q", got)
	}
}

func TestMirrorDisplayEvents(t *testing.T) {
	events := &mirrorEvents{}
	keys := make(chan struct{}, 1)
	send := func(command map[string]any) error {
		b, err := plist.Marshal(command, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		return handleMirrorEvent(eventRequest{method: "POST", path: "/command", body: b}, nil, keys, time.Time{}, events)
	}
	initial := &ReceiverInfo{Displays: []DisplayInfo{{WidthPixels: 1280, HeightPixels: 720}}}
	display := func(fps int) []any {
		return []any{map[string]any{"widthPixels": 1920, "heightPixels": 1080, "maxFPS": fps}}
	}
	if err := send(map[string]any{"type": "updateDisplayInfo", "displays": display(30)}); err != nil {
		t.Fatal(err)
	}
	info, err := events.prepare(initial)
	if err != nil {
		t.Fatal(err)
	}
	if w, h := info.DisplaySize(); w != 1920 || h != 1080 || events.maxFPS() != 30 || initial.Displays[0].WidthPixels != 1280 {
		t.Fatalf("bad merged display %+v", info.Displays)
	}
	if err := send(map[string]any{"type": "updateInfo", "value": map[string]any{"displays": display(24)}}); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || events.maxFPS() != 24 {
		t.Fatal("live update did not refresh frame rate and request keyframe")
	}
	if err := send(map[string]any{"type": "updateDisplayInfo", "displays": []any{}}); err == nil || events.maxFPS() != 24 {
		t.Fatal("invalid display replaced active state")
	}
}

func TestSharedDisplayFPS(t *testing.T) {
	runtime := &fakeCaptureRuntimeController{}
	c := newVideoRateController(runtime, 8000, 60, nil)
	a, b := c.attachReceiver(), c.attachReceiver()
	c.setDisplayFPS(a, 30)
	c.setDisplayFPS(b, 24)
	c.setDisplayFPS(a, 60)
	if c.fps != 24 {
		t.Fatalf("shared fps %d", c.fps)
	}
	c.detachReceiver(b)
	if c.fps != 60 {
		t.Fatalf("remaining fps %d", c.fps)
	}
}

func TestMirrorDowngrade(t *testing.T) {
	for _, early := range []bool{false, true} {
		events := &mirrorEvents{}
		session := &MirrorSession{streamDone: make(chan struct{})}
		if !early {
			if err := events.activate(session); err != nil {
				t.Fatal(err)
			}
		}
		body, err := plist.Marshal(map[string]any{"type": "handleSessionDowngrade", "reasonCode": 3}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := handleMirrorEvent(eventRequest{method: "POST", path: "/command", body: body}, nil, nil, time.Time{}, events); err != nil {
			t.Fatal(err)
		}
		failure := session.streamFailure()
		if early {
			failure = events.activate(session)
		}
		if reason, ok := failure.(*SessionDowngradeError); !ok || reason.ReasonCode != 3 {
			t.Fatalf("downgrade failure = %v", failure)
		}
	}
	if _, err := sessionDowngrade(map[string]any{"reasonCode": "bad"}); err == nil {
		t.Fatal("accepted invalid downgrade")
	}
}

func TestDirectAudioDowngrade(t *testing.T) {
	downgrade := make(chan error, 1)
	downgrade <- &SessionDowngradeError{ReasonCode: 4}
	session := &AudioOnlySession{downgrade: downgrade}
	err := session.runAudioStream(context.Background(), func() {}, nil, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	if reason, ok := err.(*SessionDowngradeError); !ok || reason.ReasonCode != 4 {
		t.Fatalf("downgrade failure = %v", err)
	}
}

type testCanvasRuntime struct {
	fakeCaptureRuntimeController
	changes []canvasSize
}

func (r *testCanvasRuntime) setCanvas(w, h int) error {
	r.changes = append(r.changes, canvasSize{w, h})
	return nil
}

func TestSharedLiveCanvasLimits(t *testing.T) {
	runtime := &testCanvasRuntime{}
	source := &ScreenCapture{runtime: runtime, format: CaptureFormat{Encoder: "x264enc", Width: 1280, Height: 720}}
	source.enableAutomaticVideoRateControl(CaptureConfig{Bitrate: 6000})
	a := &MirrorSession{videoCodec: VideoCodecH264, events: &mirrorEvents{targetWidth: 1600, targetHeight: 900}}
	b := &MirrorSession{videoCodec: VideoCodecH264, events: &mirrorEvents{}}
	for _, s := range []*MirrorSession{a, b} {
		if _, err := s.events.prepare(&ReceiverInfo{}); err != nil {
			t.Fatal(err)
		}
		source.canvas.attach(s)
	}
	update := func(s *MirrorSession, w, h int) {
		if err := s.events.update(map[string]any{"displays": []any{map[string]any{"widthPixels": w, "heightPixels": h}}}); err != nil {
			t.Fatal(err)
		}
		source.canvas.refresh(s)
	}
	update(a, 1920, 1080)
	if len(runtime.changes) > 0 {
		t.Fatal("exceeded unchanged receiver limit")
	}
	update(b, 640, 360)
	source.canvas.detach(b)
	update(b, 320, 180)
	if len(runtime.changes) != 2 || runtime.changes[0] != (canvasSize{640, 360}) || runtime.changes[1] != (canvasSize{1600, 900}) {
		t.Fatalf("changes %+v", runtime.changes)
	}
}

func TestReceiverVolumeEvents(t *testing.T) {
	var events receiverVolumeEvents
	update := func(value any, muted any) error {
		command := map[string]any{"value": "dvlc", "volume": value}
		if muted != nil {
			command["isMuted"] = muted
		}
		return events.receive(command)
	}
	for _, test := range []struct{ slider, want float64 }{{0, -30}, {0.25, -22.5}, {0.5, -15}, {1, 0}} {
		if err := update(test.slider, false); err != nil {
			t.Fatal(err)
		}
		got := events.take()
		if got == nil || got.db != test.want || !got.hasMute || got.muted {
			t.Fatalf("slider %v yielded %+v", test.slider, got)
		}
	}
	if err := update(0.25, true); err != nil {
		t.Fatal(err)
	}
	if err := update(0.75, nil); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []any{nil, "1", -1, 1.2, math.NaN(), math.Inf(1)} {
		if update(invalid, false) == nil {
			t.Fatalf("accepted slider %v", invalid)
		}
	}
	if update(0.5, "no") == nil {
		t.Fatal("accepted invalid mute")
	}
	if err := events.receive(map[string]any{"modernMediaRemoteCommand": "1", "value": "dvlc", "volume": 1}); err != nil {
		t.Fatal(err)
	}
	if got := events.take(); got == nil || !got.hasMute || !got.muted || got.db != -7.5 || events.take() != nil {
		t.Fatalf("coalesced volume = %+v", got)
	}
}

func TestMirrorVolumeEventDuringMute(t *testing.T) {
	client, receiver := net.Pipe()
	defer client.Close()
	defer receiver.Close()
	_ = receiver.SetDeadline(time.Now().Add(2 * time.Second))
	events := &mirrorEvents{}
	session := &MirrorSession{client: &AirPlayClient{conn: client}, sessionURI: "rtsp://receiver/1", events: events, receiverVolumeDBKnown: true, receiverVolumeDB: -10}
	reader := bufio.NewReader(receiver)
	done := make(chan error, 1)
	go func() { done <- session.SetAudioMuted(true) }()
	req, err := readRTSPTestRequest(reader)
	if err != nil || string(req.body) != string(audioVolumeBody(airPlayMutedVolumeDB)) {
		t.Fatalf("mute %v, %v", req, err)
	}
	// The TV waits for its event acknowledgement before answering SET_PARAMETER.
	body, err := plist.Marshal(map[string]any{"type": "sendMediaRemoteCommand", "value": "dvlc", "volume": 0.25, "isMuted": true}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := handleMirrorEvent(eventRequest{method: "POST", path: "/command", body: body}, nil, nil, time.Now(), events); err != nil {
		t.Fatal(err)
	}
	if err := writeRTSPTestResponse(receiver, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, err := session.ReceiverVolume(); err != nil || got != airPlayMutedVolumeDB {
		t.Fatalf("mute state %v, %v", got, err)
	}
	go func() { done <- session.SetAudioMuted(false) }()
	req, err = readRTSPTestRequest(reader)
	if err != nil || req.method != "SET_PARAMETER" || string(req.body) != string(audioVolumeBody(-22.5)) {
		t.Fatalf("unmute %v, %v", req, err)
	}
	if err := writeRTSPTestResponse(receiver, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAudioOnlyDeviceMuteAndRestore(t *testing.T) {
	client, receiver := net.Pipe()
	defer client.Close()
	defer receiver.Close()
	_ = receiver.SetDeadline(time.Now().Add(2 * time.Second))
	session := &AudioOnlySession{client: &AirPlayClient{conn: client}, uri: "rtsp://receiver/2", volumeEvents: &receiverVolumeEvents{}, rtspTimeout: time.Second}
	if err := session.volumeEvents.receive(map[string]any{"value": "dvlc", "volume": 0.5, "isMuted": true}); err != nil {
		t.Fatal(err)
	}
	if got, err := session.ReceiverVolume(); err != nil || got != airPlayMutedVolumeDB {
		t.Fatalf("mute state %v, %v", got, err)
	}
	if err := session.SetReceiverVolume(-8); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- session.SetAudioMuted(false) }()
	req, err := readRTSPTestRequest(bufio.NewReader(receiver))
	if err != nil || req.method != "SET_PARAMETER" || string(req.body) != string(audioVolumeBody(-8)) {
		t.Fatalf("unmute %v, %v", req, err)
	}
	if err := writeRTSPTestResponse(receiver, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
