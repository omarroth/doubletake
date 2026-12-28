package airplay

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/encoding/protowire"
	"howett.net/plist"
)

func TestAppleTVRemoteRoundTrip(t *testing.T) {
	t.Run("record", func(t *testing.T) { testRemoteSession(t, false) })
	t.Run("skipRecord", func(t *testing.T) { testRemoteSession(t, true) })
}

func testRemoteSession(t *testing.T, skipRecord bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, err := NewReceiverServer(ReceiverConfig{
		ListenAddress: "127.0.0.1:0", Profile: ReceiverProfileModern, Auth: ReceiverAuthPIN, Code: "1234",
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Remote control pairs using AirPlay HKP 3 even on a modern receiver.
	server.profile.pairing = receiverPairingLegacyHAP
	event := remoteTestListener(t)
	data := remoteTestListener(t)
	feedback := make(chan struct{}, 1)
	serverDone := make(chan error, 1)
	dataDone := make(chan error, 1)
	go func() {
		// A missing pairing and an explicit receiver identity mismatch each
		// close after /info. Pair and control then use separate connections.
		for range 4 {
			conn, err := server.listener.Accept()
			if err == nil {
				err = serveTestAppleTVRemote(server, conn, event, data, feedback, dataDone, skipRecord)
			}
			if err != nil {
				serverDone <- err
				return
			}
		}
		serverDone <- nil
	}()

	store, err := NewCredentialStore(filepath.Join(t.TempDir(), "remote-credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	target := RemoteTarget{Host: "127.0.0.1", Port: server.Addr().(*net.TCPAddr).Port}
	if remote, err := OpenAppleTVRemote(ctx, target, store); err == nil {
		remote.Close()
		t.Fatal("remote accepted an unpaired connection")
	}
	wrongTarget := target
	wrongTarget.DeviceID = "00:00:00:00:00:01"
	if _, err := OpenAppleTVRemote(ctx, wrongTarget, store); !errors.Is(err, ErrReceiverNotAuthenticated) {
		t.Fatalf("wrong receiver identity error = %v", err)
	}
	if err := PairAppleTVRemote(ctx, target, store, func() (string, error) { return "1234", nil }); err != nil {
		t.Fatal(err)
	}
	remote, err := OpenAppleTVRemote(ctx, target, store)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	for _, action := range []RemoteAction{
		RemotePlay, RemotePause, RemotePlayPause, RemoteStop, RemoteNext, RemotePrevious,
		RemoteShuffle, RemoteRepeat, RemoteNextChapter, RemotePreviousChapter,
		RemoteVolumeUp, RemoteVolumeDown,
		RemoteUp, RemoteDown, RemoteLeft, RemoteRight, RemoteSelect, RemoteBack, RemoteHome,
	} {
		if err := remote.Send(ctx, action); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	for _, step := range []struct {
		action RemoteAction
		value  float64
	}{
		{RemoteSkipForward, 10.5}, {RemoteSkipBack, 5.25},
		{RemoteRate, 1.5}, {RemoteSeek, 12.25}, {RemoteSeek, 0},
	} {
		if err := remote.Send(ctx, step.action, step.value); err != nil {
			t.Fatalf("%s %g: %v", step.action, step.value, err)
		}
	}
	if err := remote.Send(ctx, RemoteRate, 2); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("unsupported playback speed returned %v", err)
	}
	if err := remote.Send(ctx, RemotePause); err != nil {
		t.Fatalf("pause after rejected command: %v", err)
	}
	if err := <-dataDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-feedback:
	case <-ctx.Done():
		t.Fatal("remote did not send feedback")
	}
	remote.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestMRPCommandResult(t *testing.T) {
	for _, tc := range []struct {
		wire string
		ok   bool
	}{
		{"", true},
		{"08001000", true},
		{"0807", false},                 // invalid options
		{"10001002", false},             // second legacy handler failed
		{"320810001a0408001002", true},  // successful status with nonzero type
		{"3202100a", false},             // nested send error
		{"32081a0208001a02080a", false}, // second nested handler failed
		{"32031a0108", false},           // truncated status
	} {
		wire, err := hex.DecodeString(tc.wire)
		if err != nil {
			t.Fatal(err)
		}
		if err = checkMRPCommandResult(wire); (err == nil) != tc.ok {
			t.Errorf("result %x returned %v, want success=%t", wire, err, tc.ok)
		}
	}
}

func remoteTestListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	_ = listener.SetDeadline(time.Now().Add(10 * time.Second))
	return listener
}

func serveTestAppleTVRemote(server *ReceiverServer, conn net.Conn, event, data *net.TCPListener, feedback chan<- struct{}, dataDone chan<- error, skipRecord bool) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	pairing, err := newReceiverPairingState(receiverPairingConfig{
		identifier: server.identifier, privateKey: server.privateKey, pin: server.cfg.Code, controllers: server.controllers,
	})
	if err != nil {
		return err
	}
	state := receiverConnection{server: server, conn: conn, reader: bufio.NewReader(conn), pairing: pairing}
	stage := 0
	remoteSetupStarted := false
	for {
		request, err := readReceiverRequest(state.reader)
		if err != nil {
			if !remoteSetupStarted && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if state.hap == nil || request.method == "GET" {
			response, keys := state.dispatch(request)
			if err := state.writeResponse(request, response); err != nil {
				return err
			}
			if keys != nil {
				if err := state.enableEncryption(*keys); err != nil {
					return err
				}
			}
			continue
		}

		if stage == 1 {
			if request.headers["session"] != "remote-test" {
				return errors.New("missing remote session header")
			}
			eventConn, err := event.Accept()
			if err != nil {
				return err
			}
			defer eventConn.Close()
			if skipRecord {
				stage++
			}
		}
		response := receiverOK(nil, "")
		switch {
		case request.method == "SETUP" && stage == 0:
			remoteSetupStarted = true
			var root map[string]any
			if _, err := plist.Unmarshal(request.body, &root); err != nil {
				return err
			}
			if root["isRemoteControlOnly"] != true || root["timingProtocol"] != "None" || root["streams"] != nil {
				return fmt.Errorf("unexpected remote root SETUP %v", root)
			}
			response.body, err = plist.Marshal(map[string]any{"skipRecord": skipRecord, "eventPort": event.Addr().(*net.TCPAddr).Port}, plist.BinaryFormat)
			response.headers = map[string]string{"Session": "remote-test;timeout=30"}
			stage++
		case request.method == "RECORD" && stage == 1:
			stage++
		case request.method == "SETUP" && stage == 2:
			var body struct {
				Streams []struct {
					Type                 int    `plist:"type"`
					ControlType          int    `plist:"controlType"`
					ClientType           string `plist:"clientTypeUUID"`
					WantsDedicatedSocket bool   `plist:"wantsDedicatedSocket"`
					Seed                 uint64 `plist:"seed"`
				} `plist:"streams"`
			}
			if _, err := plist.Unmarshal(request.body, &body); err != nil {
				return err
			}
			if len(body.Streams) != 1 {
				return errors.New("expected one remote stream")
			}
			stream := body.Streams[0]
			if stream.Type != 130 || stream.ControlType != 2 || stream.ClientType != "1910A70F-DBC0-4242-AF95-115DB30604E1" || !stream.WantsDedicatedSocket {
				return fmt.Errorf("unexpected remote stream SETUP %+v", stream)
			}
			response.body, err = plist.Marshal(map[string]any{"streams": []map[string]any{{"dataPort": data.Addr().(*net.TCPAddr).Port}}}, plist.BinaryFormat)
			keys, _ := pairing.sessionKeys()
			go func() {
				if err := serveTestMRP(data, keys.sharedSecret, stream.Seed, dataDone); err != nil {
					dataDone <- err
				}
			}()
			stage++
		case request.method == "POST" && request.uri == "/feedback" && stage == 3:
			select {
			case feedback <- struct{}{}:
			default:
			}
		case request.method == "TEARDOWN" && stage == 3:
			return state.writeResponse(request, response)
		default:
			return fmt.Errorf("unexpected remote request stage %d: %s %s", stage, request.method, request.uri)
		}
		if err != nil {
			return err
		}
		if err := state.writeResponse(request, response); err != nil {
			return err
		}
	}
}

func serveTestMRP(listener net.Listener, secret []byte, seed uint64, ready chan<- error) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(9 * time.Second))
	salt := []byte("DataStream-Salt" + strconv.FormatUint(seed, 10))
	input := hkdfSHA512(secret, salt, []byte("DataStream-Output-Encryption-Key"), chacha20poly1305.KeySize)
	output := hkdfSHA512(secret, salt, []byte("DataStream-Input-Encryption-Key"), chacha20poly1305.KeySize)
	channel, err := newReceiverHAPStream(conn, input, output)
	if err != nil {
		return err
	}

	var sequence uint64
	exchanges := []struct {
		messageType uint64
		extension   protowire.Number
		innerHex    string
		reply       uint64
	}{
		{15, 20, "", 15}, {38, 42, "0802", 0}, {16, 21, "", 16},
		{1, 6, "0801", 2}, {1, 6, "0802", 2}, {1, 6, "0803", 2},
		{1, 6, "0804", 2}, {1, 6, "0805", 2}, {1, 6, "0806", 2},
		{1, 6, "0807", 2}, {1, 6, "0808", 2}, {1, 6, "0819", 2}, {1, 6, "081a", 2},
		{8, 13, "000c00e90001", 0}, {8, 13, "000c00e90000", 0}, {42, 0, "", 42},
		{8, 13, "000c00ea0001", 0}, {8, 13, "000c00ea0000", 0}, {42, 0, "", 42},
		{8, 13, "0001008c0001", 0}, {8, 13, "0001008c0000", 0}, {42, 0, "", 42},
		{8, 13, "0001008d0001", 0}, {8, 13, "0001008d0000", 0}, {42, 0, "", 42},
		{8, 13, "0001008b0001", 0}, {8, 13, "0001008b0000", 0}, {42, 0, "", 42},
		{8, 13, "0001008a0001", 0}, {8, 13, "0001008a0000", 0}, {42, 0, "", 42},
		{8, 13, "000100890001", 0}, {8, 13, "000100890000", 0}, {42, 0, "", 42},
		{8, 13, "000100860001", 0}, {8, 13, "000100860000", 0}, {42, 0, "", 42},
		{8, 13, "000c00400001", 0}, {8, 13, "000c00400000", 0}, {42, 0, "", 42},
		{1, 6, "081212052d00002841", 2},         // skip forward 10.5 s
		{1, 6, "081312052d0000a840", 2},         // skip back 5.25 s
		{1, 6, "08141205350000c03f", 2},         // rate 1.5
		{1, 6, "082d1209490000000000802840", 2}, // seek to 12.25 s
		{1, 6, "082d1209490000000000000000", 2}, // explicit zero
		{1, 6, "081412053500000040", 2},         // unsupported rate 2
		{1, 6, "0802", 2},
	}
	for i, exchange := range exchanges {
		frame, wire, err := readTestMRP(channel)
		if err != nil {
			return err
		}
		if frame.replyToken <= sequence || string(frame.messageType[:]) != "sync" || string(frame.command[:]) != "comm" {
			return fmt.Errorf("invalid outgoing DataStream frame %d", i)
		}
		sequence = frame.replyToken
		message, err := parseRemoteMessage(wire)
		if err != nil {
			return err
		}
		if message.kind != exchange.messageType || (message.id != "") != (exchange.reply != 0) {
			return fmt.Errorf("message %d has unexpected type or identifier: %+v", i, message)
		}

		if exchange.extension != 0 {
			inner := testMRPBytesField(wire, exchange.extension)
			if inner == nil {
				return fmt.Errorf("message %d lacks MRP extension %d", i, exchange.extension)
			}
			if exchange.messageType == 8 {
				inner = testMRPBytesField(inner, 1)
				if len(inner) != 60 || inner[16] != 1 || inner[28] != 0x20 || inner[56] != 1 {
					return fmt.Errorf("invalid HID keyboard event %x", inner)
				}
				inner = inner[43:49] // Usage page, usage, key state.
			}
			if exchange.innerHex != "" && hex.EncodeToString(inner) != exchange.innerHex {
				return fmt.Errorf("message %d inner fields = %x, want %s", i, inner, exchange.innerHex)
			}
		}
		if exchange.reply == 0 {
			continue
		}
		// Receiver notifications and requests can share the same encrypted channel.
		response := mrpBytes(mrpVarint(nil, 1, exchange.reply), 2, []byte(message.id))
		if exchange.reply == 2 {
			var result []byte
			if exchange.innerHex == "081412053500000040" {
				result = []byte{0x32, 2, 0x10, 10} // commandResult.sendError = NotSupported
			}
			response = mrpBytes(response, 7, result)
		}
		var payload remotePayload
		payload.Params.Data = protowire.AppendBytes(nil, response)
		body, err := plist.Marshal(payload, plist.BinaryFormat)
		if err != nil {
			return err
		}
		if _, err := channel.Write(remoteFrame("sync", "comm", 11, body)); err != nil {
			return err
		}
		ack, err := readDataStreamFrame(channel)
		if err != nil {
			return err
		}
		if string(ack.messageType[:]) != "rply" || ack.replyToken != 11 || len(ack.payload) != 0 {
			return errors.New("missing DataStream acknowledgement")
		}
	}
	// Keep the stream open while the test observes idle RTSP feedback.
	ready <- nil
	_, _ = io.Copy(io.Discard, channel)
	return nil
}

func readTestMRP(reader io.Reader) (dataStreamFrame, []byte, error) {
	frame, err := readDataStreamFrame(reader)
	if err != nil {
		return frame, nil, err
	}
	var payload remotePayload
	if _, err := plist.Unmarshal(frame.payload, &payload); err != nil {
		return frame, nil, err
	}
	wire, n := protowire.ConsumeBytes(payload.Params.Data)
	if n < 0 {
		return frame, nil, protowire.ParseError(n)
	}
	return frame, wire, nil
}

func testMRPBytesField(wire []byte, want protowire.Number) []byte {
	for len(wire) != 0 {
		field, kind, n := protowire.ConsumeField(wire)
		if n < 0 {
			return nil
		}
		if field == want && kind == protowire.BytesType {
			_, _, tag := protowire.ConsumeTag(wire)
			body, _ := protowire.ConsumeBytes(wire[tag:n])
			return body
		}
		wire = wire[n:]
	}
	return nil
}
