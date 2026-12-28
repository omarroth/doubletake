package airplay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

type rtspTestRequest struct {
	method  string
	uri     string
	body    []byte
	headers map[string]string
}

func TestMirrorSetupRequestUsesProtocolSpecificTimingFields(t *testing.T) {
	for _, test := range []struct {
		name           string
		protocol       string
		wantTimingPort bool
		wantTimingPeer bool
	}{
		{name: "NTP", protocol: timingProtocolNTP, wantTimingPort: true},
		{name: "PTP", protocol: timingProtocolPTP, wantTimingPeer: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := (mirrorSetupRequest{
				deviceID:          "00:11:22:33:44:55",
				sessionUUID:       "session",
				timingProtocol:    test.protocol,
				timingPort:        6000,
				timingPeerID:      "peer-id",
				timingPeerAddress: "192.0.2.1",
				name:              "sender",
			}).sessionPlist()

			if got := request["timingProtocol"]; got != test.protocol {
				t.Fatalf("timingProtocol = %v, want %q", got, test.protocol)
			}
			if got := request["sourceVersion"]; got != airPlaySourceVersion {
				t.Fatalf("sourceVersion = %v, want %q", got, airPlaySourceVersion)
			}
			_, hasTimingPort := request["timingPort"]
			if hasTimingPort != test.wantTimingPort {
				t.Fatalf("timingPort presence = %t, want %t", hasTimingPort, test.wantTimingPort)
			}
			peer, hasTimingPeer := request["timingPeerInfo"].(map[string]interface{})
			if hasTimingPeer != test.wantTimingPeer {
				t.Fatalf("timingPeerInfo presence = %t, want %t", hasTimingPeer, test.wantTimingPeer)
			}
			list, hasTimingPeerList := request["timingPeerList"].([]interface{})
			if hasTimingPeerList != test.wantTimingPeer {
				t.Fatalf("timingPeerList presence = %t, want %t", hasTimingPeerList, test.wantTimingPeer)
			}
			if test.wantTimingPeer {
				if peer["ID"] != "peer-id" || plistInt(peer["DeviceType"]) != 0 {
					t.Fatalf("timingPeerInfo = %#v", peer)
				}
				if supported, _ := peer["SupportsClockPortMatchingOverride"].(bool); !supported {
					t.Fatal("timing peer omitted clock-port matching support")
				}
				addresses, _ := peer["Addresses"].([]interface{})
				if len(addresses) != 1 || addresses[0] != "192.0.2.1" {
					t.Fatalf("timing peer addresses = %#v", addresses)
				}
				if len(list) != 1 {
					t.Fatalf("timingPeerList = %#v, want one peer", list)
				}
			}
		})
	}
}

func TestSetupShapeRejected(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "bad request", err: fmt.Errorf("audio SETUP: %w", &HTTPStatusError{StatusCode: 400}), want: true},
		{name: "invalid state", err: &HTTPStatusError{StatusCode: 455}, want: true},
		{name: "server failure", err: &HTTPStatusError{StatusCode: 500}},
		{name: "digest challenge", err: &HTTPStatusError{StatusCode: 401}},
		{name: "transport error", err: io.EOF},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := setupShapeRejected(test.err); got != test.want {
				t.Fatalf("setupShapeRejected(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestSetupOrderRejectedOnlyForProtocolResponses(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "bad request", err: &HTTPStatusError{StatusCode: 400}, want: true},
		{name: "method not allowed", err: &HTTPStatusError{StatusCode: 405}, want: true},
		{name: "invalid state", err: fmt.Errorf("control SETUP: %w", &HTTPStatusError{StatusCode: 455}), want: true},
		{name: "server failure", err: &HTTPStatusError{StatusCode: 500}},
		{name: "digest challenge", err: &HTTPStatusError{StatusCode: 401}},
		{name: "transport error", err: io.EOF},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := setupOrderRejected(test.err); got != test.want {
				t.Fatalf("setupOrderRejected(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestModernControlSetupPlistHasNoStreams(t *testing.T) {
	request := roundTripPlistMap(t, (mirrorSetupRequest{
		deviceID:          "00:11:22:33:44:55",
		sessionUUID:       "session",
		timingProtocol:    timingProtocolPTP,
		timingPeerID:      "peer-id",
		timingPeerAddress: "192.0.2.1",
		name:              "sender",
	}).controlPlist())

	qualifier, _ := request["qualifier"].([]any)
	if request["combinedGetInfoWithControlSetup"] != true || len(qualifier) != 1 || qualifier[0] != "displayCapabilities" {
		t.Fatalf("missing display qualifier in control SETUP: %v", request)
	}
	if request["osName"] != runtime.GOOS || request["model"] != "doubletake" || request["osBuildVersion"] != nil {
		t.Fatalf("unexpected sender identity: %v", request)
	}
	if update, ok := request["updateSessionRequest"].(bool); !ok || update {
		t.Fatalf("updateSessionRequest = %#v, want explicit false", request["updateSessionRequest"])
	}
	if _, ok := request["streams"]; ok {
		t.Fatalf("control SETUP unexpectedly contains streams: %#v", request["streams"])
	}
	if request["sessionUUID"] != "session" || request["timingProtocol"] != timingProtocolPTP {
		t.Fatalf("control session fields = %#v", request)
	}
	if _, ok := request["timingPeerInfo"].(map[string]interface{}); !ok {
		t.Fatalf("control SETUP omitted timingPeerInfo: %#v", request)
	}
	if _, ok := request["timingPort"]; ok {
		t.Fatalf("PTP control SETUP unexpectedly contains timingPort: %#v", request["timingPort"])
	}
}

func TestModernStreamSetupPlistsContainOnlyStreams(t *testing.T) {
	for _, streamType := range []int64{96, 110} {
		t.Run(strconv.FormatInt(streamType, 10), func(t *testing.T) {
			request := roundTripPlistMap(t, streamOnlyPlist(map[string]interface{}{
				"type": streamType,
			}))
			if len(request) != 1 {
				t.Fatalf("stream SETUP keys = %#v, want only streams", request)
			}
			streams, ok := request["streams"].([]interface{})
			if !ok || len(streams) != 1 {
				t.Fatalf("streams = %#v, want one stream", request["streams"])
			}
			stream, ok := streams[0].(map[string]interface{})
			if !ok || plistInt(stream["type"]) != int(streamType) {
				t.Fatalf("stream = %#v, want type %d", streams[0], streamType)
			}
		})
	}
}

func TestSetupMirrorDigestRetryReusesStartedVideoPreparation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	responseBody, err := plist.Marshal(map[string]interface{}{
		"skipRecord": false,
		"info": map[string]interface{}{
			"displays": []interface{}{map[string]interface{}{
				"widthPixels":     int64(1920),
				"heightPixels":    int64(1080),
				"widthPixelsMax":  int64(3840),
				"heightPixelsMax": int64(2160),
			}},
		},
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("marshal control response: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)

		for attempt := 0; attempt < 2; attempt++ {
			control, err := readRTSPTestRequest(reader)
			if err != nil {
				serverErr <- fmt.Errorf("read control SETUP %d: %w", attempt+1, err)
				return
			}
			if control.method != "SETUP" {
				serverErr <- fmt.Errorf("request before Digest attempt %d = %s, want control SETUP", attempt+1, control.method)
				return
			}
			if attempt == 1 && !strings.HasPrefix(control.headers["authorization"], "Digest ") {
				serverErr <- fmt.Errorf("retried control SETUP omitted cached Digest authorization")
				return
			}
			if control.headers["session"] != "" {
				serverErr <- fmt.Errorf("control SETUP retained an old RTSP session")
				return
			}
			token := fmt.Sprintf("receiver-%d", attempt)
			if err := writeRTSPTestResponse(conn, 200, map[string]string{"Session": token + ";timeout=30"}, responseBody); err != nil {
				serverErr <- err
				return
			}

			streamSetup, err := readRTSPTestRequest(reader)
			if err != nil {
				serverErr <- fmt.Errorf("read stream SETUP %d: %w", attempt+1, err)
				return
			}
			if streamSetup.headers["session"] != token {
				serverErr <- fmt.Errorf("stream SETUP session = %q, want %q", streamSetup.headers["session"], token)
				return
			}
			if streamSetup.method != "SETUP" {
				serverErr <- fmt.Errorf("request after control SETUP %d = %s, want stream SETUP", attempt+1, streamSetup.method)
				return
			}
			if attempt == 0 {
				if err := writeRTSPTestResponse(conn, 401, map[string]string{
					"WWW-Authenticate": `Digest realm="airplay", nonce="late-challenge"`, "Session": "rejected",
				}, nil); err != nil {
					serverErr <- err
					return
				}
				teardown, err := readRTSPTestRequest(reader)
				if err != nil {
					serverErr <- fmt.Errorf("read failed-setup TEARDOWN: %w", err)
					return
				}
				if teardown.headers["session"] != token {
					serverErr <- fmt.Errorf("failed setup cleanup lost the accepted session")
					return
				}
				if teardown.method != "TEARDOWN" || teardown.uri != control.uri {
					serverErr <- fmt.Errorf("failed-setup cleanup = %s %s, want TEARDOWN %s", teardown.method, teardown.uri, control.uri)
					return
				}
				if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
					serverErr <- err
					return
				}
				continue
			}
			if !strings.HasPrefix(streamSetup.headers["authorization"], "Digest ") {
				serverErr <- fmt.Errorf("retried stream SETUP omitted cached Digest authorization")
				return
			}
			// Stop after proving that the second negotiation crossed the video
			// preparation boundary. A full media fixture is unnecessary here.
			if err := writeRTSPTestResponse(conn, 503, nil, nil); err != nil {
				serverErr <- err
				return
			}
			serverErr <- nil
			return
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	callbackCalls := 0
	encoderStarts := 0
	startedWidth, startedHeight := 0, 0
	prepareVideo := func(width, height int) error {
		callbackCalls++
		if encoderStarts != 0 {
			if width != startedWidth || height != startedHeight {
				return fmt.Errorf("receiver changed canvas from %dx%d to %dx%d", startedWidth, startedHeight, width, height)
			}
			return nil
		}
		encoderStarts++
		startedWidth, startedHeight = width, height
		return nil
	}

	if _, err := client.SetupMirrorWithVideoPreparation(ctx, StreamConfig{NoAudio: true}, prepareVideo); !errors.Is(err, ErrCredentialsRequired) {
		t.Fatalf("first setup error = %v, want ErrCredentialsRequired", err)
	}
	client.SetPassword("configured password")
	if _, err := client.SetupMirrorWithVideoPreparation(ctx, StreamConfig{NoAudio: true}, prepareVideo); err == nil {
		t.Fatal("second setup unexpectedly completed past the scripted stop")
	} else {
		var statusErr *HTTPStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != 503 {
			t.Fatalf("second setup error = %v, want scripted HTTP 503", err)
		}
	}
	if callbackCalls != 2 {
		t.Fatalf("video preparation callbacks = %d, want one per setup attempt", callbackCalls)
	}
	if encoderStarts != 1 {
		t.Fatalf("encoder starts = %d, want one shared start across Digest retry", encoderStarts)
	}
	if startedWidth != 1920 || startedHeight != 1080 {
		t.Fatalf("started canvas = %dx%d, want 1920x1080", startedWidth, startedHeight)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSetupMirrorTearsDownAcceptedControlWhenVideoPreparationFails(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	controlBody, err := plist.Marshal(map[string]interface{}{
		"skipRecord": true,
		"info": map[string]interface{}{
			"displays": []interface{}{map[string]interface{}{
				"widthPixels":     int64(1920),
				"heightPixels":    int64(1080),
				"widthPixelsMax":  int64(3840),
				"heightPixelsMax": int64(2160),
			}},
		},
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("marshal control response: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)

		control, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read control SETUP: %w", err)
			return
		}
		if control.method != "SETUP" {
			serverErr <- fmt.Errorf("first request = %s, want SETUP", control.method)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, controlBody); err != nil {
			serverErr <- err
			return
		}

		teardown, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read failed-setup TEARDOWN: %w", err)
			return
		}
		if teardown.method != "TEARDOWN" || teardown.uri != control.uri {
			serverErr <- fmt.Errorf("cleanup = %s %s, want TEARDOWN %s", teardown.method, teardown.uri, control.uri)
			return
		}
		// A cleanup failure is diagnostic only; it must not replace the video
		// preparation error which caused rollback.
		if err := writeRTSPTestResponse(conn, 500, nil, nil); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	prepareErr := errors.New("production capture did not start")
	_, setupErr := client.SetupMirrorWithVideoPreparation(ctx, StreamConfig{NoAudio: true}, func(int, int) error {
		return prepareErr
	})
	if !errors.Is(setupErr, prepareErr) {
		t.Fatalf("setup error = %v, want video preparation error", setupErr)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSetupMirrorTearsDownAcceptedLegacyAudioOnResponseFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)

		control, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read control SETUP: %w", err)
			return
		}
		if err := writeRTSPTestResponse(conn, 400, nil, nil); err != nil {
			serverErr <- err
			return
		}
		audio, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read legacy audio SETUP: %w", err)
			return
		}
		if audio.method != "SETUP" || audio.uri != control.uri {
			serverErr <- fmt.Errorf("legacy request = %s %s, want SETUP %s", audio.method, audio.uri, control.uri)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, []byte("not a plist")); err != nil {
			serverErr <- err
			return
		}
		teardown, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read legacy cleanup: %w", err)
			return
		}
		if teardown.method != "TEARDOWN" || teardown.uri != audio.uri {
			serverErr <- fmt.Errorf("legacy cleanup = %s %s, want TEARDOWN %s", teardown.method, teardown.uri, audio.uri)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	_, setupErr := client.SetupMirror(ctx, StreamConfig{NoAudio: true})
	if setupErr == nil || !strings.Contains(setupErr.Error(), "unmarshal audio stream SETUP response") {
		t.Fatalf("setup error = %v, want malformed accepted audio response", setupErr)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSetupMirrorDoesNotTeardownRejectedControl(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		request, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- err
			return
		}
		if request.method != "SETUP" {
			serverErr <- fmt.Errorf("first request = %s, want SETUP", request.method)
			return
		}
		if err := writeRTSPTestResponse(conn, 500, nil, nil); err != nil {
			serverErr <- err
			return
		}
		request, err = readRTSPTestRequest(reader)
		if err == io.EOF {
			serverErr <- nil
			return
		}
		if err != nil {
			serverErr <- err
			return
		}
		serverErr <- fmt.Errorf("request after rejected SETUP = %s, want connection close without TEARDOWN", request.method)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	_, setupErr := client.SetupMirror(ctx, StreamConfig{NoAudio: true})
	var statusErr *HTTPStatusError
	if !errors.As(setupErr, &statusErr) || statusErr.StatusCode != 500 {
		t.Fatalf("setup error = %v, want original HTTP 500", setupErr)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSetupMirrorClosesTimedOutSequentialConnectionWithoutTeardown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	controlBody, err := plist.Marshal(map[string]interface{}{"skipRecord": true}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("marshal control response: %v", err)
	}
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		control, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- err
			return
		}
		if control.method != "SETUP" {
			serverErr <- fmt.Errorf("first request = %s, want SETUP", control.method)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, controlBody); err != nil {
			serverErr <- err
			return
		}
		infoRequest, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read session GET /info: %w", err)
			return
		}
		if infoRequest.method != "GET" || infoRequest.uri != "/info" {
			serverErr <- fmt.Errorf("request after control SETUP = %s %s, want GET /info", infoRequest.method, infoRequest.uri)
			return
		}
		// Leave GET /info unanswered. Its timeout poisons the sequential RTSP
		// connection, which must be closed rather than reused for TEARDOWN.
		next, err := readRTSPTestRequest(reader)
		if err == io.EOF {
			serverErr <- nil
			return
		}
		if err != nil {
			serverErr <- err
			return
		}
		serverErr <- fmt.Errorf("request after timed-out GET /info = %s, want connection close", next.method)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	prepareCalls := 0
	_, setupErr := client.SetupMirrorWithVideoPreparation(ctx, StreamConfig{NoAudio: true}, func(int, int) error {
		prepareCalls++
		return nil
	})
	var netErr net.Error
	if !errors.As(setupErr, &netErr) || !netErr.Timeout() {
		t.Fatalf("setup error = %v, want GET /info timeout", setupErr)
	}
	if prepareCalls != 0 {
		t.Fatalf("video preparation calls = %d, want none before timed-out session info", prepareCalls)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSetupMirrorClosesIncompleteSessionInfoResponsesWithoutTeardown(t *testing.T) {
	for _, test := range []struct {
		name     string
		response []byte
		wantText string
	}{
		{
			name:     "oversized unterminated header",
			response: []byte("RTSP/1.0 200 OK\r\nX-Fill: " + strings.Repeat("x", 17<<10)),
			wantText: "response header too large",
		},
		{
			name:     "invalid content length",
			response: []byte("RTSP/1.0 200 OK\r\nContent-Length: -1\r\n\r\n"),
			wantText: "invalid Content-Length",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			setupErr := testMirrorSessionInfoFailure(t, test.response, false)
			if setupErr == nil || !strings.Contains(setupErr.Error(), test.wantText) {
				t.Fatalf("setup error = %v, want %q", setupErr, test.wantText)
			}
			if !hasIncompleteResponse(setupErr) {
				t.Fatalf("unsafe session-info response was not marked incomplete: %v", setupErr)
			}
		})
	}
}

func TestSetupMirrorTearsDownAfterCompleteMalformedSessionInfoPlist(t *testing.T) {
	body := []byte("not a plist")
	response := []byte(fmt.Sprintf("RTSP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	setupErr := testMirrorSessionInfoFailure(t, response, true)
	if setupErr == nil || !strings.Contains(setupErr.Error(), "decode info plist") {
		t.Fatalf("setup error = %v, want receiver-info plist decode failure", setupErr)
	}
	if hasIncompleteResponse(setupErr) {
		t.Fatalf("complete malformed plist was classified as an incomplete response: %v", setupErr)
	}
}

func testMirrorSessionInfoFailure(t *testing.T, infoResponse []byte, wantTeardown bool) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTSP: %v", err)
	}
	defer listener.Close()

	controlBody, err := plist.Marshal(map[string]interface{}{"skipRecord": true}, plist.BinaryFormat)
	if err != nil {
		t.Fatalf("marshal control response: %v", err)
	}
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		control, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- err
			return
		}
		if control.method != "SETUP" {
			serverErr <- fmt.Errorf("first request = %s, want SETUP", control.method)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, controlBody); err != nil {
			serverErr <- err
			return
		}
		infoRequest, err := readRTSPTestRequest(reader)
		if err != nil {
			serverErr <- fmt.Errorf("read session GET /info: %w", err)
			return
		}
		if infoRequest.method != "GET" || infoRequest.uri != "/info" {
			serverErr <- fmt.Errorf("request after control SETUP = %s %s, want GET /info", infoRequest.method, infoRequest.uri)
			return
		}
		if _, err := conn.Write(infoResponse); err != nil {
			serverErr <- fmt.Errorf("write session-info response: %w", err)
			return
		}

		next, err := readRTSPTestRequest(reader)
		if !wantTeardown {
			if err != nil {
				// Closing a TCP connection with unread oversized-header bytes can
				// surface as either EOF or connection reset on the peer.
				serverErr <- nil
				return
			}
			serverErr <- fmt.Errorf("request after incomplete GET /info = %s, want connection close", next.method)
			return
		}
		if err != nil {
			serverErr <- fmt.Errorf("read failed-setup TEARDOWN: %w", err)
			return
		}
		if next.method != "TEARDOWN" || next.uri != control.uri {
			serverErr <- fmt.Errorf("cleanup = %s %s, want TEARDOWN %s", next.method, next.uri, control.uri)
			return
		}
		if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	client.info = &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}

	prepareCalls := 0
	_, setupErr := client.SetupMirrorWithVideoPreparation(ctx, StreamConfig{NoAudio: true}, func(int, int) error {
		prepareCalls++
		return nil
	})
	if prepareCalls != 0 {
		t.Fatalf("video preparation calls = %d, want none before invalid session info", prepareCalls)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	return setupErr
}

func TestRequestSetupDigestResultClassification(t *testing.T) {
	validBody, err := plist.Marshal(map[string]interface{}{"skipRecord": true}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name           string
		password       string
		secondResponse string
		wantAccepted   bool
		wantUsable     bool
		wantError      string
		wantCredential bool
	}{
		{
			name:           "challenge without password",
			wantUsable:     true,
			wantCredential: true,
		},
		{
			name:           "authenticated success",
			password:       "secret",
			secondResponse: "valid",
			wantAccepted:   true,
			wantUsable:     true,
		},
		{
			name:           "authenticated partial response",
			password:       "secret",
			secondResponse: "partial",
			wantError:      "read body",
		},
		{
			name:           "authenticated malformed plist",
			password:       "secret",
			secondResponse: "malformed plist",
			wantAccepted:   true,
			wantUsable:     true,
			wantError:      "unmarshal control SETUP response",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			client := &AirPlayClient{conn: clientConn, authPassword: test.password}
			serverErr := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				reader := bufio.NewReader(serverConn)
				if _, err := readRTSPTestRequest(reader); err != nil {
					serverErr <- err
					return
				}
				if err := writeRTSPTestResponse(serverConn, 401, map[string]string{
					"WWW-Authenticate": `Digest realm="airplay", nonce="nonce"`,
				}, nil); err != nil {
					serverErr <- err
					return
				}
				if test.password == "" {
					serverErr <- nil
					return
				}
				retry, err := readRTSPTestRequest(reader)
				if err != nil {
					serverErr <- fmt.Errorf("read authenticated retry: %w", err)
					return
				}
				if !strings.HasPrefix(retry.headers["authorization"], "Digest ") {
					serverErr <- fmt.Errorf("authenticated retry omitted Digest authorization")
					return
				}
				switch test.secondResponse {
				case "valid":
					err = writeRTSPTestResponse(serverConn, 200, nil, validBody)
				case "partial":
					_, err = serverConn.Write([]byte("RTSP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nno"))
				case "malformed plist":
					err = writeRTSPTestResponse(serverConn, 200, nil, []byte("not a plist"))
				default:
					err = fmt.Errorf("unknown scripted response %q", test.secondResponse)
				}
				serverErr <- err
			}()

			_, _, _, accepted, usable, requestErr := client.requestSetup("rtsp://receiver/session", "control", map[string]interface{}{"probe": true})
			_ = clientConn.Close()
			if accepted != test.wantAccepted || usable != test.wantUsable {
				t.Fatalf("request result accepted/usable = %t/%t, want %t/%t (error: %v)", accepted, usable, test.wantAccepted, test.wantUsable, requestErr)
			}
			if test.wantCredential && !errors.Is(requestErr, ErrCredentialsRequired) {
				t.Fatalf("request error = %v, want ErrCredentialsRequired", requestErr)
			}
			if test.wantError != "" && (requestErr == nil || !strings.Contains(requestErr.Error(), test.wantError)) {
				t.Fatalf("request error = %v, want text %q", requestErr, test.wantError)
			}
			if test.wantError == "" && !test.wantCredential && requestErr != nil {
				t.Fatalf("request error = %v, want nil", requestErr)
			}
			wantIncomplete := !test.wantUsable
			if got := hasIncompleteResponse(requestErr); got != wantIncomplete {
				t.Fatalf("incomplete classification = %t, want %t", got, wantIncomplete)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFailedMirrorSetupTeardownIsBoundedAndClosesOnTimeout(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	client := &AirPlayClient{conn: clientConn}
	serverErr := make(chan error, 1)
	go func() {
		request, err := readRTSPTestRequest(bufio.NewReader(serverConn))
		if err != nil {
			serverErr <- err
			return
		}
		if request.method != "TEARDOWN" || request.uri != "rtsp://receiver/session" {
			serverErr <- fmt.Errorf("cleanup request = %s %s", request.method, request.uri)
			return
		}
		one := make([]byte, 1)
		if _, err := serverConn.Read(one); err != io.EOF {
			serverErr <- fmt.Errorf("read after cleanup timeout = %v, want EOF", err)
			return
		}
		serverErr <- nil
	}()

	started := time.Now()
	err := client.teardownMirrorSession("rtsp://receiver/session", 100*time.Millisecond)
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("cleanup error = %v, want timeout", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("bounded cleanup took %v, want less than 1s", elapsed)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestFailedMirrorSetupTeardownClosesOnRejectedCleanup(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	client := &AirPlayClient{conn: clientConn}
	serverErr := make(chan error, 1)
	go func() {
		request, err := readRTSPTestRequest(bufio.NewReader(serverConn))
		if err != nil {
			serverErr <- err
			return
		}
		if request.method != "TEARDOWN" || request.uri != "rtsp://receiver/session" {
			serverErr <- fmt.Errorf("cleanup request = %s %s", request.method, request.uri)
			return
		}
		if err := writeRTSPTestResponse(serverConn, 401, map[string]string{
			"WWW-Authenticate": `Digest realm="airplay", nonce="nonce"`,
		}, nil); err != nil {
			serverErr <- err
			return
		}
		one := make([]byte, 1)
		if _, err := serverConn.Read(one); err != io.EOF {
			serverErr <- fmt.Errorf("read after rejected cleanup = %v, want EOF", err)
			return
		}
		serverErr <- nil
	}()

	err := client.teardownMirrorSession("rtsp://receiver/session", time.Second)
	if !errors.Is(err, ErrCredentialsRequired) {
		t.Fatalf("cleanup error = %v, want ErrCredentialsRequired", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func roundTripPlistMap(t *testing.T, value map[string]interface{}) map[string]interface{} {
	t.Helper()
	body, err := plist.Marshal(value, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]interface{}
	if _, err := plist.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestModernAudioStreamFields(t *testing.T) {
	stream := map[string]interface{}{"controlPort": int64(1234)}
	key := make([]byte, 32)
	addModernScreenAudioStreamFields(stream, key, 6001)

	if _, ok := stream["controlPort"]; ok {
		t.Fatal("modern screen audio retained legacy top-level controlPort")
	}
	if got, ok := stream["isMedia"].(bool); !ok || got {
		t.Fatal("modern screen audio stream must use isMedia=false")
	}
	if got, _ := stream["supportsDynamicStreamID"].(bool); !got {
		t.Fatal("modern audio stream omitted supportsDynamicStreamID=true")
	}
	if got, _ := stream["shk"].([]byte); len(got) != len(key) {
		t.Fatalf("modern audio key length = %d, want %d", len(got), len(key))
	}
	connections, _ := stream["streamConnections"].(map[string]interface{})
	rtcp, _ := connections["streamConnectionTypeRTCP"].(map[string]interface{})
	if got := plistInt(rtcp["streamConnectionKeyPort"]); got != 6001 {
		t.Fatalf("modern RTCP port = %d, want 6001", got)
	}
}

func TestMediaDataControlStreamConnectionPreservesSeedBits(t *testing.T) {
	const seed = uint64(18446744073709551600)
	stream := map[string]interface{}{}
	addModernScreenAudioStreamFields(stream, make([]byte, 32), 6001)
	if !addMediaDataControlStreamConnection(stream, seed) {
		t.Fatal("failed to add MediaDataControl to modern descriptor")
	}
	decoded := roundTripPlistMap(t, stream)
	connections, _ := decoded["streamConnections"].(map[string]interface{})
	control, _ := connections["streamConnectionTypeMediaDataControl"].(map[string]interface{})
	if got := plistUint64(control["streamConnectionKeyEncryptionSeed"]); got != seed {
		t.Fatalf("MediaDataControl seed = %d, want %d", got, seed)
	}
	if addMediaDataControlStreamConnection(map[string]interface{}{}, seed) {
		t.Fatal("legacy descriptor accepted MediaDataControl")
	}
}

func TestAudioVolumeBody(t *testing.T) {
	for _, test := range []struct {
		volumeDB float64
		want     string
	}{
		{volumeDB: 0, want: "volume: 0.000000\r\n"},
		{volumeDB: -20, want: "volume: -20.000000\r\n"},
		{volumeDB: -144, want: "volume: -144.000000\r\n"},
	} {
		if got := string(audioVolumeBody(test.volumeDB)); got != test.want {
			t.Errorf("audioVolumeBody(%v) = %q, want %q", test.volumeDB, got, test.want)
		}
	}
}

func TestReceiverVolumeFromInfoDistinguishesOmittedAndExplicitZero(t *testing.T) {
	if got := receiverVolumeFromInfo(&ReceiverInfo{}); got.known {
		t.Fatalf("omitted initialVolume = %+v, want unknown", got)
	}
	got := receiverVolumeFromInfo(&ReceiverInfo{InitialVolumeKnown: true})
	if !got.known || got.volumeDB != 0 || got.adjusted || got.muted {
		t.Fatalf("explicit initialVolume 0 = %+v, want known unchanged 0 dB", got)
	}
}

func TestApplyInitialVolumeHeuristicsMatchesAppleFamilyPolicy(t *testing.T) {
	thirdPartyTV := receiverWithFeatures(26, featureThirdPartyTVFamily)
	for _, test := range []struct {
		name           string
		info           *ReceiverInfo
		state          receiverVolumeState
		wantFamily     string
		wantAdjustment initialVolumeAdjustment
		wantVolumeDB   float64
		wantMuted      bool
		wantAdjusted   bool
	}{
		{
			name: "Apple TV preserves mute sentinel", info: &ReceiverInfo{Model: "AppleTV14,1"},
			state: receiverVolumeState{volumeDB: airPlayMutedVolumeDB, known: true}, wantFamily: "Apple TV",
			wantMuted: true, wantVolumeDB: airPlayDefaultVolumeDB,
		},
		{
			name: "Apple TV preserves zero", info: &ReceiverInfo{Model: "AppleTV14,1"},
			state: receiverVolumeState{volumeDB: 0, known: true}, wantFamily: "Apple TV",
			wantAdjustment: initialVolumeAdjustmentLoud,
		},
		{
			name: "Apple TV raises overly quiet", info: &ReceiverInfo{Model: "AppleTV14,1"},
			state: receiverVolumeState{volumeDB: -31, known: true}, wantFamily: "Apple TV",
			wantAdjustment: initialVolumeAdjustmentQuiet, wantVolumeDB: airPlayQuietVolumeDB, wantAdjusted: true,
		},
		{
			name: "audio accessory preserves overly quiet", info: &ReceiverInfo{Model: "AudioAccessory6,1"},
			state: receiverVolumeState{volumeDB: -31, known: true}, wantFamily: "Apple audio accessory",
			wantAdjustment: initialVolumeAdjustmentQuiet, wantVolumeDB: -31,
		},
		{
			name: "AirPort raises overly quiet", info: &ReceiverInfo{Model: "AirPort10,1"},
			state: receiverVolumeState{volumeDB: -31, known: true}, wantFamily: "AirPort Express",
			wantAdjustment: initialVolumeAdjustmentQuiet, wantVolumeDB: airPlayQuietVolumeDB, wantAdjusted: true,
		},
		{
			name: "other Apple receiver preserves overly quiet", info: &ReceiverInfo{Model: "Mac15,7", Manufacturer: "Apple Inc."},
			state: receiverVolumeState{volumeDB: -31, known: true}, wantFamily: "Apple receiver",
			wantAdjustment: initialVolumeAdjustmentQuiet, wantVolumeDB: -31,
		},
		{
			name: "third-party TV preserves zero", info: &thirdPartyTV,
			state: receiverVolumeState{volumeDB: 0, known: true}, wantFamily: "third-party TV",
			wantAdjustment: initialVolumeAdjustmentLoud,
		},
		{
			name: "third-party TV substitutes missing", info: &thirdPartyTV,
			state: receiverVolumeState{}, wantFamily: "third-party TV",
			wantAdjustment: initialVolumeAdjustmentInvalid, wantVolumeDB: airPlayDefaultVolumeDB, wantAdjusted: true,
		},
		{
			name: "unclassified receiver lowers zero", info: &ReceiverInfo{},
			state: receiverVolumeState{volumeDB: 0, known: true}, wantFamily: "unclassified receiver",
			wantAdjustment: initialVolumeAdjustmentLoud, wantVolumeDB: airPlayDefaultVolumeDB, wantAdjusted: true,
		},
		{
			name: "integer truncation classifies negative fraction as loud", info: &ReceiverInfo{},
			state: receiverVolumeState{volumeDB: -0.5, known: true}, wantFamily: "unclassified receiver",
			wantAdjustment: initialVolumeAdjustmentLoud, wantVolumeDB: airPlayDefaultVolumeDB, wantAdjusted: true,
		},
		{
			name: "ordinary attenuation", info: &ReceiverInfo{},
			state: receiverVolumeState{volumeDB: -12.5, muted: true, known: true}, wantFamily: "unclassified receiver",
			wantVolumeDB: -12.5, wantMuted: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := applyInitialVolumeHeuristics(test.info, test.state)
			if !got.known || got.family != test.wantFamily || got.adjustment != test.wantAdjustment || got.volumeDB != test.wantVolumeDB || got.muted != test.wantMuted || got.adjusted != test.wantAdjusted {
				t.Fatalf("applyInitialVolumeHeuristics() = %+v, want family=%q adjustment=%s volume=%v muted=%t adjusted=%t", got, test.wantFamily, test.wantAdjustment, test.wantVolumeDB, test.wantMuted, test.wantAdjusted)
			}
		})
	}
}

func TestNormalizeOutgoingVolume(t *testing.T) {
	for _, test := range []struct {
		volumeDB float64
		want     float64
	}{
		{volumeDB: 0, want: 0},
		{volumeDB: -12.5, want: -12.5},
		{volumeDB: airPlayMutedVolumeDB, want: airPlayMutedVolumeDB},
		{volumeDB: 1, want: airPlayDefaultVolumeDB},
		{volumeDB: -31, want: airPlayDefaultVolumeDB},
	} {
		if got := normalizeOutgoingVolume(test.volumeDB); got != test.want {
			t.Errorf("normalizeOutgoingVolume(%v) = %v, want %v", test.volumeDB, got, test.want)
		}
	}
}

func TestParseReceiverVolume(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		want    float64
		wantErr bool
	}{
		{name: "ordinary", body: "volume: -12.500000\r\n", want: -12.5},
		{name: "case and other parameters", body: "progress: 1/2/3\r\nVOLUME : 0\r\n", want: 0},
		{name: "missing", body: "progress: 1/2/3\r\n", wantErr: true},
		{name: "malformed", body: "volume: loud\r\n", wantErr: true},
		{name: "not finite", body: "volume: NaN\r\n", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseReceiverVolume([]byte(test.body))
			if test.wantErr {
				if err == nil {
					t.Fatalf("parseReceiverVolume(%q) = %v, nil, want error", test.body, got)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("parseReceiverVolume(%q) = %v, %v, want %v, nil", test.body, got, err, test.want)
			}
		})
	}
}

func TestSetupMirrorNoAudioStillNegotiatesAudioSession(t *testing.T) {
	SetTargetLatency(0)
	t.Cleanup(func() {
		SetTargetLatency(0)
	})

	for _, test := range []struct {
		name       string
		skipRecord bool
	}{
		{name: "record", skipRecord: false},
		{name: "skip record", skipRecord: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{skipRecord: test.skipRecord, noAudio: true})
		})
	}
}

// Apple TV needs no resend when its advertised volume is already correct.
func TestSetupMirrorWithAudioPreservesReceiverVolume(t *testing.T) {
	for _, test := range []struct {
		name       string
		skipRecord bool
	}{
		{name: "record", skipRecord: false},
		{name: "skip record", skipRecord: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
				skipRecord:    test.skipRecord,
				initialVolume: testFloat64(0),
				model:         "AppleTV14,1",
			})
		})
	}
}

func TestSetupMirrorWithAudioNormalizesInvalidReceiverVolume(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		initialVolume: testFloat64(2),
		wantSetVolume: testFloat64(airPlayDefaultVolumeDB),
	})
}

func TestSetupMirrorWithAudioUsesAppleTVQuietCorrection(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		model:         "AppleTV14,1",
		initialVolume: testFloat64(-31),
		wantSetVolume: testFloat64(airPlayQuietVolumeDB),
	})
}

func TestSetupMirrorWithAudioPreservesThirdPartyTVZero(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		features:      uint64(1<<26 | 1<<featureThirdPartyTVFamily),
		initialVolume: testFloat64(0),
	})
}

func TestSetupMirrorWithAudioResendsGenericReceiverVolume(t *testing.T) {
	for _, skipRecord := range []bool{false, true} {
		t.Run(fmt.Sprintf("skipRecord=%t", skipRecord), func(t *testing.T) {
			testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
				controlFirst: true, skipRecord: skipRecord, model: "Mac17,2",
				initialVolume: testFloat64(-20), wantSetVolume: testFloat64(-20),
			})
		})
	}
}

func TestInitialVolumeSendPolicyPreservesMuteAndCorrections(t *testing.T) {
	for _, test := range []struct {
		name string
		info ReceiverInfo
		want bool
	}{
		{name: "Apple TV normal", info: ReceiverInfo{Model: "AppleTV14,1", InitialVolumeKnown: true, InitialVolume: -20}},
		{name: "Apple TV muted", info: ReceiverInfo{Model: "AppleTV14,1", InitialVolumeKnown: true, InitialVolume: -20, InitialMutedKnown: true, InitialMuted: true}, want: true},
		{name: "Apple TV corrected", info: ReceiverInfo{Model: "AppleTV14,1", InitialVolumeKnown: true, InitialVolume: -31}, want: true},
		{name: "generic receiver unchanged", info: ReceiverInfo{InitialVolumeKnown: true, InitialVolume: -20}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			volume := applyInitialVolumeHeuristics(&test.info, receiverVolumeFromInfo(&test.info))
			if got := volume.needsInitialSend(); got != test.want {
				t.Fatalf("initial volume %+v: needsInitialSend() = %t, want %t", volume, got, test.want)
			}
		})
	}
}

func TestSetupMirrorWithAudioFetchesOmittedReceiverVolume(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		fetchVolume:   testFloat64(-12),
		wantSetVolume: testFloat64(-12),
	})
}

func TestSetupMirrorWithAudioKeepsMuteWhenFetchingVolume(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		initialMuted:  true,
		fetchVolume:   testFloat64(-12),
		wantSetVolume: testFloat64(airPlayMutedVolumeDB),
	})
}

func TestSetupMirrorPreparesAudioBeforeStreamSetup(t *testing.T) {
	for _, rejectEarly := range []bool{false, true} {
		t.Run(fmt.Sprintf("rejectEarly=%t", rejectEarly), func(t *testing.T) {
			testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
				controlFirst: true, rejectEarlyRecord: rejectEarly,
				initialVolume: testFloat64(-20), wantSetVolume: testFloat64(-20),
			})
		})
	}
}

func TestSetupMirrorControlFirstRecordsAfterStreamSetup(t *testing.T) {
	testSetupMirrorAudioSessionNegotiation(t, audioSessionCase{
		skipRecord:   false,
		noAudio:      true,
		controlFirst: true,
	})
}

// A no-audio session must not be able to write the receiver's volume through
// the daemon's mute control either.
func TestSetAudioMutedRefusesWhenSessionHasNoAudio(t *testing.T) {
	for _, muted := range []bool{true, false} {
		session := &MirrorSession{client: &AirPlayClient{}, sessionURI: "rtsp://example/session", noAudio: true}
		err := session.SetAudioMuted(muted)
		if err == nil {
			t.Fatalf("SetAudioMuted(%v) = nil, want a refusal for a no-audio session", muted)
		}
		// Assert the REASON, not merely that something failed: without the
		// guard this call still errors (no connection), so an error alone
		// would pass on the unfixed code.
		if !strings.Contains(err.Error(), "audio disabled") {
			t.Fatalf("SetAudioMuted(%v) error = %q, want a refusal naming the disabled audio", muted, err)
		}
	}
}

func TestSetAudioMutedRestoresInitialReceiverVolume(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client := NewAirPlayClient("192.0.2.10", 7000)
	client.conn = clientConn
	session := &MirrorSession{
		client:                client,
		sessionURI:            "rtsp://192.0.2.10/session",
		receiverVolumeDB:      -12.5,
		receiverVolumeDBKnown: true,
	}

	serverErr := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(serverConn)
		for _, wantBody := range []string{
			"volume: -144.000000\r\n",
			"volume: -12.500000\r\n",
		} {
			req, err := readRTSPTestRequest(reader)
			if err != nil {
				serverErr <- err
				return
			}
			if req.method != "SET_PARAMETER" || string(req.body) != wantBody {
				serverErr <- fmt.Errorf("request = %s %q, want SET_PARAMETER %q", req.method, string(req.body), wantBody)
				return
			}
			if err := writeRTSPTestResponse(serverConn, 200, nil, nil); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	if err := session.SetAudioMuted(true); err != nil {
		t.Fatalf("mute: %v", err)
	}
	if err := session.SetAudioMuted(false); err != nil {
		t.Fatalf("unmute: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestReadReceiverVolumeDistinguishesRefusalFromIncompleteReply(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		wantStreamErr  bool
	}{
		{name: "unsupported", response: "RTSP/1.0 501 Not Implemented\r\nContent-Length: 0\r\n\r\n"},
		{name: "partial", response: "RTSP/1.0 200 OK\r\nContent-Length: 100\r\n\r\nvolume: -18\r\n", wantStreamErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			session := &MirrorSession{
				client: &AirPlayClient{conn: clientConn}, sessionURI: "rtsp://example/session", streamDone: make(chan struct{}),
			}
			serverErr := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				req, err := readRTSPTestRequest(bufio.NewReader(serverConn))
				if err == nil && (req.method != "GET_PARAMETER" || string(req.body) != "volume\r\n") {
					err = fmt.Errorf("unexpected volume request: %+v", req)
				}
				if err == nil {
					_, err = io.WriteString(serverConn, tc.response)
				}
				serverErr <- err
			}()
			if _, err := session.ReceiverVolume(); err == nil || hasIncompleteResponse(err) != tc.wantStreamErr {
				t.Fatalf("unexpected volume error: %v", err)
			}
			if err := session.streamFailure(); (err != nil) != tc.wantStreamErr {
				t.Fatalf("unexpected stream error: %v", err)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

type audioSessionCase struct {
	rejectEarlyRecord bool
	skipRecord        bool
	noAudio           bool
	controlFirst      bool
	model             string
	manufacturer      string
	features          uint64
	initialMuted      bool
	initialVolume     *float64
	fetchVolume       *float64
	wantSetVolume     *float64
}

func testFloat64(value float64) *float64 {
	return &value
}

type idleKeyFrameFixture struct {
	ctx     context.Context
	waiting chan struct{}
}

func (f idleKeyFrameFixture) ReadVideoAccessUnit() (VideoAccessUnit, error) {
	close(f.waiting)
	<-f.ctx.Done()
	return VideoAccessUnit{}, io.EOF
}

func TestMirrorKeyFrameRequestWhileWaitingForCapture(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	keyFrames := make(chan struct{}, 1)
	session := &MirrorSession{keyFrameRequests: keyFrames}
	requested := make(chan struct{}, 1)
	waiting := make(chan struct{})
	capture := &ScreenCapture{
		frames: idleKeyFrameFixture{ctx: ctx, waiting: waiting},
		requestSourceKeyFrame: func() error {
			requested <- struct{}{}
			return nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- session.StreamFrames(ctx, capture, 0) }()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("capture did not start")
	}
	keyFrames <- struct{}{}
	select {
	case <-requested:
	case <-ctx.Done():
		t.Fatal("encoder did not receive the keyframe request while capture was idle")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stream ended with %v", err)
	}
}

func testSetupMirrorAudioSessionNegotiation(t *testing.T, test audioSessionCase) {
	skipRecord, noAudio := test.skipRecord, test.noAudio
	// Control-first sessions replace an unusable provisional offer. Exercise
	// ELD when built in, including with a sender preference for shared ALAC.
	wantCodec := AudioCodecALAC
	if test.controlFirst && !noAudio && aacELDEncoderAvailable {
		wantCodec = AudioCodecAACELD
	}
	wantCT, wantSPF, wantFormat, _, _, _ := wantCodec.Info()
	eventListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen event channel: %v", err)
	}
	defer eventListener.Close()

	eventResult := make(chan error, 1)
	go func() {
		conn, err := eventListener.Accept()
		if err != nil {
			eventResult <- err
			return
		}
		defer conn.Close()
		body, err := plist.Marshal(map[string]interface{}{
			"type": "forceKeyFrame",
		}, plist.BinaryFormat)
		if err != nil {
			eventResult <- err
			return
		}
		if _, err := conn.Write(eventTestRequest(17, body)); err != nil {
			eventResult <- err
			return
		}
		response, err := readRTSPTestRequest(bufio.NewReader(conn))
		if err != nil {
			eventResult <- fmt.Errorf("read event response: %w", err)
			return
		}
		if response.method != "RTSP/1.0" || response.uri != "200" {
			eventResult <- fmt.Errorf("unexpected event response line: %s %s", response.method, response.uri)
			return
		}
		if got := response.headers["cseq"]; got != "17" {
			eventResult <- fmt.Errorf("event response CSeq = %q, want 17", got)
			return
		}
		eventResult <- nil
	}()

	dataListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen video data: %v", err)
	}
	defer dataListener.Close()

	dataAccepted := make(chan net.Conn, 1)
	go func() {
		conn, err := dataListener.Accept()
		if err != nil {
			close(dataAccepted)
			return
		}
		dataAccepted <- conn
	}()

	rtspListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen rtsp: %v", err)
	}
	defer rtspListener.Close()

	requests := make(chan rtspTestRequest, 10)
	feedbackReceived := make(chan struct{}, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := rtspListener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		timingPort := 0
		controlSetups := 0
		audioPrepared := false
		for {
			req, err := readRTSPTestRequest(reader)
			if err != nil {
				if err == io.EOF || strings.Contains(err.Error(), "closed") {
					serverErr <- nil
					return
				}
				serverErr <- err
				return
			}
			requests <- req

			waitForEvent := false
			switch req.method {
			case "SETUP":
				var setup map[string]interface{}
				if _, err := plist.Unmarshal(req.body, &setup); err != nil {
					serverErr <- fmt.Errorf("decode setup plist: %w", err)
					return
				}
				streams, _ := setup["streams"].([]interface{})
				if len(streams) == 0 {
					if req.headers["user-agent"] != "AirPlay/1015.8.1" || setup["sourceVersion"] != "1015.8.1" {
						serverErr <- fmt.Errorf("unexpected sender versions: User-Agent=%q sourceVersion=%v", req.headers["user-agent"], setup["sourceVersion"])
						return
					}
					controlSetups++
					if controlSetups > 1 {
						serverErr <- fmt.Errorf("received %d control SETUP attempts, want one", controlSetups)
						return
					}
					if mirroring, _ := setup["isScreenMirroringSession"].(bool); !mirroring {
						serverErr <- fmt.Errorf("control-first probe omitted session fields")
						return
					}
					if update, ok := setup["updateSessionRequest"].(bool); !ok || update {
						serverErr <- fmt.Errorf("control-first probe omitted updateSessionRequest=false")
						return
					}
					combined, _ := setup["combinedGetInfoWithControlSetup"].(bool)
					if !combined {
						serverErr <- fmt.Errorf("first control SETUP omitted combined GetInfo request")
						return
					}
					if !test.controlFirst {
						// Explicitly reject the control-first shape so this case also
						// exercises the one-way media-first negotiation.
						if err := writeRTSPTestResponse(conn, 400, nil, nil); err != nil {
							serverErr <- err
							return
						}
						continue
					}
					timingPort = plistInt(setup["timingPort"])
					if timingPort <= 0 {
						serverErr <- fmt.Errorf("expected positive timingPort in control setup, got %d", timingPort)
						return
					}
					if err := probeNTPTiming(timingPort); err != nil {
						serverErr <- err
						return
					}
					respBody, err := plist.Marshal(map[string]interface{}{
						"eventPort":  int64(eventListener.Addr().(*net.TCPAddr).Port),
						"skipRecord": skipRecord,
						"info": map[string]interface{}{
							"supportedFormats": map[string]any{"screenStream": wantFormat},
							"displays": []interface{}{map[string]interface{}{
								"widthPixels":  int64(1920),
								"heightPixels": int64(1080),
							}},
						},
					}, plist.BinaryFormat)
					if err != nil {
						serverErr <- fmt.Errorf("marshal control response: %w", err)
						return
					}
					if err := writeRTSPTestResponse(conn, 200, map[string]string{"Session": "mirror-token;timeout=30"}, respBody); err != nil {
						serverErr <- err
						return
					}
					select {
					case err := <-eventResult:
						if err != nil {
							serverErr <- err
							return
						}
					case <-time.After(time.Second):
						serverErr <- fmt.Errorf("event command was not acknowledged before audio SETUP")
						return
					}
					continue
				}
				if len(streams) != 1 {
					serverErr <- fmt.Errorf("expected one stream in setup, got %d", len(streams))
					return
				}
				stream, _ := streams[0].(map[string]interface{})
				streamType := plistInt(stream["type"])
				var respBody []byte
				switch streamType {
				case 96:
					if plistInt(stream["ct"]) != int(wantCT) || plistInt(stream["spf"]) != int(wantSPF) || plistInt(stream["audioFormat"]) != int(wantFormat) {
						serverErr <- fmt.Errorf("audio descriptor = %#v, want codec %d", stream, wantCodec)
						return
					}
					audioPrepared = true
					if test.controlFirst {
						if len(setup) != 1 {
							serverErr <- fmt.Errorf("control-first audio SETUP keys = %#v, want only streams", setup)
							return
						}
					} else {
						if got, _ := setup["sourceVersion"].(string); got != airPlaySourceVersion {
							serverErr <- fmt.Errorf("audio sourceVersion = %q, want %q", got, airPlaySourceVersion)
							return
						}
						if got, _ := setup["timingProtocol"].(string); got != timingProtocolNTP {
							serverErr <- fmt.Errorf("expected timingProtocol NTP in audio setup, got %q", got)
							return
						}
						if mirroring, _ := setup["isScreenMirroringSession"].(bool); !mirroring {
							serverErr <- fmt.Errorf("expected isScreenMirroringSession in initial setup")
							return
						}
						timingPort = plistInt(setup["timingPort"])
						if timingPort <= 0 {
							serverErr <- fmt.Errorf("expected positive timingPort in audio setup, got %d", timingPort)
							return
						}
						if err := probeNTPTiming(timingPort); err != nil {
							serverErr <- err
							return
						}
					}
					if got := plistInt(stream["controlPort"]); got <= 0 {
						serverErr <- fmt.Errorf("expected positive controlPort in audio setup, got %d", got)
						return
					}
					if got := plistInt(stream["latencyMin"]); got != 0 {
						serverErr <- fmt.Errorf("audio latencyMin = %d, want 0", got)
						return
					}
					if got, want := plistInt(stream["latencyMax"]), int(samplesFor44k1(defaultAudioLatencyNormal)); got != want {
						serverErr <- fmt.Errorf("audio latencyMax = %d, want %d", got, want)
						return
					}
					audioResponse := map[string]interface{}{
						"streams": []interface{}{
							map[string]interface{}{
								"type":        int64(96),
								"dataPort":    int64(6100),
								"controlPort": int64(6101),
							},
						},
					}
					if !test.controlFirst {
						audioResponse["eventPort"] = int64(eventListener.Addr().(*net.TCPAddr).Port)
						audioResponse["skipRecord"] = skipRecord
						waitForEvent = true
					}
					respBody, err = plist.Marshal(audioResponse, plist.BinaryFormat)
				case 110:
					if got := plistInt(stream["latencyMs"]); got != int(defaultVideoLatencyNormal/time.Millisecond) {
						serverErr <- fmt.Errorf("video latencyMs = %d, want %d", got, defaultVideoLatencyNormal/time.Millisecond)
						return
					}
					if len(setup) != 1 {
						serverErr <- fmt.Errorf("video SETUP keys = %#v, want only streams", setup)
						return
					}
					respBody, err = plist.Marshal(map[string]interface{}{
						"streams": []interface{}{
							map[string]interface{}{
								"type":     int64(110),
								"dataPort": int64(dataListener.Addr().(*net.TCPAddr).Port),
							},
						},
					}, plist.BinaryFormat)
				default:
					serverErr <- fmt.Errorf("unexpected setup stream type %d", streamType)
					return
				}
				if err != nil {
					serverErr <- fmt.Errorf("marshal setup response: %w", err)
					return
				}
				if err := writeRTSPTestResponse(conn, 200, nil, respBody); err != nil {
					serverErr <- err
					return
				}
				if waitForEvent {
					select {
					case err := <-eventResult:
						if err != nil {
							serverErr <- err
							return
						}
					case <-time.After(time.Second):
						serverErr <- fmt.Errorf("event command was not acknowledged before video SETUP")
						return
					}
				}
			case "RECORD":
				if test.rejectEarlyRecord && !audioPrepared {
					if err := writeRTSPTestResponse(conn, 455, nil, nil); err != nil {
						serverErr <- err
						return
					}
					continue
				}
				if err := writeRTSPTestResponse(conn, 200, map[string]string{
					"Audio-Latency": "11025",
				}, nil); err != nil {
					serverErr <- err
					return
				}
			case "GET_PARAMETER":
				if test.fetchVolume == nil {
					serverErr <- fmt.Errorf("unexpected GET_PARAMETER")
					return
				}
				if string(req.body) != "volume\r\n" {
					serverErr <- fmt.Errorf("unexpected GET_PARAMETER body %q", string(req.body))
					return
				}
				body := []byte(fmt.Sprintf("volume: %.6f\r\n", *test.fetchVolume))
				if err := writeRTSPTestResponse(conn, 200, nil, body); err != nil {
					serverErr <- err
					return
				}
			case "SET_PARAMETER":
				if test.wantSetVolume == nil {
					serverErr <- fmt.Errorf("unexpected SET_PARAMETER")
					return
				}
				if want := string(audioVolumeBody(*test.wantSetVolume)); string(req.body) != want {
					serverErr <- fmt.Errorf("unexpected SET_PARAMETER body %q", string(req.body))
					return
				}
				if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
					serverErr <- err
					return
				}
			case "POST":
				if req.uri != "/feedback" {
					serverErr <- fmt.Errorf("unexpected POST URI %s", req.uri)
					return
				}
				if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
					serverErr <- err
					return
				}
				feedbackReceived <- struct{}{}
			case "TEARDOWN":
				if err := writeRTSPTestResponse(conn, 200, nil, nil); err != nil {
					serverErr <- err
					return
				}
				serverErr <- nil
				return
			default:
				serverErr <- fmt.Errorf("unexpected RTSP method %s", req.method)
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := NewAirPlayClient("127.0.0.1", rtspListener.Addr().(*net.TCPAddr).Port)
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	// -no-audio is also the escape hatch for receivers that advertise no screen
	// audio codec we can encode. Timing and video setup must remain usable.
	screenStreamFormats := FormatMask(0x40000) // ALAC
	if noAudio || test.controlFirst {
		screenStreamFormats = 0x800000 // deliberately unsupported
	}
	client.info = &ReceiverInfo{
		Model:            test.model,
		Manufacturer:     test.manufacturer,
		Features:         test.features,
		SupportedFormats: StreamFormats{ScreenStream: screenStreamFormats},
	}
	if test.initialMuted {
		client.info.InitialMuted, client.info.InitialMutedKnown = true, true
	}
	if test.initialVolume != nil {
		client.info.InitialVolume = *test.initialVolume
		client.info.InitialVolumeKnown = true
	}
	if test.fetchVolume != nil {
		client.info.SourceVersion = "120.2.0"
	}

	session, err := client.SetupMirror(ctx, StreamConfig{FPS: 30, NoAudio: noAudio, PreferredAudioCodec: AudioCodecALAC})
	if err != nil {
		t.Fatalf("SetupMirror(noAudio=%v): %v", noAudio, err)
	}
	select {
	case <-session.keyFrameRequests:
	case <-ctx.Done():
		t.Fatal("receiver keyframe request did not reach the mirroring session")
	}
	if !session.HasAudio() {
		t.Fatalf("noAudio=%v: expected the negotiated audio stream state to survive setup", noAudio)
	}
	if got := session.AudioCodec(); got != wantCodec {
		t.Fatalf("negotiated codec = %d, want %d", got, wantCodec)
	}
	if session.timestampBias != defaultVideoLatencyNormal {
		t.Fatalf("session timestamp bias = %v, want %v", session.timestampBias, defaultVideoLatencyNormal)
	}
	if got, want := session.audioStream.latencySamples, samplesFor44k1(defaultAudioLatencyNormal); got != want {
		t.Fatalf("TimeAnnounce lead = %d samples, want %d", got, want)
	}

	select {
	case conn := <-dataAccepted:
		if conn != nil {
			defer conn.Close()
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for video data connection")
	}

	// /feedback starts as soon as SETUP completes, before Wayland's portal UI has
	// necessarily delivered a first frame. It is the only RTSP control keepalive;
	// another serialized request could starve it if the receiver ignores that
	// request.
	select {
	case <-feedbackReceived:
	case <-ctx.Done():
		t.Fatal("timed out waiting for immediate /feedback")
	}

	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	wantMethods := []string{"SETUP"}
	earlyRecord := test.controlFirst && !noAudio && !skipRecord
	recordIndex := -1
	if earlyRecord {
		recordIndex = len(wantMethods)
		wantMethods = append(wantMethods, "RECORD")
	}
	audioIndex := len(wantMethods)
	videoIndex := audioIndex + 1
	wantMethods = append(wantMethods, "SETUP", "SETUP")
	if test.fetchVolume != nil && !noAudio {
		wantMethods = append(wantMethods, "GET_PARAMETER")
	}
	if !skipRecord && (!earlyRecord || test.rejectEarlyRecord) {
		recordIndex = len(wantMethods)
		wantMethods = append(wantMethods, "RECORD")
	}
	if test.wantSetVolume != nil && !noAudio {
		wantMethods = append(wantMethods, "SET_PARAMETER")
	}
	wantMethods = append(wantMethods, "POST", "TEARDOWN")
	got := make([]rtspTestRequest, 0, len(wantMethods))
	for range wantMethods {
		select {
		case req := <-requests:
			got = append(got, req)
		case <-ctx.Done():
			t.Fatal("timed out collecting RTSP requests")
		}
	}
	for index, want := range wantMethods {
		if index > 0 && test.controlFirst && got[index].headers["session"] != "mirror-token" {
			t.Fatalf("%s lost receiver session, got %q", got[index].method, got[index].headers["session"])
		}
		if got[index].method != want {
			t.Fatalf("request %d = %s, want %s", index, got[index].method, want)
		}
	}
	if got[0].uri != got[audioIndex].uri {
		t.Fatal("control-first probe should use the audio session URI")
	}
	if got[audioIndex].uri == got[videoIndex].uri {
		t.Fatal("video SETUP should use a distinct URI from the audio control session")
	}
	for index := videoIndex + 1; index < len(got); index++ {
		if got[index].method == "POST" {
			if got[index].uri != "/feedback" {
				t.Fatalf("feedback URI = %s, want /feedback", got[index].uri)
			}
			continue
		}
		if got[index].uri != got[audioIndex].uri {
			t.Fatalf("request %d URI = %s, want audio session URI %s", index, got[index].uri, got[audioIndex].uri)
		}
	}
	if recordIndex >= 0 {
		for header, want := range map[string]string{
			"range":    "npt=0-",
			"rtp-info": "seq=0;rtptime=0",
		} {
			if gotValue := got[recordIndex].headers[header]; gotValue != want {
				t.Fatalf("RECORD %s = %q, want %q", header, gotValue, want)
			}
		}
	}

	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func probeNTPTiming(port int) error {
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		return fmt.Errorf("dial timing port: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}

	request := make([]byte, 32)
	request[0], request[1] = 0x80, 0xd2
	const transmit = uint64(secondsFrom1900To1970)<<32 | 0x12345678
	binary.BigEndian.PutUint64(request[24:32], transmit)
	if _, err := conn.Write(request); err != nil {
		return fmt.Errorf("write timing probe: %w", err)
	}

	reply := make([]byte, 32)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("read timing response: %w", err)
	}
	if reply[0] != 0x80 || reply[1] != 0xd3 {
		return fmt.Errorf("timing response type = %02x%02x, want 80d3", reply[0], reply[1])
	}
	if got := binary.BigEndian.Uint64(reply[8:16]); got != transmit {
		return fmt.Errorf("timing reference = 0x%016x, want 0x%016x", got, transmit)
	}
	for _, offset := range []int{16, 24} {
		if seconds := binary.BigEndian.Uint64(reply[offset:offset+8]) >> 32; seconds < secondsFrom1900To1970 {
			return fmt.Errorf("timing timestamp at %d has seconds %d, want NTP epoch or later", offset, seconds)
		}
	}
	return nil
}

func readRTSPTestRequest(reader *bufio.Reader) (rtspTestRequest, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return rtspTestRequest{}, err
	}
	line = strings.TrimSpace(line)
	parts := strings.Split(line, " ")
	if len(parts) < 3 {
		return rtspTestRequest{}, fmt.Errorf("malformed request line %q", line)
	}

	headers := make(map[string]string)
	contentLength := 0
	for {
		headerLine, err := reader.ReadString('\n')
		if err != nil {
			return rtspTestRequest{}, err
		}
		headerLine = strings.TrimSpace(headerLine)
		if headerLine == "" {
			break
		}
		name, value, found := strings.Cut(headerLine, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, "Session") && headers["session"] != "" {
			return rtspTestRequest{}, fmt.Errorf("duplicate RTSP Session header")
		}
		headers[strings.ToLower(name)] = value
		if strings.EqualFold(name, "Content-Length") {
			contentLength, err = strconv.Atoi(value)
			if err != nil {
				return rtspTestRequest{}, fmt.Errorf("invalid content length %q: %w", value, err)
			}
		}
	}

	body := make([]byte, contentLength)
	if _, err := io.ReadFull(reader, body); err != nil {
		return rtspTestRequest{}, err
	}

	return rtspTestRequest{
		method:  parts[0],
		uri:     parts[1],
		body:    body,
		headers: headers,
	}, nil
}

func writeRTSPTestResponse(conn net.Conn, status int, headers map[string]string, body []byte) error {
	if headers == nil {
		headers = make(map[string]string)
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "RTSP/1.0 %d %s\r\n", status, rtspStatusText(status))
	for key, value := range headers {
		fmt.Fprintf(&builder, "%s: %s\r\n", key, value)
	}
	fmt.Fprintf(&builder, "Content-Length: %d\r\n\r\n", len(body))
	if _, err := conn.Write([]byte(builder.String())); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := conn.Write(body)
		return err
	}
	return nil
}

func rtspStatusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 455:
		return "Method Not Valid in This State"
	default:
		return "Status"
	}
}

func TestMirrorFeedbackSessionLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response string
	}{
		{"missing session", "RTSP/1.0 454 Session Not Found\r\nContent-Length: 0\r\n\r\n"},
		{"truncated", "RTSP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nx"},
		{"unsupported", "RTSP/1.0 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, receiver := net.Pipe()
			defer client.Close()
			defer receiver.Close()
			_ = receiver.SetDeadline(time.Now().Add(2 * time.Second))
			session := &MirrorSession{client: &AirPlayClient{conn: client, rtspSession: rtspSession{id: "active"}}, streamDone: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				if tc.name == "unsupported" {
					done <- session.sendFeedback()
					return
				}
				session.feedbackLoop(context.Background())
				done <- session.streamFailure()
			}()
			req, err := readRTSPTestRequest(bufio.NewReader(receiver))
			if err != nil || req.method != "POST" || req.uri != "/feedback" || req.headers["session"] != "active" {
				t.Fatalf("feedback request = %+v, %v", req, err)
			}
			if _, err := io.WriteString(receiver, tc.response); err != nil {
				t.Fatal(err)
			}
			if tc.name == "truncated" {
				receiver.Close()
			}
			select {
			case err := <-done:
				switch tc.name {
				case "unsupported":
					if err != nil || session.streamFailure() != nil {
						t.Fatalf("optional feedback refusal stopped playback: %v", err)
					}
				case "truncated":
					if !hasIncompleteResponse(err) {
						t.Fatalf("expected incomplete feedback, got %v", err)
					}
				default:
					var status *HTTPStatusError
					if !errors.As(err, &status) || status.StatusCode != 454 {
						t.Fatalf("lost session status: %v", err)
					}
				}
			case <-time.After(time.Second):
				t.Fatal("feedback did not report session failure promptly")
			}
		})
	}
}
