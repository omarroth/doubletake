package airplay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

func TestReceiverURLPlaybackOptions(t *testing.T) {
	for _, opts := range []URLPlaybackOptions{
		{Rate: 1, Start: -time.Second}, {Rate: -1}, {Rate: 0}, {Rate: math.NaN()},
		{Rate: math.Inf(1)}, {Rate: 1e60}, {Rate: 1e-60},
	} {
		if err := opts.Validate(); err == nil {
			t.Errorf("accepted invalid playback options %+v", opts)
		}
	}
	for value, want := range map[float64]string{0: "0.000000", 1.25: "1.250000", 1e-9: "0.000000001", 2.123456789: "2.123456789"} {
		if got := legacyPlaybackValue(value); got != want {
			t.Errorf("legacy playback value %g = %q, want %q", value, got, want)
		}
	}
}

type urlPlaybackFixture struct {
	name, file                         string
	start                              time.Duration
	initialRate                        float64
	v2, control, skipRecord, downgrade bool
	legacyInfo, rejectSeek, noReply    bool
}

func TestReceiverURLPlayback(t *testing.T) {
	for _, tc := range []urlPlaybackFixture{
		{name: "Video V2 HLS", file: "/video.m3u8?token=a%2Bb", v2: true},
		{name: "Video V2 HLS offset", file: "/video.m3u8", v2: true, start: 62500 * time.Millisecond, initialRate: 1.25},
		{name: "Video V2 file offset", file: "/video.mp4", v2: true, start: 2*time.Minute + 123456789, initialRate: 0.75},
		{name: "Video V2 file", file: "/video.mp4", v2: true},
		{name: "legacy endpoint over HAP", file: "/video.mp4"},
		{name: "Video V2 controls", file: "/video.m3u8", v2: true, control: true, skipRecord: true},
		{name: "Video V2 seek rejected", file: "/video.m3u8", v2: true, control: true, rejectSeek: true},
		{name: "Video V2 legacy status", file: "/video.m3u8", v2: true, control: true, legacyInfo: true},
		{name: "Video V2 missing replies", file: "/video.m3u8", v2: true, control: true, legacyInfo: true, noReply: true},
		{name: "legacy controls", file: "/video.mp4", control: true, skipRecord: true, start: 6250 * time.Millisecond, initialRate: 1.25},
		{name: "Video V2 downgrade", file: "/video.m3u8", v2: true, downgrade: true},
		{name: "legacy downgrade", file: "/video.mp4", downgrade: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.initialRate == 0 {
				tc.initialRate = 1
			}
			fetched := make(chan string, 1)
			media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				fetched <- req.URL.RequestURI()
				_, _ = io.WriteString(w, "fixture media")
			}))
			defer media.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()

			server, err := NewReceiverServer(ReceiverConfig{
				ListenAddress: "127.0.0.1:0", Profile: ReceiverProfileModern, Logger: log.New(io.Discard, "", 0),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.profile.features |= 1 << featureVideoV1
			server.profile.features &^= 1 << featureVideoV2
			if tc.v2 {
				server.profile.features |= 1 << featureVideoV2
			}
			event := remoteTestListener(t)
			done := make(chan error, 1)
			var receiverPaused chan struct{}
			if tc.control {
				receiverPaused = make(chan struct{})
			}
			go func() {
				conn, err := server.listener.Accept()
				if err == nil {
					defer conn.Close()
					err = tc.serve(ctx, server, conn, event, media.URL+tc.file, receiverPaused)
				}
				done <- err
			}()

			client := NewAirPlayClientForDevice(server.AirPlayDevice())
			defer client.Close()
			if err := client.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := client.GetInfo(); err != nil {
				t.Fatal(err)
			}
			if err := client.Pair(ctx, ""); err != nil {
				t.Fatal(err)
			}
			var controls chan PlaybackControl
			results := make(chan error, 4)
			if tc.control {
				controls = make(chan PlaybackControl)
				resumeRate := tc.initialRate
				if tc.v2 {
					resumeRate = 1.5 // Receiver selects a new rate before the pause.
				}
				go runURLPlaybackFixtureControls(ctx, controls, receiverPaused, results, resumeRate)
			}
			err = client.PlayURLWithOptions(ctx, media.URL+tc.file, 0, 0, URLPlaybackOptions{
				Start: tc.start, Rate: tc.initialRate, Controls: controls,
			})
			if tc.downgrade {
				var reason *SessionDowngradeError
				if !errors.As(err, &reason) || reason.ReasonCode != 7 {
					t.Fatalf("expected session downgrade reason 7, got %v", err)
				}
			} else if err != nil {
				select {
				case serverErr := <-done:
					t.Fatalf("play URL: %v (receiver: %v)", err, serverErr)
				default:
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if tc.control {
				for i := range 4 {
					select {
					case err := <-results:
						if tc.noReply && i == 1 {
							if !errors.Is(err, errPlaybackReplyTimeout) {
								t.Fatalf("unconfirmed seek returned %v", err)
							}
							continue
						}
						if tc.rejectSeek && i == 1 {
							if err == nil || !strings.Contains(err.Error(), "-11850") {
								t.Fatalf("seek rejection returned %v", err)
							}
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
					default:
						t.Fatal("playback ended before all controls were processed")
					}
				}
			}
			select {
			case uri := <-fetched:
				if uri != tc.file {
					t.Fatalf("receiver fetched %q, want %q", uri, tc.file)
				}
			default:
				t.Fatal("receiver did not fetch the media URL")
			}
		})
	}
}

func runURLPlaybackFixtureControls(ctx context.Context, controls chan<- PlaybackControl, paused <-chan struct{}, results chan<- error, resumeRate float64) {
	defer close(controls)
	select {
	case <-ctx.Done():
		return
	case <-paused:
	}
	for _, action := range []PlaybackAction{PlaybackToggle, PlaybackSeek, PlaybackStatus, PlaybackStop} {
		control := PlaybackControl{Action: action, SeekBy: 10 * time.Second, Report: func(state PlaybackState, err error) {
			if action == PlaybackStatus && err == nil &&
				(!state.HasDuration || state.Duration != 60 || !state.HasPosition || state.Position != 32.5 || !state.HasRate || state.Rate != resumeRate) {
				err = fmt.Errorf("unexpected URL playback status %+v", state)
			}
			results <- err
		}}
		select {
		case <-ctx.Done():
			return
		case controls <- control:
		}
	}
}

func (tc urlPlaybackFixture) serve(ctx context.Context, server *ReceiverServer, conn net.Conn, eventListener net.Listener, source string, receiverPaused chan struct{}) error {
	v2, skipRecord, downgrade := tc.v2, tc.skipRecord, tc.downgrade
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	pairing, err := newReceiverPairingState(receiverPairingConfig{
		identifier: server.identifier, privateKey: server.privateKey, controllers: server.controllers,
	})
	if err != nil {
		return err
	}
	state := receiverConnection{server: server, conn: conn, reader: bufio.NewReader(conn), pairing: pairing}
	var event *receiverHAPStream
	var itemID string
	commands := []string{"insertPlayQueueItem", "setProperty", "setRate"}
	if receiverPaused != nil {
		commands = append(commands, "seek", "setRate", "setRate", "setRate", "setRate", "setRate", "seek", "stop")
	}
	stage, commandIndex, polls := 0, 0, 0
	var rate float64
	var skippedBack bool
	var scanStep int
	var messageID uint64
	for {
		req, err := readReceiverRequest(state.reader)
		if err != nil {
			return err
		}
		if state.hap == nil || strings.HasPrefix(req.uri, "/pair-") {
			response, keys := state.dispatch(req)
			if err := state.writeResponse(req, response); err != nil {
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
			if req.headers["session"] != "url-playback-test" {
				return errors.New("request omitted the URL playback session")
			}
			eventConn, err := eventListener.Accept()
			if err != nil {
				return err
			}
			defer eventConn.Close()
			_ = eventConn.SetDeadline(time.Now().Add(7 * time.Second))
			keys, _ := pairing.sessionKeys()
			salt := []byte("Events-Salt")
			readKey := hkdfSHA512(keys.sharedSecret, salt, []byte("Events-Read-Encryption-Key"), chacha20poly1305.KeySize)
			writeKey := hkdfSHA512(keys.sharedSecret, salt, []byte("Events-Write-Encryption-Key"), chacha20poly1305.KeySize)
			event, err = newReceiverHAPStream(eventConn, readKey, writeKey)
			if err != nil {
				return err
			}
			if skipRecord {
				stage++
			}
		}
		response := receiverOK(nil, "")
		var completion map[string]any
		switch {
		case req.method == "SETUP" && stage == 0:
			var root map[string]any
			if _, err := plist.Unmarshal(req.body, &root); err != nil {
				return err
			}
			if root["timingProtocol"] != "NTP" || plistInt(root["timingPort"]) == 0 || root["streams"] != nil {
				return fmt.Errorf("invalid URL playback root SETUP %v", root)
			}
			response.body, err = plist.Marshal(map[string]any{"skipRecord": skipRecord, "eventPort": eventListener.Addr().(*net.TCPAddr).Port}, plist.BinaryFormat)
			response.headers = map[string]string{"Session": "url-playback-test"}
			stage++
		case req.method == "RECORD" && stage == 1:
			stage++
		case req.method == "SETUP" && v2 && stage == 2:
			var descriptor struct {
				Streams []map[string]any `plist:"streams"`
			}
			if _, err := plist.Unmarshal(req.body, &descriptor); err != nil {
				return err
			}
			if len(descriptor.Streams) != 1 || plistInt(descriptor.Streams[0]["type"]) != 130 ||
				plistInt(descriptor.Streams[0]["controlType"]) != 1 ||
				descriptor.Streams[0]["clientTypeUUID"] != "A6B27562-B43A-4F2D-B75F-82391E250194" {
				return fmt.Errorf("invalid URL playback stream SETUP %v", descriptor)
			}
			response.body, err = plist.Marshal(map[string]any{"streams": []map[string]any{{"streamID": 21}}}, plist.BinaryFormat)
			stage++
		case req.method == "POST" && req.uri == "/command" && v2 && stage == 3:
			if req.headers["x-apple-streamid"] != "21" || commandIndex >= len(commands) {
				return errors.New("invalid playback queue command routing")
			}
			var wrapper struct {
				Params struct {
					Data []byte `plist:"data"`
				} `plist:"params"`
			}
			if _, err := plist.Unmarshal(req.body, &wrapper); err != nil {
				return err
			}
			var command map[string]any
			if _, err := plist.Unmarshal(wrapper.Params.Data, &command); err != nil {
				return err
			}
			if command["type"] == "playbackInfo" || command["type"] == "seek" {
				messageID++
				if command["kind"] != "request" || plistUint64(command["messageID"]) != messageID {
					return fmt.Errorf("expected Video V2 request #%d, got %v", messageID, command)
				}
			}
			if command["type"] == "playbackInfo" {
				if tc.legacyInfo {
					if messageID != 1 {
						return errors.New("retried unsupported playbackInfo")
					}
					if !tc.noReply {
						response = receiverError(501, errors.New("unsupported playbackInfo"))
					}
					break
				}
				// Require the event acknowledgement before replying to the POST.
				reply := map[string]any{"kind": "response", "type": "playbackInfo", "messageID": messageID,
					"info": map[string]any{
						"position": map[string]any{"value": 325, "timescale": 10, "flags": 1},
						"duration": 60.0, "rate": rate,
						"seekableTimeRanges": []any{map[string]any{
							"start":    map[string]any{"value": 1525, "timescale": 100, "flags": 1},
							"duration": map[string]any{"value": 40, "timescale": 1, "flags": 1},
						}},
					}}
				if err := sendURLPlaybackFixtureEvent(event, reply, true); err != nil {
					return err
				}
				break
			}
			if command["type"] != commands[commandIndex] {
				return fmt.Errorf("command #%d = %v, want %s", commandIndex, command, commands[commandIndex])
			}
			switch commandIndex {
			case 0:
				item, _ := command["item"].(map[string]any)
				itemID, _ = item["uuid"].(string)
				mediaType := "streaming"
				if tc.file == "/video.mp4" {
					mediaType = "file"
				}
				if itemID == "" || item["mediaType"] != mediaType || item["Content-Location"] != source ||
					item["rate"] != nil || item["Start-Position-Seconds"] != nil {
					return fmt.Errorf("invalid queue item %v", item)
				}
				if mediaType == "streaming" && tc.start == 0 {
					if item["Start-Position"] != nil {
						return errors.New("forced a start position on default HLS playback")
					}
				} else {
					stamp, _ := item["Start-Position"].(map[string]any)
					if stamp["value"] == nil || plistUint64(stamp["value"]) != uint64(tc.start.Nanoseconds()) ||
						plistInt(stamp["flags"]) != 1 || plistInt(stamp["timescale"]) != 1_000_000_000 || plistInt(stamp["epoch"]) != 0 {
						return fmt.Errorf("invalid queue start time %v", stamp)
					}
				}
			case 1:
				if command["property"] != "actionAtItemEnd" || plistInt(command["value"]) != 1 {
					return fmt.Errorf("invalid playback end policy %v", command)
				}
			case 2:
				if startRate, _ := plistNumericValue(command["rate"]); startRate != tc.initialRate {
					return fmt.Errorf("invalid playback rate %v", command)
				}
				if err := fetchURLPlaybackFixture(ctx, source); err != nil {
					return err
				}
				rate = tc.initialRate
				if err := startURLPlaybackFixtureEvents(event, itemID, receiverPaused != nil, downgrade); err != nil {
					return err
				}
			case 4, 5, 6, 7, 8:
				// Set speed, hold forward, restore speed, pause, resume.
				want := []float64{1.5, 2, 1.5, 0, 1.5}[commandIndex-4]
				if got, ok := plistNumericValue(command["rate"]); !ok || got != want {
					return fmt.Errorf("rate command = %v, want %g", command, want)
				}
				rate = want
				if commandIndex == 7 {
					close(receiverPaused)
				}
			case 3, 9:
				wantTicks := 425000 // local +10 seconds
				if commandIndex == 3 {
					wantTicks = 152500 // 12.25s precedes the seekable window
				}
				stamp, _ := command["time"].(map[string]any)
				item, _ := command["item"].(map[string]any)
				if item["uuid"] != itemID || plistInt(stamp["value"]) != wantTicks ||
					plistInt(stamp["timescale"]) != 10000 || plistInt(stamp["flags"]) != 1 {
					return fmt.Errorf("invalid Video V2 seek %v", command)
				}
				// Unlike playbackInfo, seek completion follows the POST reply.
				completion = map[string]any{"kind": "response", "type": "seek", "messageID": messageID}
				if commandIndex == 9 && tc.noReply {
					completion = nil
				}
				if commandIndex == 9 && tc.rejectSeek {
					completion["error"] = map[string]any{"code": -11850}
				}
			}
			commandIndex++
		case req.method == "POST" && req.uri == "/play" && !v2 && stage == 2:
			var play map[string]any
			if _, err := plist.Unmarshal(req.body, &play); err != nil {
				return err
			}
			if play["Content-Location"] != source || play["Start-Position-Seconds"] != tc.start.Seconds() ||
				play["Start-Position"] != nil || play["rate"] != tc.initialRate || req.headers["x-apple-session-id"] == "" {
				return fmt.Errorf("invalid legacy /play request %v", play)
			}
			stage++
		case req.method == "POST" && req.uri == fmt.Sprintf("/rate?value=%f", tc.initialRate) && !v2 && stage == 3:
			if err := fetchURLPlaybackFixture(ctx, source); err != nil {
				return err
			}
			if receiverPaused != nil || downgrade {
				if err := startURLPlaybackFixtureEvents(event, "", receiverPaused != nil, downgrade); err != nil {
					return err
				}
			}
			stage++
		case req.method == "POST" && req.uri == "/scrub?position=27.250000" && !v2 && stage == 4 && !skippedBack:
			skippedBack = true
		case req.method == "POST" && !v2 && receiverPaused != nil && stage == 4 && skippedBack:
			// The receiver was paused before the rewind. Release must restore pause.
			want := []float64{-2, 0, 0}[scanStep]
			if req.uri != fmt.Sprintf("/rate?value=%f", want) {
				return fmt.Errorf("legacy scan step %d got %s, want rate %g", scanStep, req.uri, want)
			}
			scanStep++
			if scanStep < 3 {
				rate = want
				break
			}
			rate = 0
			stage++
			close(receiverPaused)
		case req.method == "POST" && req.uri == fmt.Sprintf("/rate?value=%f", tc.initialRate) && !v2 && stage == 5:
			rate = tc.initialRate
			stage++
		case req.method == "POST" && req.uri == "/scrub?position=42.500000" && !v2 && stage == 6:
			stage++
		case req.method == "POST" && req.uri == "/stop" && !v2 && stage == 7:
			stage++
		case req.method == "POST" && req.uri == "/feedback":
		case req.method == "GET" && req.uri == "/playback-info" && receiverPaused != nil:
			if v2 && (!tc.legacyInfo || messageID == 0 || req.headers["x-apple-streamid"] != "21") {
				return errors.New("unexpected legacy playback-info request")
			}
			info := map[string]any{"position": 32.5, "duration": 60.0, "rate": rate}
			if v2 {
				delete(info, "position")
				info["seekableTimeRanges"] = []any{map[string]any{
					"startCMTime":    map[string]any{"value": 1525, "timescale": 100, "flags": 1},
					"durationCMTime": map[string]any{"value": 40, "timescale": 1, "flags": 1},
				}}
				info["positionCMTime"] = map[string]any{"value": 325, "timescale": 10, "flags": 1}
			}
			response.body, err = plist.Marshal(info, plist.XMLFormat)
		case req.method == "GET" && req.uri == "/playback-info" && !v2 && stage == 4:
			info := map[string]any{}
			if polls == 0 {
				info["duration"] = 10.0
			}
			polls++
			response.body, err = plist.Marshal(info, plist.BinaryFormat)
		case req.method == "TEARDOWN":
			if v2 && commandIndex != len(commands) || !v2 && receiverPaused == nil && !downgrade && polls < 2 || !v2 && receiverPaused != nil && stage != 8 {
				return errors.New("client tore down before playback completed")
			}
			return state.writeResponse(req, response)
		default:
			return fmt.Errorf("unexpected URL playback request at stage %d: %s %s", stage, req.method, req.uri)
		}
		if err != nil {
			return err
		}
		if err := state.writeResponse(req, response); err != nil {
			return err
		}
		if completion != nil {
			if err := sendURLPlaybackFixtureEvent(event, completion, true); err != nil {
				return err
			}
		}
	}
}

func fetchURLPlaybackFixture(ctx context.Context, source string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", source, nil)
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK || string(body) != "fixture media" {
		return errors.New("fixture receiver could not fetch the media")
	}
	return nil
}

func startURLPlaybackFixtureEvents(event *receiverHAPStream, itemID string, control, downgrade bool) error {
	if downgrade {
		return sendURLPlaybackFixtureEvent(event, map[string]any{"type": "handleSessionDowngrade", "reasonCode": 7}, itemID != "")
	}
	command := map[string]any{"type": "notification", "name": "itemPlayedToEnd", "item": map[string]any{"uuid": itemID}}
	if control {
		// Require the reverse event to be acknowledged before the receiver
		// releases the outstanding rate response on the control connection.
		seek := map[string]any{"type": "sendMediaRemoteCommand", "modernMediaRemoteCommand": "18",
			"params": map[string]any{"kMRMediaRemoteOptionSkipInterval": 5.25}}
		if itemID != "" {
			seek["modernMediaRemoteCommand"] = "24"
			seek["params"] = map[string]any{"kMRMediaRemoteOptionPlaybackPosition": 12.25}
		}
		if err := sendURLPlaybackFixtureEvent(event, seek, itemID != ""); err != nil {
			return err
		}
		if itemID != "" {
			speed := map[string]any{"type": "sendMediaRemoteCommand", "modernMediaRemoteCommand": "19",
				"params": map[string]any{"kMRMediaRemoteOptionPlaybackRate": 1.5}}
			if err := sendURLPlaybackFixtureEvent(event, speed, true); err != nil {
				return err
			}
		}
		for _, pair := range [][2]string{{"brwd", "8"}, {"plrs", "9"}} {
			hold := map[string]any{"type": "sendMediaRemoteCommand", "value": pair[0]}
			if itemID != "" {
				hold["modernMediaRemoteCommand"] = pair[1]
			}
			if err := sendURLPlaybackFixtureEvent(event, hold, itemID != ""); err != nil {
				return err
			}
		}
		if itemID != "" {
			playing := map[string]any{"type": "playbackState", "name": "playing", "item": map[string]any{"uuid": itemID}}
			if err := sendURLPlaybackFixtureEvent(event, playing, true); err != nil {
				return err
			}
			command = map[string]any{"type": "sendMediaRemoteCommand", "modernMediaRemoteCommand": "1", "value": "play"}
		} else {
			command = map[string]any{"type": "sendMediaRemoteCommand", "value": "paus"}
		}
	}
	return sendURLPlaybackFixtureEvent(event, command, !control || itemID != "")
}

func sendURLPlaybackFixtureEvent(event *receiverHAPStream, command map[string]any, wrap bool) error {
	inner, err := plist.Marshal(command, plist.BinaryFormat)
	if err != nil {
		return err
	}
	body := inner
	if wrap {
		body, err = plist.Marshal(map[string]any{"params": map[string]any{"data": inner}}, plist.BinaryFormat)
		if err != nil {
			return err
		}
	}
	header := fmt.Sprintf("POST /command RTSP/1.0\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: %d\r\n\r\n", len(body))
	if _, err := event.Write(append([]byte(header), body...)); err != nil {
		return err
	}
	line, err := bufio.NewReader(event).ReadString('\n')
	if err != nil || !strings.Contains(line, "200 OK") {
		return fmt.Errorf("event acknowledgement = %q, %v", line, err)
	}
	return nil
}

func TestReceiverMediaRemoteSeek(t *testing.T) {
	for _, tc := range []struct {
		modern, legacy string
		params         map[string]any
		action         PlaybackAction
		by, to         time.Duration
	}{
		{"", "dpau", nil, playbackPause, 0, 0},
		{"", "skpf", nil, PlaybackSeek, 10 * time.Second, 0},
		{"", "skpb", nil, PlaybackSeek, -10 * time.Second, 0},
		{"17", "skpb", map[string]any{"kMRMediaRemoteOptionSkipInterval": 2.5}, PlaybackSeek, 2500 * time.Millisecond, 0},
		{"24", "play", map[string]any{"kMRMediaRemoteOptionPlaybackPosition": 0}, PlaybackSeekTo, 0, 0},
		{"", "spos", map[string]any{"kMRMediaRemoteOptionPlaybackPosition": 42}, PlaybackSeekTo, 0, 42 * time.Second},
		{"24", "", nil, 0, 0, 0},
		{"999", "play", nil, 0, 0, 0},
	} {
		cmd := map[string]any{"modernMediaRemoteCommand": tc.modern, "value": tc.legacy, "params": tc.params}
		got := mediaRemoteControl(cmd)
		if got.Action != tc.action || got.SeekBy != tc.by || got.SeekTo != tc.to {
			t.Errorf("%v gave %+v", cmd, got)
		}
	}
	for _, value := range []any{-1, math.Inf(1), math.NaN(), "10", 1e17} {
		cmd := map[string]any{"modernMediaRemoteCommand": "18", "params": map[string]any{"kMRMediaRemoteOptionSkipInterval": value}}
		if got := mediaRemoteControl(cmd); got.Action != 0 {
			t.Errorf("accepted invalid skip interval %v", value)
		}
	}
	controls := make(chan PlaybackControl, 1)
	var remote playbackRemote
	for _, value := range []string{"skpf", "brwd", "plrs", "bffd", "plrs"} {
		remote.receive(map[string]any{"value": value}, controls, false)
	}
	if len(controls) != 0 {
		t.Fatal("sent seek to non-seekable buffered audio")
	}
}

func TestReceiverPreventsPlayback(t *testing.T) {
	command := map[string]any{"type": "sendMediaRemoteCommand", "value": "pbpr"}
	body, err := plist.Marshal(command, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	req := eventRequest{method: "POST", path: "/command", body: body}
	events := &mirrorEvents{}
	if err := handleMirrorEvent(req, nil, nil, time.Now(), events); err != nil {
		t.Fatal(err)
	}
	if err := events.activate(&MirrorSession{}); !errors.Is(err, ErrPlaybackPrevented) {
		t.Fatalf("mirror activation: %v", err)
	}
	urlEvents := urlPlaybackEvents{end: make(chan error, 1)}
	if err := urlEvents.receive(req, time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-urlEvents.end:
		if !errors.Is(err, ErrPlaybackPrevented) {
			t.Fatal(err)
		}
	default:
		t.Fatal("URL playback kept running")
	}
	for _, other := range []map[string]any{
		{"type": "sendMediaRemoteCommand", "value": "pbal"},
		{"type": "sendMediaRemoteCommand", "value": "pbpr", "modernMediaRemoteCommand": "1"},
		{"type": "notification", "value": "pbpr"},
	} {
		if handled, err := handleMediaSessionEvent(other, func(err error) { t.Fatal(err) }); handled || err != nil {
			t.Fatalf("unexpected terminal event %v", other)
		}
	}
}

func TestReceiverMediaRemoteSeekRanges(t *testing.T) {
	state := PlaybackState{Duration: 60, HasDuration: true}
	windows := []any{
		map[string]any{"start": 100.0, "duration": 20.0},
		map[string]any{"start": 130.0, "duration": 30.0},
	}
	for _, tc := range []struct {
		target float64
		ranges any
		want   float64
	}{
		{-3, nil, 0}, {75, nil, 60}, {70, windows, 100}, {115.25, windows, 115.25},
		{121, windows, 120}, {129, windows, 130}, {175, windows, 160},
	} {
		if got, err := boundedSeekPosition(tc.target, state, tc.ranges); err != nil || got != tc.want {
			t.Errorf("seek %v = %v, %v, want %v", tc.target, got, err, tc.want)
		}
	}
	for _, invalid := range []any{[]any{}, "invalid", []any{
		map[string]any{"start": 1.0, "duration": 0.0},
		map[string]any{"start": math.NaN(), "duration": 10.0},
		map[string]any{"start": math.MaxFloat64, "duration": math.MaxFloat64},
	}} {
		if _, err := boundedSeekPosition(10, state, invalid); err == nil {
			t.Errorf("accepted invalid ranges %v", invalid)
		}
	}
}

func TestReceiverMediaRemoteRate(t *testing.T) {
	params := map[string]any{}
	command := map[string]any{"modernMediaRemoteCommand": "19", "params": params, "value": "play"}
	for _, value := range []any{nil, "2", -1, 0, math.NaN(), math.Inf(1), 1e60, 1e-60} {
		params["kMRMediaRemoteOptionPlaybackRate"] = value
		if got := mediaRemoteControl(command); got.Action != 0 {
			t.Errorf("accepted invalid playback rate %v", value)
		}
	}
	params["kMRMediaRemoteOptionPlaybackRate"] = 0.75
	controls := make(chan PlaybackControl, 1)
	var remote playbackRemote
	remote.receive(command, controls, false)
	if len(controls) != 0 {
		t.Fatal("sent rate change to buffered audio")
	}
	remote.receive(command, controls, true)
	if len(controls) != 1 {
		t.Fatal("missing playback rate change")
	}
	if got := <-controls; got.Action != playbackSetRate || got.Rate != 0.75 {
		t.Fatalf("unexpected rate change %+v", got)
	}
}

func TestReceiverMediaRemoteScan(t *testing.T) {
	controls := make(chan PlaybackControl, 4)
	var remote playbackRemote
	modern := func(id string) {
		remote.receive(map[string]any{"modernMediaRemoteCommand": id}, controls, true)
	}
	legacy := func(value string) {
		remote.receive(map[string]any{"value": value}, controls, true)
	}
	check := func(want ...PlaybackAction) {
		t.Helper()
		if len(controls) != len(want) {
			t.Fatalf("queued %d actions, want %v", len(controls), want)
		}
		for _, action := range want {
			if got := (<-controls).Action; got != action {
				t.Fatalf("got %v, want %v", got, action)
			}
		}
	}
	modern("8")
	modern("10")
	modern("9") // Late release from the other direction.
	modern("11")
	modern("11")
	check(playbackFastForward, playbackRewind, playbackEndRewind)
	legacy("bffd")
	legacy("paus")
	legacy("plrs")
	check(playbackFastForward, playbackPause, playbackEndForward)
	legacy("plrs")
	check(playbackResume)
	for range 10 {
		legacy("brwd")
	}
	legacy("plrs")
	check(playbackRewind, playbackRewind, playbackRewind, playbackEndRewind)
}

func TestReceiverURLPlaybackMediaEvents(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	secret := []byte("0123456789abcdef0123456789abcdef")
	channel, err := newEventChannel(client, true, secret)
	if err != nil {
		t.Fatal(err)
	}
	receiver := newTestReceiverEventChannel(t, peer, secret)
	reader := bufio.NewReader(receiver)
	events := urlPlaybackEvents{sessionID: "session", itemID: "current", ready: make(chan struct{}), end: make(chan error, 1)}
	events.streamID.Store(21)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requestCtx, cancelRequests := context.WithCancel(ctx)
	defer cancelRequests()
	events.queue = &playbackQueue{done: requestCtx.Done(), cancel: cancelRequests}
	done := make(chan error, 1)
	go func() { done <- serveEventRequests(ctx, channel, events.receive) }()

	var seq uint64
	send := func(route string, body map[string]any, format int) {
		t.Helper()
		seq++
		data, err := plist.Marshal(body, format)
		if err != nil {
			t.Fatal(err)
		}
		mime := "application/x-apple-plist"
		if format == plist.XMLFormat {
			mime = "text/x-apple-plist+xml"
		}
		header := fmt.Sprintf("POST /event RTSP/1.0\r\nCSeq: %d\r\n%s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", seq, route, mime, len(data))
		if _, err := receiver.Write(append([]byte(header), data...)); err != nil {
			t.Fatal(err)
		}
		readEventTestResponse(t, reader, seq)
	}
	const route = "X-Apple-StreamID: 21"
	req := &playbackRequest{id: 3, kind: "seek", reply: make(chan map[string]any, 1)}
	events.queue.pending.Store(req)
	reply := map[string]any{"kind": "response", "type": "seek", "messageID": 3}
	send("X-Apple-StreamID: 22", reply, plist.BinaryFormat)
	send("X-Apple-Session-ID: other", reply, plist.XMLFormat)
	send(route, map[string]any{"kind": "response", "type": "seek", "messageID": 2}, plist.BinaryFormat)
	send(route, map[string]any{"kind": "response", "type": "playbackInfo", "messageID": 3}, plist.BinaryFormat)
	send(route, map[string]any{"kind": "response", "type": "seek", "messageID": 3, "uuid": "previous"}, plist.XMLFormat)
	if len(req.reply) != 0 {
		t.Fatal("unrelated response completed the pending seek")
	}
	send(route, reply, plist.XMLFormat)
	send(route, reply, plist.BinaryFormat)
	if len(req.reply) != 1 {
		t.Fatal("seek did not receive its completion")
	}
	events.queue.pending.Store(nil)
	end := map[string]any{"type": "itemPlayedToEnd", "uuid": "CURRENT"}
	send("X-Apple-StreamID: 22", end, plist.BinaryFormat)
	send("X-Apple-Session-ID: other", end, plist.XMLFormat)
	send(route, map[string]any{"type": "itemPlayedToEnd", "uuid": "previous"}, plist.BinaryFormat)
	send(route, map[string]any{"type": "playbackState", "state": "loading"}, plist.XMLFormat)
	select {
	case <-events.ready:
		t.Fatal("loading signaled playback start")
	case <-events.end:
		t.Fatal("unrelated event ended playback")
	default:
	}
	send(route, map[string]any{"type": "playbackState", "state": "playing", "uuid": "current"}, plist.XMLFormat)
	select {
	case <-events.ready:
	default:
		t.Fatal("missing playback start")
	}
	send(route, end, plist.BinaryFormat)
	select {
	case <-events.queue.done:
	default:
		t.Fatal("terminal event did not cancel queue requests")
	}
	select {
	case err := <-events.end:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("missing item completion")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestReceiverURLPlaybackTerminalEvents(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event map[string]any
		want  string
	}{
		{"foreign current item", map[string]any{"type": "notification", "name": "itemPlayedToEnd", "itemCurrent": map[string]any{"uuid": "other"}}, "ignore"},
		{"current item", map[string]any{"type": "notification", "name": "itemPlayedToEnd", "itemCurrent": map[string]any{"uuid": "active"}}, ""},
		{"legacy completion", map[string]any{"type": "playbackState", "state": "stopped", "reason": "ended"}, ""},
		{"failed startup", map[string]any{"type": "playbackState", "name": "stopped", "error": map[string]any{"code": -11800}}, "-11800"},
		{"failed completion", map[string]any{"type": "itemPlayedToEnd", "params": map[string]any{"error": map[string]any{"code": -1009}}}, "-1009"},
		{"individual response", map[string]any{"kind": "response", "type": "playbackState", "name": "stopped", "error": map[string]any{"code": -1}}, "ignore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := urlPlaybackEvents{itemID: "active", ready: make(chan struct{}), end: make(chan error, 1)}
			data, err := plist.Marshal(tc.event, plist.BinaryFormat)
			if err != nil {
				t.Fatal(err)
			}
			body, err := plist.Marshal(map[string]any{"params": map[string]any{"data": data}}, plist.BinaryFormat)
			if err != nil {
				t.Fatal(err)
			}
			if err := events.receive(eventRequest{method: "POST", path: "/command", body: body}, time.Now()); err != nil {
				t.Fatal(err)
			}
			select {
			case result := <-events.end:
				if tc.want == "ignore" || tc.want == "" && result != nil || tc.want != "" && (result == nil || !strings.Contains(result.Error(), tc.want)) {
					t.Fatalf("got %v, want %q", result, tc.want)
				}
			default:
				if tc.want != "ignore" {
					t.Fatal("missing terminal event")
				}
			}
		})
	}
}
