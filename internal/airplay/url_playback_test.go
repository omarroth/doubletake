package airplay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

func TestReceiverURLPlayback(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		v2         bool
	}{
		{"Video V2 HLS", "/video.m3u8?token=a%2Bb", true},
		{"legacy endpoint over HAP", "/video.mp4", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			go func() {
				conn, err := server.listener.Accept()
				if err == nil {
					defer conn.Close()
					err = serveURLPlaybackFixture(ctx, server, conn, event, tc.v2, media.URL+tc.file)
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
			if err := client.PlayURL(ctx, media.URL+tc.file, 0, 0); err != nil {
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

func serveURLPlaybackFixture(ctx context.Context, server *ReceiverServer, conn net.Conn, eventListener net.Listener, v2 bool, source string) error {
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
	stage, commandIndex, polls := 0, 0, 0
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

		response := receiverOK(nil, "")
		switch {
		case req.method == "SETUP" && stage == 0:
			var root map[string]any
			if _, err := plist.Unmarshal(req.body, &root); err != nil {
				return err
			}
			if root["timingProtocol"] != "NTP" || plistInt(root["timingPort"]) == 0 || root["streams"] != nil {
				return fmt.Errorf("invalid URL playback root SETUP %v", root)
			}
			response.body, err = plist.Marshal(map[string]any{"eventPort": eventListener.Addr().(*net.TCPAddr).Port}, plist.BinaryFormat)
			response.headers = map[string]string{"Session": "url-playback-test"}
			stage++
		case req.method == "RECORD" && stage == 1:
			if req.headers["session"] != "url-playback-test" {
				return errors.New("RECORD omitted the URL playback session")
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
			if command["type"] != commands[commandIndex] {
				return fmt.Errorf("command #%d = %v, want %s", commandIndex, command, commands[commandIndex])
			}
			switch commandIndex {
			case 0:
				item, _ := command["item"].(map[string]any)
				itemID, _ = item["uuid"].(string)
				if itemID == "" || item["mediaType"] != "streaming" || item["Content-Location"] != source {
					return fmt.Errorf("invalid HLS queue item %v", item)
				}
			case 1:
				if command["property"] != "actionAtItemEnd" || plistInt(command["value"]) != 1 {
					return fmt.Errorf("invalid playback end policy %v", command)
				}
			case 2:
				if rate, _ := plistNumericValue(command["rate"]); rate != 1 {
					return fmt.Errorf("invalid playback rate %v", command)
				}
				if err := fetchURLPlaybackFixture(ctx, source); err != nil {
					return err
				}
				if err := sendURLPlaybackFixtureEnd(event, itemID); err != nil {
					return err
				}
			}
			commandIndex++
		case req.method == "POST" && req.uri == "/play" && !v2 && stage == 2:
			var play map[string]any
			if _, err := plist.Unmarshal(req.body, &play); err != nil {
				return err
			}
			if play["Content-Location"] != source || play["Start-Position-Seconds"] == nil || req.headers["x-apple-session-id"] == "" {
				return fmt.Errorf("invalid legacy /play request %v", play)
			}
			stage++
		case req.method == "POST" && req.uri == "/rate?value=1.000000" && !v2 && stage == 3:
			if err := fetchURLPlaybackFixture(ctx, source); err != nil {
				return err
			}
			stage++
		case req.method == "POST" && req.uri == "/feedback":
		case req.method == "GET" && req.uri == "/playback-info" && !v2 && stage == 4:
			info := map[string]any{}
			if polls == 0 {
				info["duration"] = 10.0
			}
			polls++
			response.body, err = plist.Marshal(info, plist.BinaryFormat)
		case req.method == "TEARDOWN":
			if (v2 && commandIndex != len(commands)) || (!v2 && polls < 2) {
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

func sendURLPlaybackFixtureEnd(event *receiverHAPStream, itemID string) error {
	command := map[string]any{"type": "notification", "name": "itemPlayedToEnd", "item": map[string]any{"uuid": itemID}}
	inner, err := plist.Marshal(command, plist.BinaryFormat)
	if err != nil {
		return err
	}
	body, err := plist.Marshal(map[string]any{"params": map[string]any{"data": inner}}, plist.BinaryFormat)
	if err != nil {
		return err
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
