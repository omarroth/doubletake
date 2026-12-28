package airplay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"howett.net/plist"
)

func TestReceiverURLPlaybackReverse(t *testing.T) {
	for _, mode := range []string{"events", "refused", "closed"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			client := NewAirPlayClient("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
			client.info = &ReceiverInfo{Features: 1 << featureVideoV1}
			if err := client.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				const source = "https://example.invalid/movie.mp4"
				if mode == "events" {
					done <- client.PlayURLWithOptions(ctx, source, 0, 0, URLPlaybackOptions{
						Start: 12500 * time.Millisecond, Rate: 1.5,
					})
					return
				}
				done <- client.PlayURL(ctx, source, 0, 0)
			}()
			accept := func() net.Conn {
				t.Helper()
				deadline, _ := ctx.Deadline()
				listener.(*net.TCPListener).SetDeadline(deadline)
				conn, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				conn.SetDeadline(deadline)
				return conn
			}
			controlConn := accept()
			control := bufio.NewReader(controlConn)
			reverse := accept()
			reader := bufio.NewReader(reverse)
			req, err := http.ReadRequest(reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Body.Close()
			id := req.Header.Get("X-Apple-Session-ID")
			if req.Method != "POST" || req.URL.Path != "/reverse" || id == "" || req.Header.Get("X-Apple-Purpose") != "event" ||
				req.Header.Get("Connection") != "Upgrade" || req.Header.Get("Upgrade") != "PTTH/1.0" || req.Header.Get("User-Agent") != airPlayUserAgent {
				t.Fatalf("unexpected reverse request %+v", req)
			}
			if mode == "refused" {
				io.WriteString(reverse, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
			} else {
				io.WriteString(reverse, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: PTTH/1.0\r\n\r\n")
				if mode == "closed" {
					reverse.Close()
				}
			}
			reply := func(uri string, body []byte) {
				t.Helper()
				request, err := readReceiverRequest(control)
				if err != nil {
					t.Fatal(err)
				}
				if request.uri != uri || request.headers["x-apple-session-id"] != id {
					t.Fatalf("got %s session %s, want %s session %s", request.uri, request.headers["x-apple-session-id"], uri, id)
				}
				if uri == "/play" {
					var params map[string]any
					if _, err := plist.Unmarshal(request.body, &params); err != nil {
						t.Fatal(err)
					}
					if params["Start-Position"] != 0.0 || params["Start-Position-Seconds"] != nil {
						t.Fatalf("unexpected classic start position %v", params)
					}
				}
				_, err = fmt.Fprintf(controlConn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Length: %d\r\n\r\n%s", request.headers["cseq"], len(body), body)
				if err != nil {
					t.Fatal(err)
				}
			}
			reply("/play", nil)
			if mode == "events" {
				reply("/scrub?position=12.500000", nil)
				reply("/rate?value=1.500000", nil)
				for _, state := range []string{"playing", "stopped"} {
					body, err := plist.Marshal(map[string]any{"category": "video", "state": state}, plist.XMLFormat)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := fmt.Fprintf(reverse, "POST /event HTTP/1.1\r\nX-Apple-Session-ID: %s\r\nContent-Length: %d\r\n\r\n%s", id, len(body), body); err != nil {
						t.Fatal(err)
					}
					ack, err := http.ReadResponse(reader, nil)
					if err != nil {
						t.Fatal(err)
					}
					ack.Body.Close()
					if ack.StatusCode != 200 || ack.ContentLength != 0 {
						t.Fatalf("event response %v", ack)
					}
				}
			} else {
				reply("/rate?value=1.000000", nil)
				info, err := plist.Marshal(map[string]any{"duration": 10.0}, plist.BinaryFormat)
				if err != nil {
					t.Fatal(err)
				}
				reply("/playback-info", info)
				reply("/playback-info", nil)
			}
			reply("/stop", nil)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if mode == "events" {
				if _, err := reader.ReadByte(); err != io.EOF {
					t.Fatalf("reverse stream did not close: %v", err)
				}
			}
		})
	}
}
