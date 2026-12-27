package airplay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Legacy HTTP receivers reverse a second connection for event delivery.
// Dial the established peer directly. Only the session UUID is shared with
// the control socket, never its credentials or the playback URL.
func openPlaybackReverse(ctx context.Context, peer, sessionID string) (io.ReadWriteCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+peer+"/reverse", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", airPlayUserAgent)
	req.Header.Set("X-Apple-Session-ID", sessionID)
	req.Header.Set("X-Apple-Purpose", "event")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "PTTH/1.0")

	// The optional upgrade must not hold up playback on polling-only devices.
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: time.Second}).DialContext,
		ResponseHeaderTimeout:  time.Second,
		MaxResponseHeaderBytes: eventHeaderSizeLimit,
	}
	defer transport.CloseIdleConnections()
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	stream, ok := response.Body.(io.ReadWriteCloser)
	if !ok || response.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(response.Header.Get("Upgrade"), "PTTH/1.0") {
		response.Body.Close()
		return nil, fmt.Errorf("unexpected /reverse response %s", response.Status)
	}
	return stream, nil
}

func (events *urlPlaybackEvents) serveReverse(stream io.ReadWriteCloser) {
	// A closed reverse connection leaves /playback-info polling in charge.
	reader := bufio.NewReader(stream)
	for {
		request, err := readEventRequest(reader, "HTTP/1.1")
		if err != nil {
			return
		}
		if request.method != "POST" || request.path != "/event" {
			return
		}
		// A terminal event can immediately close the session. Acknowledge
		// it before notifying the playback loop.
		if _, err := io.WriteString(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			return
		}
		if err := events.receive(request, time.Now()); err != nil {
			dbg("[PLAYBACK] reverse event ignored: %v", err)
		}
	}
}
