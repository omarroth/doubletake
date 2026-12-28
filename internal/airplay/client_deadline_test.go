package airplay

import (
	"bufio"
	"errors"
	"net"
	"testing"
	"time"
)

func TestTimedControlBlockedWrite(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	client := &AirPlayClient{conn: conn}
	done := make(chan error, 1)
	go func() {
		_, _, err := client.httpRequestWithHeadersTimeout("POST", "/feedback", "", nil, 50*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		var timeout net.Error
		if !hasIncompleteResponse(err) || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("blocked write = %v, want incomplete response with timeout", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("feedback write did not time out")
	}
}

type controlDeadlines struct {
	net.Conn
	writes, reads []time.Time
}

func (c *controlDeadlines) SetWriteDeadline(t time.Time) error {
	c.writes = append(c.writes, t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *controlDeadlines) SetReadDeadline(t time.Time) error {
	c.reads = append(c.reads, t)
	return c.Conn.SetReadDeadline(t)
}

func TestTimedControlSharesDeadlineOnRetry(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	traced := &controlDeadlines{Conn: conn}
	client := &AirPlayClient{conn: traced, authPassword: "test"}
	go func() {
		reader := bufio.NewReader(peer)
		for _, status := range []int{401, 200} {
			if _, err := readRTSPTestRequest(reader); err != nil {
				return
			}
			if err := writeRTSPTestResponse(peer, status, map[string]string{
				"WWW-Authenticate": `Digest realm="airplay", nonce="nonce"`,
			}, nil); err != nil {
				return
			}
		}
	}()
	if _, _, err := client.httpRequestWithHeadersTimeout("GET", "/info", "", nil, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(traced.writes) != 4 || len(traced.reads) != 4 {
		t.Fatalf("expected two writes and reads with cleanup, got %v and %v", traced.writes, traced.reads)
	}
	deadline := traced.writes[0]
	for _, times := range [][]time.Time{traced.writes, traced.reads} {
		if deadline.IsZero() || times[0] != deadline || !times[1].IsZero() || times[2] != deadline || !times[3].IsZero() {
			t.Fatalf("expected one deadline reset after each use, got %v", times)
		}
	}
}
