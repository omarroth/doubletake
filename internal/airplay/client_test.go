package airplay

import (
	"bufio"
	"net"
	"testing"
	"time"
)

func TestParseHTTPHeaderReturnsHeaders(t *testing.T) {
	header := "RTSP/1.0 200 OK\r\nAudio-Latency: 11025\r\nContent-Length: 12\r\nServer: AirTunes/220.68\r\n\r\n"

	statusCode, contentLength, headers, err := parseHTTPHeader(header)
	if err != nil {
		t.Fatalf("parseHTTPHeader: %v", err)
	}
	if statusCode != 200 {
		t.Fatalf("statusCode = %d, want 200", statusCode)
	}
	if contentLength != 12 {
		t.Fatalf("contentLength = %d, want 12", contentLength)
	}
	if got := headers["audio-latency"]; got != "11025" {
		t.Fatalf("audio-latency header = %q, want 11025", got)
	}
	if got := headers["server"]; got != "AirTunes/220.68" {
		t.Fatalf("server header = %q, want AirTunes/220.68", got)
	}
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestSessionPeerHostUsesRTSPPeerAddress(t *testing.T) {
	nonTCPA, nonTCPB := net.Pipe()
	t.Cleanup(func() {
		_ = nonTCPA.Close()
		_ = nonTCPB.Close()
	})

	tests := []struct {
		name   string
		client *AirPlayClient
		want   string
	}{
		{name: "nil client", want: ""},
		{name: "no connection", client: &AirPlayClient{host: "receiver.local"}, want: "receiver.local"},
		{
			name:   "IPv4 peer",
			client: &AirPlayClient{host: "receiver.local", conn: remoteAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 7000}}},
			want:   "192.0.2.10",
		},
		{
			name:   "IPv6 peer",
			client: &AirPlayClient{host: "receiver.local", conn: remoteAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 7000}}},
			want:   "2001:db8::10",
		},
		{
			name:   "link-local peer keeps zone",
			client: &AirPlayClient{host: "receiver.local", conn: remoteAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 7000, Zone: "eth0"}}},
			want:   "fe80::1%eth0",
		},
		{
			name:   "IPv4 peer ignores invalid zone",
			client: &AirPlayClient{host: "receiver.local", conn: remoteAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 7000, Zone: "eth0"}}},
			want:   "192.0.2.10",
		},
		{
			name:   "empty TCP address",
			client: &AirPlayClient{host: "receiver.local", conn: remoteAddrConn{remote: &net.TCPAddr{Port: 7000}}},
			want:   "receiver.local",
		},
		{
			name:   "non-TCP connection",
			client: &AirPlayClient{host: "receiver.local", conn: nonTCPA},
			want:   "receiver.local",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.client.sessionPeerHost(); got != test.want {
				t.Fatalf("sessionPeerHost() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSessionPeerHostPreservesUDPFamilyAndZone(t *testing.T) {
	client := &AirPlayClient{
		host: "receiver.local",
		conn: remoteAddrConn{remote: &net.TCPAddr{
			IP: net.ParseIP("fe80::1"), Port: 7000, Zone: "eth0",
		}},
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(client.sessionPeerHost(), "6001"))
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	if addr.IP.To4() != nil || !addr.IP.Equal(net.ParseIP("fe80::1")) || addr.Zone != "eth0" || addr.Port != 6001 {
		t.Fatalf("resolved %v, want IPv6 fe80::1%%eth0 port 6001", addr)
	}
}

func TestRTSPSessionTimeout(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"abc", 2017 * time.Millisecond},
		{"abc;timeout=5;timeout=2", time.Second},
		{"abc;timeout=60", standardKeepAliveInterval},
		{" abc ;extra=value; Timeout = 3 ", 1500 * time.Millisecond},
		{"abc;timeout=1", 500 * time.Millisecond},
		{"abc;timeout=0", standardKeepAliveInterval},
		{"abc;timeout=invalid", standardKeepAliveInterval},
		{"abc;timeout=99999999999999999999", standardKeepAliveInterval},
	} {
		client := &AirPlayClient{}
		client.rtspSession.update(tc.header)
		id, interval := client.rtspSession.id, client.keepAliveInterval()
		if id != "abc" || interval != tc.want {
			t.Fatalf("%q yielded %q and %v, want abc and %v", tc.header, id, interval, tc.want)
		}
	}
}

func TestRTSPSessionKeepAliveLifecycle(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	client := &AirPlayClient{conn: conn}
	reader := bufio.NewReader(peer)
	for _, step := range []struct {
		method, session string
		status          int
		wantID          string
		interval        time.Duration
	}{
		{"SETUP", "one;timeout=1", 200, "one", 500 * time.Millisecond},
		{"SETUP", "", 200, "one", 500 * time.Millisecond},
		{"SETUP", "one", 200, "one", 500 * time.Millisecond},
		{"SETUP", "one;timeout=bad", 200, "one", 500 * time.Millisecond},
		{"SETUP", "two;timeout=3", 400, "one", 500 * time.Millisecond},
		{"SETUP", "one;timeout=2", 200, "one", time.Second},
		{"SETUP", "two", 200, "two", standardKeepAliveInterval},
		{"SETUP", "two;timeout=3", 200, "two", 1500 * time.Millisecond},
		{"TEARDOWN", "", 200, "", standardKeepAliveInterval},
	} {
		prior := client.rtspSession.id
		done := make(chan error, 1)
		go func() {
			_, _, err := client.rtspRequest(step.method, "rtsp://receiver/1", "", nil, nil)
			done <- err
		}()
		req, err := readRTSPTestRequest(reader)
		if err != nil {
			t.Fatal(err)
		}
		if req.headers["session"] != prior {
			t.Fatalf("expected session %q, got %q", prior, req.headers["session"])
		}
		headers := map[string]string{}
		if step.session != "" {
			headers["Session"] = step.session
		}
		if err := writeRTSPTestResponse(peer, step.status, headers, nil); err != nil {
			t.Fatal(err)
		}
		if err := <-done; (err == nil) != (step.status == 200) {
			t.Fatalf("response %d: %v", step.status, err)
		}
		if got := client.keepAliveInterval(); got != step.interval || client.rtspSession.id != step.wantID {
			t.Fatalf("%+v yielded session %q interval %v", step, client.rtspSession.id, got)
		}
	}
}
