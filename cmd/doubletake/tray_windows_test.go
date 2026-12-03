//go:build cgo

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTrayTargetAddress(t *testing.T) {
	for _, tc := range []struct {
		input string
		host  string
		port  int
	}{
		{"receiver.local", "receiver.local", 0},
		{"receiver.local:7100", "receiver.local", 7100},
		{" 192.0.2.20 ", "192.0.2.20", 0},
		{"fe80::20%3", "fe80::20%3", 0},
		{"[fe80::20%3]:7000", "fe80::20%3", 7000},
		{"receiver.local:65536", "", 0},
		{"https://receiver.local", "", 0},
		{"", "", 0},
	} {
		host, port, err := parseTrayTarget(tc.input)
		if host != tc.host || port != tc.port || (err != nil) != (tc.host == "") {
			t.Errorf("parseTrayTarget(%q) = %q, %d, %v", tc.input, host, port, err)
		}
	}
}

func TestTrayDaemonOwnership(t *testing.T) {
	// Keep the control socket path short enough for Windows AF_UNIX.
	dir, err := os.MkdirTemp("", "dt-tray-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_CONFIG_HOME", dir)
	socket := filepath.Join(dir, "ctl.sock")
	client, stopOwned, err := trayDaemon(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if stopOwned != nil {
			stopOwned()
		}
	})
	if _, err := client.Status(); err != nil {
		t.Fatalf("status through tray-owned daemon: %v", err)
	}
	_, stopAttached, err := trayDaemon(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	stopAttached()
	if _, err := client.Status(); err != nil {
		t.Fatalf("closing an attached tray stopped the existing daemon: %v", err)
	}
	stopOwned()
	stopOwned = nil
	if _, err := client.Status(); err == nil {
		t.Fatal("closing the tray left its daemon running")
	}
}
