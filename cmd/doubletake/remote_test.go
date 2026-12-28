package main

import (
	"testing"

	"doubletake/internal/airplay"
)

func TestRemoteKeyboardNavigation(t *testing.T) {
	var keys remoteKeyboard
	for _, test := range []struct {
		input string
		want  airplay.RemoteAction
	}{
		{"\x1b[A", airplay.RemoteUp},
		{"\x1bOB", airplay.RemoteDown},
		{"\x1b[1;5C", airplay.RemoteRight},
		{"\x1b[D", airplay.RemoteLeft},
		{"\x1b[20~", ""}, // A function key's digits are not volume shortcuts.
		{"\r", airplay.RemoteSelect},
		{"b", airplay.RemoteBack},
		{"h", airplay.RemoteHome},
		{"s", airplay.RemoteStop},
		{"n", airplay.RemoteNext},
		{"N", airplay.RemotePrevious},
		{"[", airplay.RemoteSkipBack},
		{"]", airplay.RemoteSkipForward},
	} {
		var action airplay.RemoteAction
		for i, key := range []byte(test.input) {
			got, quit := keys.read(key)
			if quit || got != "" && i < len(test.input)-1 {
				t.Fatalf("unexpected action %q or quit=%t for %q", got, quit, test.input[:i+1])
			}
			action = got
		}
		if action != test.want {
			t.Errorf("input %q gave %q, want %q", test.input, action, test.want)
		}
	}
}

func TestRemotePlaybackCommands(t *testing.T) {
	for _, args := range [][]string{
		{"play"}, {"next-chapter"}, {"skip-forward", "10.5"}, {"skip-back", "5"},
		{"seek", "0"}, {"seek", "62.25"}, {"rate", "1.5"},
	} {
		if _, err := parseRemoteCommand(airplay.RemoteAction(args[0]), args[1:]); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"bad"}, {"up", "1"}, {"stop", "1"}, {"seek"}, {"seek", "1", "2"},
		{"seek", "-1"}, {"seek", "NaN"}, {"seek", "Inf"}, {"seek", "10s"},
		{"skip-forward", "0"}, {"skip-back", "-1"}, {"rate", "NaN"},
		{"rate", "0"}, {"rate", "1e-60"}, {"skip-forward", "1e60"},
	} {
		if _, err := parseRemoteCommand(airplay.RemoteAction(args[0]), args[1:]); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
