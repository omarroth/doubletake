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
