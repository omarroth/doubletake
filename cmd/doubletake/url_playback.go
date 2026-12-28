package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"doubletake/internal/airplay"

	"golang.org/x/term"
)

func playReceiverURL(ctx context.Context, client *airplay.AirPlayClient, source string, portMin, portMax int, opts airplay.URLPlaybackOptions) error {
	return withTerminalPlaybackControls(ctx, true, func(ctx context.Context, controls <-chan airplay.PlaybackControl) error {
		opts.Controls = controls
		return client.PlayURLWithOptions(ctx, source, portMin, portMax, opts)
	})
}

func withTerminalPlaybackControls(ctx context.Context, seek bool, play func(context.Context, <-chan airplay.PlaybackControl) error) error {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return play(ctx, nil)
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return play(ctx, nil)
	}
	defer term.Restore(fd, state)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	controls := make(chan airplay.PlaybackControl)
	fmt.Fprint(os.Stderr, "Space/p play/pause · ")
	if seek {
		fmt.Fprint(os.Stderr, "Left/Right seek 10s · ")
	}
	fmt.Fprint(os.Stderr, "i status · q stop\r\n")
	go readPlaybackControls(ctx, seek, controls)
	return play(ctx, controls)
}

func readPlaybackControls(ctx context.Context, seek bool, controls chan<- airplay.PlaybackControl) {
	defer close(controls)
	var keys remoteKeyboard
	var data [32]byte
	for {
		n, err := os.Stdin.Read(data[:])
		for _, key := range data[:n] {
			status := keys.escape == 0 && key == 'i'
			action, quit := keys.read(key)
			control := airplay.PlaybackControl{Report: reportPlaybackState}
			switch {
			case quit:
				control.Action = airplay.PlaybackStop
			case status:
				control.Action = airplay.PlaybackStatus
				control.Report = func(state airplay.PlaybackState, err error) {
					if err == nil && !state.HasPosition && !state.HasDuration && !state.HasRate {
						fmt.Fprint(os.Stderr, "Receiver has not reported playback status\r\n")
						return
					}
					reportPlaybackState(state, err)
				}
			case action == airplay.RemotePlayPause:
				control.Action = airplay.PlaybackToggle
			case seek && action == airplay.RemoteLeft:
				control.Action, control.SeekBy = airplay.PlaybackSeek, -10*time.Second
			case seek && action == airplay.RemoteRight:
				control.Action, control.SeekBy = airplay.PlaybackSeek, 10*time.Second
			default:
				continue
			}
			select {
			case <-ctx.Done():
				return
			case controls <- control:
			}
			if quit {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func reportPlaybackState(state airplay.PlaybackState, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "Playback control failed (%v)\r\n", err)
		return
	}
	if state.HasPosition {
		fmt.Fprintf(os.Stderr, "%.1fs", state.Position)
		if state.HasDuration {
			fmt.Fprintf(os.Stderr, " / %.1fs", state.Duration)
		}
	} else if state.HasDuration {
		fmt.Fprintf(os.Stderr, "%.1fs total", state.Duration)
	}
	if state.HasRate {
		if state.HasPosition || state.HasDuration {
			fmt.Fprint(os.Stderr, " · ")
		}
		if state.Rate == 0 {
			fmt.Fprint(os.Stderr, "paused")
		} else {
			fmt.Fprintf(os.Stderr, "playing at %gx", state.Rate)
		}
	}
	if state.HasPosition || state.HasDuration || state.HasRate {
		fmt.Fprint(os.Stderr, "\r\n")
	}
}
