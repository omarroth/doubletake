package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"unicode"

	"doubletake/internal/airplay"

	"golang.org/x/term"
)

func runRemote(args []string) int {
	flags := flag.NewFlagSet("doubletake remote", flag.ContinueOnError)
	host := flags.String("target", "", "Apple TV IP address or hostname")
	port := flags.Int("port", 7000, "AirPlay port")
	companionPort := flags.Int("companion-port", 0, "Companion Link port (default: discover via mDNS)")
	deviceID := flags.String("device-id", "", "Expected receiver device ID")
	creds := flags.String("creds", airplay.DefaultCredentialsPath(), "Path to saved pairing credentials")
	backend := flags.String("cred-backend", "file", "Credential storage backend: file or keyring")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: doubletake remote -target HOST [flags] [COMMAND]")
		fmt.Fprintln(flags.Output(), "Commands: pair, play, pause, play-pause, stop, volume-up, volume-down")
		fmt.Fprintln(flags.Output(), "Tracks: next, previous, next-chapter, previous-chapter, shuffle, repeat")
		fmt.Fprintln(flags.Output(), "Playback: skip-forward SECONDS, skip-back SECONDS, seek SECONDS, rate MULTIPLIER")
		fmt.Fprintln(flags.Output(), "Navigation: up, down, left, right, select, back, home")
		fmt.Fprintln(flags.Output(), "Companion: pair-companion, wake, sleep, power-status, swipe DIRECTION, tap, type TEXT, apps, launch BUNDLE_ID_OR_URL")
		fmt.Fprintln(flags.Output(), "Leave COMMAND out to use the keyboard remote.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	action := airplay.RemoteAction(flags.Arg(0))
	companion, wantArgs := false, 1
	var command *airplay.RemoteCommand
	switch action {
	case "":
		wantArgs = 0
	case "pair":
	case "pair-companion", "wake", "sleep", "power-status", "tap", "apps":
		companion = true
	case "swipe", "type", "launch":
		companion, wantArgs = true, 2
	default:
		parsed, err := parseRemoteCommand(action, flags.Args()[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "doubletake remote: %v\n", err)
			return 2
		}
		command = &parsed
	}
	if *host == "" || *port < 1 || *port > 65535 || *companionPort < 0 || *companionPort > 65535 || (command == nil && flags.NArg() != wantArgs) {
		flags.Usage()
		return 2
	}
	if companion && *deviceID != "" {
		fmt.Fprintln(os.Stderr, "doubletake remote: -device-id applies to AirPlay commands; Companion uses the paired -target")
		return 2
	}
	arg := flags.Arg(1)
	if action == "swipe" && arg != "up" && arg != "down" && arg != "left" && arg != "right" {
		fmt.Fprintln(os.Stderr, "doubletake remote: swipe expects up, down, left, or right")
		return 2
	}
	if (action == "type" || action == "launch") && arg == "" {
		fmt.Fprintf(os.Stderr, "doubletake remote: %s requires an argument\n", action)
		return 2
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		switch action {
		case "":
			fmt.Fprintln(os.Stderr, "doubletake remote: specify a command when stdin is not a terminal")
			return 2
		case "pair", "pair-companion":
			fmt.Fprintln(os.Stderr, "doubletake remote: pairing requires a terminal to enter the PIN")
			return 2
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	hostName := strings.TrimPrefix(strings.TrimSuffix(*host, "]"), "[")
	target := airplay.RemoteTarget{
		Host: hostName, Port: *port,
		DeviceID: *deviceID, Password: os.Getenv("DOUBLETAKE_CODE"),
	}
	store, err := newCredentialStore(*backend, *creds)
	if err == nil {
		switch {
		case companion:
			err = controlCompanion(ctx, airplay.CompanionTarget{Host: hostName, Port: *companionPort}, store, action, arg)
		case action == "pair":
			err = airplay.PairAppleTVRemote(ctx, target, store, func() (string, error) { return readRemotePIN(ctx) })
			if err == nil {
				fmt.Println("Apple TV remote paired.")
			}
		default:
			err = controlAppleTV(ctx, target, store, command)
		}
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "doubletake remote: %v\n", err)
		return 1
	}
	return 0
}

func controlCompanion(ctx context.Context, target airplay.CompanionTarget, store *airplay.CredentialStore, action airplay.RemoteAction, arg string) error {
	if action == "pair-companion" {
		if err := airplay.PairAppleTVCompanion(ctx, target, store, func() (string, error) { return readRemotePIN(ctx) }); err != nil {
			return err
		}
		fmt.Println("Apple TV Companion Link paired.")
		return nil
	}
	remote, err := airplay.OpenAppleTVCompanion(ctx, target, store)
	if err != nil {
		return err
	}
	defer remote.Close()
	switch action {
	case "wake", "sleep":
		return remote.SetPower(ctx, action == "wake")
	case "power-status":
		state, err := remote.PowerState(ctx)
		if err == nil {
			fmt.Println(state)
		}
		return err
	case "swipe":
		return remote.Swipe(ctx, arg)
	case "tap":
		return remote.Tap(ctx)
	case "type":
		return remote.TypeText(ctx, arg)
	case "apps":
		apps, err := remote.Apps(ctx)
		if err != nil {
			return err
		}
		sanitize := func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}
		for _, app := range apps {
			fmt.Printf("%s\t%s\n", strings.Map(sanitize, app.BundleID), strings.Map(sanitize, app.Name))
		}
		return nil
	case "launch":
		return remote.Launch(ctx, arg)
	}
	return fmt.Errorf("unknown Companion command %q", action)
}

func readRemotePIN(ctx context.Context) (string, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	type result struct {
		pin string
		err error
	}
	results := make(chan result, 1)
	go func() {
		terminal := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{os.Stdin, os.Stderr}, "")
		pin, err := terminal.ReadPassword("Enter the PIN shown on the Apple TV: ")
		results <- result{pin, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-results:
		if errors.Is(result.err, io.EOF) {
			fmt.Fprint(os.Stderr, "\r\n")
			return "", context.Canceled
		}
		return strings.TrimSpace(result.pin), result.err
	}
}

func parseRemoteCommand(action airplay.RemoteAction, args []string) (airplay.RemoteCommand, error) {
	switch len(args) {
	case 0:
		return airplay.NewRemoteCommand(action)
	case 1:
		value, err := strconv.ParseFloat(args[0], 64)
		if err != nil {
			return airplay.RemoteCommand{}, fmt.Errorf("%s: invalid number %q", action, args[0])
		}
		return airplay.NewRemoteCommand(action, value)
	default:
		return airplay.RemoteCommand{}, fmt.Errorf("%s: too many arguments", action)
	}
}

func controlAppleTV(ctx context.Context, target airplay.RemoteTarget, store *airplay.CredentialStore, command *airplay.RemoteCommand) error {
	remote, err := airplay.OpenAppleTVRemote(ctx, target, store)
	if err != nil {
		return err
	}
	defer remote.Close()
	if command != nil {
		return remote.SendCommand(ctx, *command)
	}

	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, state)
	fmt.Fprint(os.Stderr, "Arrows move · Enter select · b back · h home · 9/0 volume · q quit\r\n")
	fmt.Fprint(os.Stderr, "Space/p play/pause · s stop · n/N next/previous · [/] skip back/forward 10s\r\n")

	input := make(chan byte)
	inputError := make(chan error, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		var data [32]byte
		for {
			n, err := os.Stdin.Read(data[:])
			for _, key := range data[:n] {
				select {
				case input <- key:
				case <-done:
					return
				}
			}
			if err != nil {
				inputError <- err
				return
			}
		}
	}()
	var keys remoteKeyboard
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-remote.Done():
			return remote.Err()
		case err := <-inputError:
			return err
		case key := <-input:
			action, quit := keys.read(key)
			if quit {
				return nil
			}
			if action == "" {
				continue
			}
			if action == airplay.RemoteSkipBack || action == airplay.RemoteSkipForward {
				err = remote.Send(ctx, action, 10)
			} else {
				err = remote.Send(ctx, action)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\r\n", action, err)
			}
		}
	}
}

type remoteKeyboard struct {
	escape byte
}

func (k *remoteKeyboard) read(key byte) (airplay.RemoteAction, bool) {
	if key == 3 { // Ctrl-C arrives as a byte in raw mode.
		return "", true
	}
	if key == 0x1b {
		k.escape = key
		return "", false
	}
	if k.escape == 0x1b && (key == '[' || key == 'O') {
		k.escape = key
		return "", false
	}
	if k.escape == '[' || k.escape == 'O' {
		if key >= 0x20 && key <= 0x3f {
			return "", false
		}
		k.escape = 0
		switch key {
		case 'A':
			return airplay.RemoteUp, false
		case 'B':
			return airplay.RemoteDown, false
		case 'C':
			return airplay.RemoteRight, false
		case 'D':
			return airplay.RemoteLeft, false
		}
		return "", false
	}
	k.escape = 0
	switch key {
	case 'q':
		return "", true
	case ' ', 'p':
		return airplay.RemotePlayPause, false
	case 's':
		return airplay.RemoteStop, false
	case 'n':
		return airplay.RemoteNext, false
	case 'N':
		return airplay.RemotePrevious, false
	case '[':
		return airplay.RemoteSkipBack, false
	case ']':
		return airplay.RemoteSkipForward, false
	case '9':
		return airplay.RemoteVolumeDown, false
	case '0':
		return airplay.RemoteVolumeUp, false
	case '\r', '\n':
		return airplay.RemoteSelect, false
	case 'b', 0x7f, 0x08:
		return airplay.RemoteBack, false
	case 'h':
		return airplay.RemoteHome, false
	}
	return "", false
}
