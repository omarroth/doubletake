package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"doubletake/internal/airplay"

	"golang.org/x/term"
)

func runRemote(args []string) int {
	flags := flag.NewFlagSet("doubletake remote", flag.ContinueOnError)
	host := flags.String("target", "", "Apple TV IP address or hostname")
	port := flags.Int("port", 7000, "AirPlay port")
	deviceID := flags.String("device-id", "", "Expected receiver device ID")
	creds := flags.String("creds", airplay.DefaultCredentialsPath(), "Path to saved pairing credentials")
	backend := flags.String("cred-backend", "file", "Credential storage backend: file or keyring")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: doubletake remote -target HOST [flags] [COMMAND]")
		fmt.Fprintln(flags.Output(), "Commands: pair, play, pause, play-pause, volume-up, volume-down")
		fmt.Fprintln(flags.Output(), "Navigation: up, down, left, right, select, back, home")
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
	switch action {
	case "", "pair", airplay.RemotePlay, airplay.RemotePause, airplay.RemotePlayPause, airplay.RemoteVolumeUp, airplay.RemoteVolumeDown,
		airplay.RemoteUp, airplay.RemoteDown, airplay.RemoteLeft, airplay.RemoteRight, airplay.RemoteSelect, airplay.RemoteBack, airplay.RemoteHome:
	default:
		fmt.Fprintf(os.Stderr, "doubletake remote: unknown command %q\n", action)
		return 2
	}
	if *host == "" || *port < 1 || *port > 65535 || flags.NArg() > 1 {
		flags.Usage()
		return 2
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		switch action {
		case "":
			fmt.Fprintln(os.Stderr, "doubletake remote: specify a command when stdin is not a terminal")
			return 2
		case "pair":
			fmt.Fprintln(os.Stderr, "doubletake remote: pairing requires a terminal to enter the PIN")
			return 2
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	target := airplay.RemoteTarget{
		Host: strings.TrimPrefix(strings.TrimSuffix(*host, "]"), "["), Port: *port,
		DeviceID: *deviceID, Password: os.Getenv("DOUBLETAKE_CODE"),
	}
	store, err := newCredentialStore(*backend, *creds)
	if err == nil {
		if action == "pair" {
			err = airplay.PairAppleTVRemote(ctx, target, store, func() (string, error) { return readRemotePIN(ctx) })
			if err == nil {
				fmt.Println("Apple TV remote paired.")
			}
		} else {
			err = controlAppleTV(ctx, target, store, action)
		}
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "doubletake remote: %v\n", err)
		return 1
	}
	return 0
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

func controlAppleTV(ctx context.Context, target airplay.RemoteTarget, store *airplay.CredentialStore, action airplay.RemoteAction) error {
	remote, err := airplay.OpenAppleTVRemote(ctx, target, store)
	if err != nil {
		return err
	}
	defer remote.Close()
	if action != "" {
		return remote.Send(ctx, action)
	}

	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, state)
	fmt.Fprint(os.Stderr, "Arrows move · Enter select · b back · h home · Space/p play/pause · 9/0 volume · q quit\r\n")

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
			if err := remote.Send(ctx, action); err != nil {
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
