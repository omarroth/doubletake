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
		fmt.Fprintln(flags.Output(), "Without a command: Space/p toggles playback, 9/0 change volume, q exits.")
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
	case "", "pair", airplay.RemotePlay, airplay.RemotePause, airplay.RemotePlayPause, airplay.RemoteVolumeUp, airplay.RemoteVolumeDown:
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
	fmt.Fprint(os.Stderr, "Space/p play/pause · 9 volume down · 0 volume up · q quit\r\n")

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
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-remote.Done():
			return remote.Err()
		case err := <-inputError:
			return err
		case key := <-input:
			switch key {
			case 'q', 3: // Ctrl-C is delivered as a byte in raw mode.
				return nil
			case ' ', 'p':
				action = airplay.RemotePlayPause
			case '9':
				action = airplay.RemoteVolumeDown
			case '0':
				action = airplay.RemoteVolumeUp
			default:
				continue
			}
			if err := remote.Send(ctx, action); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\r\n", action, err)
			}
		}
	}
}
