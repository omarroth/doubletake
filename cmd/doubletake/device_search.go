package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"doubletake/internal/airplay"
)

const deviceSearchRetryInterval = time.Second

func canUseDynamicDeviceSearch() bool {
	stdin, stdinErr := os.Stdin.Stat()
	stdout, stdoutErr := os.Stdout.Stat()
	return stdinErr == nil && stdoutErr == nil &&
		stdin.Mode()&os.ModeCharDevice != 0 && stdout.Mode()&os.ModeCharDevice != 0
}

// selectDeviceDynamically keeps normal cooked-terminal input and only uses a
// carriage return to animate one status line. That makes Ctrl+C remain a normal
// signal and avoids tying discovery to Unix terminal-control APIs.
func selectDeviceDynamically(ctx context.Context) (*airplay.AirPlayDevice, error) {
	searchCtx, cancelSearch := context.WithCancel(ctx)
	defer cancelSearch()

	updates := make(chan airplay.AirPlayDevice, 16)
	browseErrors := make(chan error, 1)
	go browseAirPlayContinuously(searchCtx, updates, browseErrors, airplay.BrowseAirPlayDevices)

	selections := make(chan deviceSearchSelection, 1)
	input := promptInput
	readDeviceSearchSelection(input, selections)

	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	var devices []airplay.AirPlayDevice
	var lastDiscoveryWarning string
	status := newDeviceSearchStatus(os.Stdout)
	defer status.finish()
	fmt.Fprintln(os.Stdout, "available devices:")
	status.draw(0, len(devices))
	frame := 0

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case device := <-updates:
			count := len(devices)
			var index int
			devices, index = airplay.UpdateDiscoveredDevices(devices, device)
			lastDiscoveryWarning = ""
			if len(devices) > count {
				status.clear()
				printDiscoveredDevice(os.Stdout, index, devices[index])
				status.draw(frame, len(devices))
			}
		case err := <-browseErrors:
			warning := safeTerminalText(err.Error())
			if warning == lastDiscoveryWarning {
				continue
			}
			lastDiscoveryWarning = warning
			status.clear()
			fmt.Fprintf(os.Stdout, "discovery warning: %s; retrying\n", warning)
			status.draw(frame, len(devices))
		case selection := <-selections:
			if errors.Is(selection.err, io.EOF) {
				return nil, context.Canceled
			}
			if selection.err != nil {
				return nil, fmt.Errorf("read device selection: %w", selection.err)
			}
			if len(devices) == 0 {
				status.clear()
				fmt.Fprintln(os.Stdout, "no receivers are available yet; continuing to search")
				status.draw(frame, 0)
				readDeviceSearchSelection(input, selections)
				continue
			}
			index, err := deviceSelectionIndex(selection.input, len(devices))
			if err != nil {
				status.clear()
				fmt.Fprintf(os.Stdout, "%v; continuing to search\n", err)
				status.draw(frame, len(devices))
				readDeviceSearchSelection(input, selections)
				continue
			}

			cancelSearch()
			status.clear()
			fmt.Fprintln(os.Stdout)
			selected := devices[index]
			return &selected, nil
		case <-ticker.C:
			frame++
			status.draw(frame, len(devices))
		}
	}
}

type airPlayBrowser func(context.Context, func(airplay.AirPlayDevice)) error

func browseAirPlayContinuously(ctx context.Context, updates chan<- airplay.AirPlayDevice, browseErrors chan<- error, browse airPlayBrowser) {
	for {
		err := browse(ctx, func(device airplay.AirPlayDevice) {
			select {
			case updates <- device:
			case <-ctx.Done():
			}
		})
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("mDNS browse stopped unexpectedly")
		}
		select {
		case browseErrors <- err:
		default:
		}

		timer := time.NewTimer(deviceSearchRetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

type deviceSearchSelection struct {
	input string
	err   error
}

// Share one reader across prompts so a piped receiver choice cannot consume
// a following line meant for a password or PIN.
var promptInput = bufio.NewReader(os.Stdin)

func readSelectionLine(input *bufio.Reader) (string, error) {
	line, err := input.ReadString('\n')
	if errors.Is(err, io.EOF) && strings.TrimSpace(line) != "" {
		err = nil // A final selection without a trailing newline.
	}
	return strings.TrimRight(line, "\r\n"), err
}

func readDeviceSearchSelection(input *bufio.Reader, result chan<- deviceSearchSelection) {
	go func() {
		line, err := readSelectionLine(input)
		result <- deviceSearchSelection{input: line, err: err}
	}()
}

type deviceSearchStatus struct {
	out       io.Writer
	lastWidth int
}

func newDeviceSearchStatus(out io.Writer) *deviceSearchStatus {
	return &deviceSearchStatus{out: out}
}

func (s *deviceSearchStatus) draw(frame, deviceCount int) {
	frames := [...]byte{'|', '/', '-', '\\'}
	var line string
	if deviceCount == 0 {
		line = fmt.Sprintf("searching for AirPlay receivers... %c", frames[frame%len(frames)])
	} else {
		line = fmt.Sprintf("searching, select receiver [1]... %c", frames[frame%len(frames)])
	}
	padding := s.lastWidth - len(line)
	if padding < 0 {
		padding = 0
	}
	fmt.Fprintf(s.out, "\r%s%s", line, strings.Repeat(" ", padding))
	s.lastWidth = len(line)
}

func (s *deviceSearchStatus) clear() {
	if s.lastWidth == 0 {
		return
	}
	fmt.Fprintf(s.out, "\r%s\r", strings.Repeat(" ", s.lastWidth))
	s.lastWidth = 0
}

func (s *deviceSearchStatus) finish() {
	if s.lastWidth == 0 {
		return
	}
	s.clear()
	fmt.Fprintln(s.out)
}

func printDiscoveredDevice(out io.Writer, index int, device airplay.AirPlayDevice) {
	name := safeTerminalText(device.Name)
	if name == "" {
		name = safeTerminalText(device.IP)
	}
	model := safeTerminalText(device.Model)
	if model == "" {
		fmt.Fprintf(out, "  [%d] %s - %s\n", index+1, name, safeTerminalText(device.IP))
		return
	}
	fmt.Fprintf(out, "  [%d] %s (%s) - %s\n", index+1, name, model, safeTerminalText(device.IP))
}

func safeTerminalText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, value)
}
