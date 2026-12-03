package main

/*
#cgo LDFLAGS: -lshell32 -luser32 -lgdi32
#include "tray_windows.h"
*/
import "C"

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"doubletake/internal/daemon"
	"doubletake/internal/daemon/daemonclient"

	"golang.org/x/sys/windows"
)

const supportsTray = true

func runTray(args []string) int {
	flags := flag.NewFlagSet("doubletake tray", flag.ContinueOnError)
	socketPath := flags.String("socket", daemon.DefaultSocketPath(), "Path to the daemon control socket")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	if err := showTray(*socketPath); err != nil {
		fmt.Fprintf(os.Stderr, "doubletake tray: %v\n", err)
		return 1
	}
	return 0
}

func showTray(socketPath string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var lockError C.DWORD
	lock := C.dt_tray_lock(&lockError)
	if lock == nil {
		if lockError == C.ERROR_ALREADY_EXISTS {
			return fmt.Errorf("the notification-area widget is already running")
		}
		return windows.Errno(lockError)
	}
	defer C.CloseHandle(lock)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	client, stopDaemon, err := trayDaemon(ctx, socketPath)
	if err != nil {
		return err
	}
	defer stopDaemon()

	runningTray = &trayWidget{ctx: ctx, client: client, updates: make(chan traySnapshot, 1)}
	defer func() { runningTray = nil }()
	if result := C.dt_tray_run(); result != C.ERROR_SUCCESS {
		return fmt.Errorf("open the notification-area widget: %w", windows.Errno(result))
	}
	return nil
}

func trayDaemon(parent context.Context, socketPath string) (*daemonclient.Client, func(), error) {
	client := daemonclient.New(socketPath)
	if _, err := client.Status(); err == nil {
		return client, func() {}, nil
	}

	server, err := daemon.New(daemon.Config{SocketPath: socketPath, ShowCursor: true})
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- server.RunWithReady(ctx, func() { close(ready) }) }()
	select {
	case <-ready:
		return client, func() {
			server.Shutdown()
			cancel()
			<-done
		}, nil
	case err := <-done:
		cancel()
		// Another process may have won the daemon lock during startup.
		if _, probeErr := client.Status(); probeErr == nil {
			return client, func() {}, nil
		}
		if err == nil {
			err = errors.New("daemon stopped during startup")
		}
		return nil, nil, err
	case <-parent.Done():
		// Wait for startup to resolve before deciding whether we own a daemon.
		select {
		case <-ready:
			server.Shutdown()
			cancel()
			<-done
		case <-done:
			cancel()
		}
		return nil, nil, parent.Err()
	}
}

type traySnapshot struct {
	status    *daemon.Response
	devices   []daemon.DeviceInfo
	loadErr   error
	actionErr error
}

// The Windows message loop owns the widget state. Socket work completes on a
// worker and posts the resulting snapshot back to that thread.
type trayWidget struct {
	ctx     context.Context
	client  *daemonclient.Client
	updates chan traySnapshot
	state   traySnapshot
	busy    bool
	showing bool
	pending []trayAction
}

var runningTray *trayWidget

//export dtTrayEvent
func dtTrayEvent(window C.HWND, event, x, y C.int) {
	tray := runningTray
	switch event {
	case C.DT_TRAY_READY:
		go func() {
			<-tray.ctx.Done()
			C.dt_tray_close(window)
		}()
		tray.refresh(window, nil)
	case C.DT_TRAY_REFRESH:
		tray.refresh(window, nil)
	case C.DT_TRAY_UPDATED:
		select {
		case tray.state = <-tray.updates:
		default:
			return
		}
		tray.busy = false
		C.dt_tray_tip(window, trayText(tray.statusText()))
		if len(tray.pending) > 0 {
			next := tray.pending[0]
			tray.pending[0] = nil
			tray.pending = tray.pending[1:]
			tray.refresh(window, next)
		}
		if tray.state.actionErr != nil {
			C.MessageBoxW(window, trayText(tray.state.actionErr.Error()), trayText("doubletake"), C.MB_ICONERROR)
		}
	case C.DT_TRAY_MENU:
		if !tray.showing {
			tray.showing = true
			tray.showMenu(window, x, y)
			tray.showing = false
		}
	}
}

type trayAction func() (*daemon.Response, error)

func (tray *trayWidget) refresh(window C.HWND, action trayAction) {
	if tray.busy {
		if action != nil {
			tray.pending = append(tray.pending, action)
		}
		return
	}
	tray.busy = true
	go func() {
		var snapshot traySnapshot
		if action != nil {
			response, err := action()
			if err == nil && !response.OK {
				err = fmt.Errorf("%s", response.Error)
			}
			snapshot.actionErr = err
		}
		snapshot.status, snapshot.loadErr = tray.client.Status()
		if snapshot.loadErr == nil {
			devices, err := tray.client.Devices()
			snapshot.loadErr = err
			if err == nil {
				snapshot.devices = devices.Devices
			}
		}
		select {
		case tray.updates <- snapshot:
			C.dt_tray_updated(window)
		case <-tray.ctx.Done():
		}
	}()
}

func (tray *trayWidget) statusText() string {
	if tray.state.loadErr != nil {
		return "doubletake · daemon unavailable"
	}
	if tray.state.status == nil {
		return "doubletake · looking for receivers"
	}
	switch tray.state.status.State {
	case daemon.StatePINRequired:
		return "doubletake · receiver needs a pairing credential"
	case daemon.StateConnecting:
		return "doubletake · connecting"
	case daemon.StateStreaming:
		return "doubletake · sharing"
	default:
		return "doubletake · ready"
	}
}

func (tray *trayWidget) showMenu(window C.HWND, x, y C.int) {
	menu := C.CreatePopupMenu()
	if menu == nil {
		return
	}
	defer C.DestroyMenu(menu)

	var actions []func()
	add := func(label string, style C.UINT, action func()) {
		actions = append(actions, action)
		label = strings.ReplaceAll(label, "&", "&&")
		C.AppendMenuW(menu, C.MF_STRING|style, C.UINT_PTR(len(actions)), trayText(label))
	}
	addAction := func(label string, action trayAction) {
		style := C.UINT(0)
		if len(tray.pending) > 0 {
			style = C.MF_GRAYED
		}
		add(label, style, func() { tray.refresh(window, action) })
	}
	separator := func() { C.AppendMenuW(menu, C.MF_SEPARATOR, 0, nil) }

	add(tray.statusText(), C.MF_GRAYED, nil)
	separator()
	active := make(map[string]bool)
	if status := tray.state.status; status != nil {
		for _, stream := range status.Streams {
			active[stream.DeviceIP] = true
			name := stream.Device
			if name == "" {
				name = stream.DeviceIP
			}
			if stream.State == daemon.StatePINRequired {
				field := "PIN"
				if stream.CredentialKind == daemon.CredentialKindPassword {
					field = "password"
				}
				add("Enter "+field+" for "+name, 0, func() {
					pairing := trayPrompt(window, "Connect to "+name, "Enter the receiver's "+field+".", true)
					if pairing != "" {
						tray.refresh(window, func() (*daemon.Response, error) {
							return tray.client.Connect(stream.DeviceIP, 0, pairing)
						})
					}
				})
			}
			label := "Disconnect from "
			if stream.State != daemon.StateStreaming {
				label = "Cancel connection to "
			}
			addAction(label+name, func() (*daemon.Response, error) {
				return tray.client.DisconnectTarget(stream.DeviceIP)
			})
		}
		if status.Error != "" {
			add(status.Error, C.MF_GRAYED, nil)
		}
	}
	for _, device := range tray.state.devices {
		if !active[device.IP] {
			name := device.Name
			if name == "" {
				name = device.IP
			}
			addAction("Connect to "+name, func() (*daemon.Response, error) {
				return tray.client.ConnectDevice(device)
			})
		}
	}
	if len(active) == 0 && len(tray.state.devices) == 0 && tray.state.loadErr == nil {
		add("No receivers discovered", C.MF_GRAYED, nil)
	}
	separator()
	add("Connect by address…", 0, func() {
		address := trayPrompt(window, "Connect by address", "Enter a receiver hostname or IP address. An optional port can follow the address.", false)
		if address == "" {
			return
		}
		host, port, err := parseTrayTarget(address)
		if err != nil {
			C.MessageBoxW(window, trayText(err.Error()), trayText("doubletake"), C.MB_ICONERROR)
			return
		}
		tray.refresh(window, func() (*daemon.Response, error) {
			return tray.client.Connect(host, port, "")
		})
	})
	addAction("Refresh receivers", tray.client.Discover)
	separator()
	add("Quit doubletake tray", 0, func() { C.dt_tray_close(window) })

	command := int(C.dt_tray_show_menu(window, menu, x, y))
	if command > 0 && command <= len(actions) && actions[command-1] != nil {
		actions[command-1]()
	}
}

func trayText(s string) *C.WCHAR {
	text, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", "\ufffd"))
	return (*C.WCHAR)(unsafe.Pointer(text))
}

func trayPrompt(window C.HWND, title, prompt string, secret bool) string {
	var text [1024]uint16
	defer clear(text[:])
	var password C.BOOL
	if secret {
		password = 1
	}
	result := C.dt_tray_ask(window, trayText(title), trayText(prompt), password, (*C.WCHAR)(unsafe.Pointer(&text[0])), C.int(len(text)))
	if result == -1 {
		C.MessageBoxW(window, trayText("The input dialog could not be opened."), trayText("doubletake"), C.MB_ICONERROR)
	}
	if result != C.IDOK {
		return ""
	}
	return windows.UTF16ToString(text[:])
}

func parseTrayTarget(s string) (string, int, error) {
	host := strings.TrimSpace(s)
	port := 0
	if parsed, value, err := net.SplitHostPort(host); err == nil {
		host = parsed
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("enter a port from 1 to 65535")
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, port, nil
	}
	if host == "" || strings.ContainsAny(host, " /\\:@[]\r\n\t") {
		return "", 0, fmt.Errorf("enter a hostname, an IP address, or a host and port")
	}
	return host, port, nil
}
