package airplay

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestWaylandPortalSelectsRequestedSource(t *testing.T) {
	for _, tc := range []struct {
		name       string
		virtual    bool
		advertised uint32
		requested  uint32
		returned   uint32
		cursor     uint32
		dimensions [2]int
		wantError  string
	}{
		{"window selected in picker", false, 7, 3, 2, portalCursorEmbedded, [2]int{}, ""},
		{"monitor selected in picker", false, 7, 3, 1, portalCursorEmbedded, [2]int{640, 480}, ""},
		{"monitor-only backend", false, 1, 1, 1, portalCursorEmbedded, [2]int{}, ""},
		{"legacy monitor backend", false, 0, 1, 1, portalCursorEmbedded, [2]int{}, ""},
		{"virtual", true, 7, 4, 4, portalCursorEmbedded, [2]int{640, 480}, ""},
		{"hidden cursor only", false, 3, 3, 2, 0, [2]int{640, 480}, ""},
		{"unsupported virtual display", true, 1, 0, 0, portalCursorEmbedded, [2]int{}, "does not support virtual display"},
		{"virtual source mismatch", true, 7, 4, 1, portalCursorEmbedded, [2]int{}, "returned source type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, client := startPrivatePortalBus(t)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			// The D-Bus handler runs on another goroutine. Pass it the
			// descriptor value so it never calls Fd during test teardown.
			remoteFD := dbus.UnixFD(reader.Fd())
			if _, err := writer.WriteString("pipewire remote"); err != nil {
				_ = writer.Close()
				t.Fatal(err)
			}
			_ = writer.Close()

			var created, opened atomic.Bool
			selected := make(chan map[string]dbus.Variant, 1)
			closed := &portalCloseRecorder{}
			emit := func(options map[string]dbus.Variant, result map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
				token, _ := options["handle_token"].Value().(string)
				path, err := portalPathForToken(client, portalRequestPathPrefix, token)
				if err != nil {
					return "", dbus.MakeFailedError(err)
				}
				if err := service.Emit(path, portalRequestInterface+".Response", uint32(0), result); err != nil {
					return "", dbus.MakeFailedError(err)
				}
				return path, nil
			}
			properties := map[string]interface{}{"Get": func(_ string, property string) (dbus.Variant, *dbus.Error) {
				switch property {
				case "AvailableSourceTypes":
					if tc.advertised == 0 {
						return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("property unavailable"))
					}
					return dbus.MakeVariant(tc.advertised), nil
				case "version":
					return dbus.MakeVariant(uint32(4)), nil
				case "AvailableCursorModes":
					return dbus.MakeVariant(portalCursorHidden | tc.cursor), nil
				default:
					return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("unexpected property %s", property))
				}
			}}
			methods := map[string]interface{}{
				"CreateSession": func(options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
					created.Store(true)
					token, _ := options["session_handle_token"].Value().(string)
					session, err := portalPathForToken(client, portalSessionPathPrefix, token)
					if err != nil {
						return "", dbus.MakeFailedError(err)
					}
					if err := service.Export(closed, session, portalSessionInterface); err != nil {
						return "", dbus.MakeFailedError(err)
					}
					return emit(options, map[string]dbus.Variant{"session_handle": dbus.MakeVariant(string(session))})
				},
				"SelectSources": func(_ dbus.ObjectPath, options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
					selected <- options
					return emit(options, map[string]dbus.Variant{})
				},
				"Start": func(_ dbus.ObjectPath, _ string, options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
					type stream struct {
						ID         uint32
						Properties map[string]dbus.Variant
					}
					properties := map[string]dbus.Variant{"source_type": dbus.MakeVariant(tc.returned)}
					if tc.dimensions != [2]int{} {
						properties["size"] = dbus.MakeVariant(struct{ Width, Height int32 }{int32(tc.dimensions[0]), int32(tc.dimensions[1])})
					}
					return emit(options, map[string]dbus.Variant{
						"streams":       dbus.MakeVariant([]stream{{77, properties}}),
						"restore_token": dbus.MakeVariant("new-token"),
					})
				},
				"OpenPipeWireRemote": func(_ dbus.ObjectPath, _ map[string]dbus.Variant) (dbus.UnixFD, *dbus.Error) {
					opened.Store(true)
					return remoteFD, nil
				},
			}
			if err := service.ExportMethodTable(properties, portalObjectPath, "org.freedesktop.DBus.Properties"); err != nil {
				t.Fatal(err)
			}
			if err := service.ExportMethodTable(methods, portalObjectPath, portalScreenCastInterface); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var dims [2]int
			var info SourceInfo
			id, pipe, session, token, err := requestScreencastOnBus(ctx, client, tc.virtual, "saved-token", true, &dims, func(source SourceInfo) { info = source })
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || opened.Load() || info.Type != 0 {
					t.Fatalf("capture validation returned %v, opened pipe=%t, source=%+v", err, opened.Load(), info)
				}
				if tc.requested == 0 && created.Load() {
					t.Fatal("unsupported request opened a portal session")
				}
				if tc.requested != 0 && closed.calls.Load() != 1 {
					t.Fatal("source mismatch left the portal session open")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			defer session.Close()
			options := <-selected
			if options["types"].Value() != tc.requested || options["multiple"].Value() != false {
				t.Fatalf("unexpected source options %+v", options)
			}
			if cursor, ok := options["cursor_mode"]; ok != (tc.cursor != 0) || (ok && cursor.Value() != tc.cursor) {
				t.Fatalf("unexpected cursor option %v, want %d (zero means omitted)", cursor, tc.cursor)
			}
			if tc.virtual {
				if options["persist_mode"].Value() != nil || options["restore_token"].Value() != nil || token != "" {
					t.Fatal("virtual session used desktop persistence")
				}
			} else if options["persist_mode"].Value() != uint32(2) || options["restore_token"].Value() != "saved-token" || token != "new-token" {
				t.Fatal("desktop session did not preserve the portal selection")
			}
			if id != 77 || info.Type != tc.returned || dims != tc.dimensions {
				t.Fatalf("portal node=%d source=%+v dimensions=%v", id, info, dims)
			}
			if data, err := io.ReadAll(pipe); err != nil || string(data) != "pipewire remote" {
				t.Fatalf("read transferred portal FD: %q, %v", data, err)
			}
		})
	}
}

func TestWaylandPortalMonitorRestoreOptions(t *testing.T) {
	options := screenCastSelectionOptions("request", "saved-monitor", portalMonitor, 4, portalCursorHidden)
	if options["types"].Value() != uint32(1) || options["persist_mode"].Value() != uint32(2) ||
		options["restore_token"].Value() != "saved-monitor" || options["cursor_mode"].Value() != uint32(1) {
		t.Fatalf("monitor selection did not preserve restore and cursor options: %v", options)
	}
	if _, ok := screenCastSelectionOptions("request", "old", portalMonitor, 3, portalCursorEmbedded)["restore_token"]; ok {
		t.Fatal("sent a restore token to a portal without persistence support")
	}
}
