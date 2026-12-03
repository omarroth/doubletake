package airplay

import (
	"context"
	"fmt"

	"github.com/godbus/dbus/v5"
)

// WaylandSource selects the kind of source shown in the ScreenCast picker.
// An empty value uses the normal desktop backend selection and monitor picker.
type WaylandSource string

const (
	WaylandSourceMonitor WaylandSource = "monitor"
	WaylandSourceWindow  WaylandSource = "window"
	WaylandSourceVirtual WaylandSource = "virtual"

	portalMonitor uint32 = 1
	portalWindow  uint32 = 2
	portalVirtual uint32 = 4

	portalCursorHidden   uint32 = 1
	portalCursorEmbedded uint32 = 2
)

func ParseWaylandSource(value string) (WaylandSource, error) {
	source := WaylandSource(value)
	switch source {
	case "", WaylandSourceMonitor, WaylandSourceWindow, WaylandSourceVirtual:
		return source, nil
	default:
		return "", fmt.Errorf("invalid Wayland source %q (use monitor, window, or virtual)", value)
	}
}

func (s WaylandSource) portalType() uint32 {
	switch s {
	case WaylandSourceWindow:
		return portalWindow
	case WaylandSourceVirtual:
		return portalVirtual
	default:
		return portalMonitor
	}
}

func (s WaylandSource) checkPortal(ctx context.Context, portal dbus.BusObject) error {
	if s == "" {
		return nil
	}
	types, err := screenCastPortalUint32(ctx, portal, "AvailableSourceTypes")
	if err != nil {
		return fmt.Errorf("read screencast portal source types: %w", err)
	}
	if types&s.portalType() == 0 {
		return fmt.Errorf("the screencast portal does not support %s capture", s)
	}
	return nil
}

func (s WaylandSource) checkStream(properties map[string]dbus.Variant) error {
	if s == "" {
		return nil
	}
	if value, ok := properties["source_type"]; ok {
		actual, valid := value.Value().(uint32)
		if !valid || actual != s.portalType() {
			return fmt.Errorf("screencast portal returned source type %v for %s capture", value.Value(), s)
		}
	}
	return nil
}

func screenCastCursorMode(ctx context.Context, portal dbus.BusObject, version uint32, showCursor bool) uint32 {
	if version == 1 {
		return 0 // The option was introduced in version 2.
	}
	cursor := portalCursorHidden
	if showCursor {
		cursor = portalCursorEmbedded
	}
	if version >= 2 {
		modes, err := screenCastPortalUint32(ctx, portal, "AvailableCursorModes")
		if err == nil && modes&cursor == 0 {
			return 0 // Use the portal's default hidden cursor.
		}
	}
	return cursor
}

func (s WaylandSource) selectionOptions(handle, restoreToken string, portalVersion, cursorMode uint32) map[string]dbus.Variant {
	options := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(handle),
		"types":        dbus.MakeVariant(s.portalType()),
		"multiple":     dbus.MakeVariant(false),
	}
	if cursorMode != 0 {
		options["cursor_mode"] = dbus.MakeVariant(cursorMode)
	}
	if portalVersion >= 4 && s.portalType() == portalMonitor {
		options["persist_mode"] = dbus.MakeVariant(uint32(2))
		if restoreToken != "" {
			options["restore_token"] = dbus.MakeVariant(restoreToken)
			dbg("[CAPTURE] requesting screencast restore with saved token")
		}
	}
	return options
}
