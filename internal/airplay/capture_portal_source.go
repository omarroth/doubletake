package airplay

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/godbus/dbus/v5"
)

// VirtualVideoSource is the CLI value for live extended-desktop capture.
const VirtualVideoSource = "virtual"

const (
	portalMonitor uint32 = 1
	portalWindow  uint32 = 2
	portalVirtual uint32 = 4

	portalCursorHidden   uint32 = 1
	portalCursorEmbedded uint32 = 2
)

func ValidateVirtualDisplay() error {
	if runtime.GOOS != "linux" || os.Getenv("WAYLAND_DISPLAY") == "" || !HasInProcessGStreamer() {
		return fmt.Errorf("virtual display capture requires a Wayland session with GStreamer and a compatible screencast portal")
	}
	return nil
}

func screenCastSourceTypes(ctx context.Context, portal dbus.BusObject, virtualDisplay bool) (uint32, error) {
	types, err := screenCastPortalUint32(ctx, portal, "AvailableSourceTypes")
	if virtualDisplay {
		if err != nil {
			return 0, fmt.Errorf("read screencast portal source types: %w", err)
		}
		if types&portalVirtual == 0 {
			return 0, fmt.Errorf("the screencast portal does not support virtual display capture")
		}
		return portalVirtual, nil
	}
	if err != nil {
		return portalMonitor, nil // Older portals may omit this property.
	}
	types &= portalMonitor | portalWindow
	if types == 0 {
		return 0, fmt.Errorf("the screencast portal does not support monitor or window capture")
	}
	return types, nil
}

func validateScreenCastStream(properties map[string]dbus.Variant, requestedTypes uint32) error {
	if value, ok := properties["source_type"]; ok {
		actual, valid := value.Value().(uint32)
		if !valid || (actual != portalMonitor && actual != portalWindow && actual != portalVirtual) || actual&requestedTypes == 0 {
			return fmt.Errorf("screencast portal returned source type %v outside the requested types %#x", value.Value(), requestedTypes)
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

func screenCastSelectionOptions(handle, restoreToken string, sourceTypes, portalVersion, cursorMode uint32) map[string]dbus.Variant {
	options := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(handle),
		"types":        dbus.MakeVariant(sourceTypes),
		"multiple":     dbus.MakeVariant(false),
	}
	if cursorMode != 0 {
		options["cursor_mode"] = dbus.MakeVariant(cursorMode)
	}
	if portalVersion >= 4 && sourceTypes != portalVirtual {
		options["persist_mode"] = dbus.MakeVariant(uint32(2))
		if restoreToken != "" {
			options["restore_token"] = dbus.MakeVariant(restoreToken)
			dbg("[CAPTURE] requesting screencast restore with saved token")
		}
	}
	return options
}
