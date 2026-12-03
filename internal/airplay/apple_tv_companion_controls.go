package airplay

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"time"

	"howett.net/plist"
)

const (
	companionSelect = 6
	companionSleep  = 12
	companionWake   = 13
	companionPad    = 1000

	companionTouchBegin = 1
	companionTouchMove  = 3
	companionTouchEnd   = 4
	companionTouchClick = 5
)

type AppleTVApp struct {
	BundleID string
	Name     string
}

// Apps returns the applications the Apple TV exposes to its remote clients.
func (c *AppleTVCompanion) Apps(ctx context.Context) ([]AppleTVApp, error) {
	content, err := c.request(ctx, "FetchLaunchableApplicationsEvent", companionMap{})
	if err != nil {
		return nil, err
	}
	if content == nil {
		return nil, errors.New("Apple TV did not return an application list")
	}
	apps := make([]AppleTVApp, 0, len(content))
	for bundleID, item := range content {
		if name, ok := item.(string); bundleID != "" && ok {
			apps = append(apps, AppleTVApp{BundleID: bundleID, Name: name})
		}
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].BundleID < apps[j].BundleID })
	return apps, nil
}

// Launch opens an application by bundle identifier or a link resolved by tvOS.
func (c *AppleTVCompanion) Launch(ctx context.Context, target string) error {
	link, err := url.Parse(target)
	if err != nil || target == "" {
		return errors.New("specify an app bundle identifier or absolute URL")
	}
	field := "_bundleID"
	if link.IsAbs() {
		field = "_urlS"
	}
	_, err = c.request(ctx, "_launchApp", companionMap{field: target})
	return err
}

// SetPower sends the dedicated wake or sleep command. Acknowledgment means
// the command was accepted, and the state can subsequently be queried.
func (c *AppleTVCompanion) SetPower(ctx context.Context, awake bool) error {
	command := companionSleep
	if awake {
		command = companionWake
	}
	return c.hid(ctx, command, false)
}

func (c *AppleTVCompanion) hid(ctx context.Context, command int, down bool) error {
	state := 2
	if down {
		state = 1
	}
	_, err := c.request(ctx, "_hidC", companionMap{"_hBtS": state, "_hidC": command})
	return err
}

func (c *AppleTVCompanion) event(ctx context.Context, name string, content companionMap) error {
	if err := c.deadline(ctx, remoteTimeout); err != nil {
		return err
	}
	_, err := c.send(companionEvent, name, content)
	return err
}

func (c *AppleTVCompanion) recordEvent(name any, content companionMap) {
	if name == "TVSystemStatus" || name == "SystemStatus" {
		if state := companionPowerState(content); state != "" {
			c.powerState = state
		}
	}
}

func companionPowerState(content companionMap) string {
	switch content["state"] {
	case uint64(1):
		return "asleep"
	case uint64(2), uint64(3), uint64(4):
		return "awake"
	}
	return ""
}

// PowerState queries attention state and accepts a pushed status update from
// tvOS versions that only publish their state as an event.
func (c *AppleTVCompanion) PowerState(ctx context.Context) (string, error) {
	if err := c.event(ctx, "_interest", companionMap{"_regEvents": []any{"TVSystemStatus", "SystemStatus"}}); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	data, err := c.request(ctx, "FetchAttentionState", companionMap{})
	if err == nil {
		if state := companionPowerState(data); state != "" {
			return state, nil
		}
	}
	if c.powerState != "" {
		return c.powerState, nil
	}
	var rejected companionRejected
	if err == nil || errors.As(err, &rejected) {
		for c.powerState == "" {
			kind, message, err := c.read()
			if err != nil {
				break
			}
			if kind == companionEncrypted && message["_t"] == uint64(companionEvent) {
				content, _ := message["_c"].(companionMap)
				c.recordEvent(message["_i"], content)
			}
		}
		if c.powerState != "" {
			return c.powerState, nil
		}
	}
	return "", errors.New("Apple TV did not report its power state")
}

func (c *AppleTVCompanion) touchStart(ctx context.Context) (time.Time, error) {
	start := time.Now()
	_, err := c.request(ctx, "_touchStart", companionMap{
		"_width": float64(companionPad), "_height": float64(companionPad), "_tFl": 0,
	})
	return start, err
}

func (c *AppleTVCompanion) touch(ctx context.Context, start time.Time, phase, x, y int) error {
	return c.event(ctx, "_hidT", companionMap{
		"_ns": uint64(time.Since(start).Nanoseconds()), "_tFg": 1, "_tPh": phase, "_cx": x, "_cy": y,
	})
}

// Swipe navigates by moving a finger across the virtual trackpad.
func (c *AppleTVCompanion) Swipe(ctx context.Context, direction string) error {
	x, y := 500, 500
	dx, dy := 0, 0
	switch direction {
	case "up":
		y, dy = 800, -600
	case "down":
		y, dy = 200, 600
	case "left":
		x, dx = 800, -600
	case "right":
		x, dx = 200, 600
	default:
		return fmt.Errorf("unknown swipe direction %q", direction)
	}
	start, err := c.touchStart(ctx)
	if err != nil {
		return err
	}
	if err := c.touch(ctx, start, companionTouchBegin, x, y); err != nil {
		return err
	}
	const steps = 8
	tick := time.NewTicker(16 * time.Millisecond)
	defer tick.Stop()
	for step := 1; step <= steps; step++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		phase := companionTouchMove
		if step == steps {
			phase = companionTouchEnd
		}
		if err := c.touch(ctx, start, phase, x+dx*step/steps, y+dy*step/steps); err != nil {
			return err
		}
	}
	_, err = c.request(ctx, "_touchStop", companionMap{"_i": 1})
	return err
}

// Tap clicks the focused item using the Companion touch and HID sessions.
func (c *AppleTVCompanion) Tap(ctx context.Context) error {
	start, err := c.touchStart(ctx)
	if err != nil {
		return err
	}
	if err := c.hid(ctx, companionSelect, true); err != nil {
		return err
	}
	if err := c.hid(ctx, companionSelect, false); err != nil {
		return err
	}
	if err := c.touch(ctx, start, companionTouchClick, companionPad, companionPad); err != nil {
		return err
	}
	_, err = c.request(ctx, "_touchStop", companionMap{"_i": 1})
	return err
}

type rtiArchive struct {
	Version  int            `plist:"$version,omitempty"`
	Archiver string         `plist:"$archiver,omitempty"`
	Top      map[string]any `plist:"$top"`
	Objects  []any          `plist:"$objects"`
}

// TypeText appends text to the Apple TV's focused text field via RTI.
func (c *AppleTVCompanion) TypeText(ctx context.Context, text string) error {
	data, err := c.request(ctx, "_tiStart", companionMap{})
	if err != nil {
		return err
	}
	blob, ok := data["_tiD"].([]byte)
	if !ok {
		return errors.New("focus a text field on the Apple TV first")
	}
	var session rtiArchive
	if _, err := plist.Unmarshal(blob, &session); err != nil {
		return fmt.Errorf("read Apple TV text input archive: %w", err)
	}
	uid, ok := session.Top["sessionUUID"].(plist.UID)
	if !ok || uid >= plist.UID(len(session.Objects)) {
		return errors.New("Apple TV did not return a text input session UUID")
	}
	uuid, ok := session.Objects[uid].([]byte)
	if !ok || len(uuid) != 16 {
		return errors.New("invalid Apple TV text input session UUID")
	}
	archive, err := rtiInsertText(uuid, text)
	if err != nil {
		return err
	}
	if err := c.event(ctx, "_tiC", companionMap{"_tiV": 1, "_tiD": archive}); err != nil {
		return err
	}
	_, err = c.request(ctx, "_tiStop", companionMap{})
	return err
}

func rtiInsertText(uuid []byte, text string) ([]byte, error) {
	class := func(name string) map[string]any {
		return map[string]any{"$classname": name, "$classes": []string{name, "NSObject"}}
	}
	return plist.Marshal(rtiArchive{
		Version: 100000, Archiver: "RTIKeyedArchiver",
		Top: map[string]any{"textOperations": plist.UID(1)},
		Objects: []any{
			"$null",
			map[string]any{"$class": plist.UID(7), "keyboardOutput": plist.UID(2), "targetSessionUUID": plist.UID(5)},
			map[string]any{"$class": plist.UID(4), "insertionText": plist.UID(3)},
			text,
			class("TIKeyboardOutput"),
			map[string]any{"$class": plist.UID(6), "NS.uuidbytes": uuid},
			class("NSUUID"),
			class("RTITextOperations"),
		},
	}, plist.BinaryFormat)
}
