package airplay

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"howett.net/plist"
)

const (
	featureVideoV1       = 0
	featureVideoV2       = 49
	videoClientTypeUUID  = "A6B27562-B43A-4F2D-B75F-82391E250194"
	urlPlaybackStartWait = 25 * time.Second
)

// SupportsURLPlayback reports whether the receiver advertises a video player.
func (i *ReceiverInfo) SupportsURLPlayback() bool {
	return i.HasFeature(featureVideoV1) || i.HasFeature(featureVideoV2)
}

// ParsePlaybackURL accepts URLs the receiver can fetch with its own player.
func ParsePlaybackURL(source string) (*url.URL, error) {
	u, err := url.Parse(source)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("receiver playback requires an absolute HTTP or HTTPS URL")
	}
	return u, nil
}

// PlayURL runs a receiver-native playback session on this connected and paired
// client. It returns after playback, or when the context is canceled. The URL
// and its media are consumed by the receiver's player.
func (c *AirPlayClient) PlayURL(ctx context.Context, source string, portMin, portMax int) error {
	return c.PlayURLWithControls(ctx, source, portMin, portMax, nil)
}

// PlayURLWithControls serializes terminal and receiver controls with RTSP
// keepalives on the same authenticated playback session.
func (c *AirPlayClient) PlayURLWithControls(ctx context.Context, source string, portMin, portMax int, controls <-chan PlaybackControl) error {
	return c.PlayURLWithOptions(ctx, source, portMin, portMax, URLPlaybackOptions{Rate: 1, Controls: controls})
}

// URLPlaybackOptions selects the initial playback position and positive speed
// multiplier. A zero start leaves an HLS stream's default live position intact.
type URLPlaybackOptions struct {
	Start    time.Duration
	Rate     float64
	Controls <-chan PlaybackControl
}

func (o URLPlaybackOptions) Validate() error {
	if o.Start < 0 {
		return errors.New("URL playback start must be nonnegative")
	}
	if !positiveRemoteFloat(o.Rate) {
		return errors.New("URL playback rate must be a positive finite multiplier within range")
	}
	return nil
}

func (c *AirPlayClient) PlayURLWithOptions(ctx context.Context, source string, portMin, portMax int, opts URLPlaybackOptions) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	u, err := ParsePlaybackURL(source)
	if err != nil {
		return err
	}
	if c.conn == nil {
		return errors.New("receiver playback requires a connected client")
	}

	if !c.info.SupportsURLPlayback() {
		return errors.New("receiver does not advertise AirPlay URL playback")
	}
	v2 := c.info.HasFeature(featureVideoV2)
	if v2 && !c.encrypted {
		return errors.New("AirPlay Video V2 requires an encrypted pairing connection")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn := c.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	p := urlPlayback{
		client:           c,
		uri:              fmt.Sprintf("rtsp://%s/%d", conn.LocalAddr().String(), rand.Uint32()),
		uuid:             remoteUUID(),
		media:            "file",
		controls:         opts.Controls,
		start:            opts.Start,
		resumeRate:       opts.Rate,
		receiverControls: make(chan PlaybackControl, 8),
	}
	if ext := strings.ToLower(path.Ext(u.Path)); ext == ".m3u8" || ext == ".m3u" {
		p.media = "streaming"
	}
	defer func() {
		if ctx.Err() == nil && p.cleanupMethod != "" {
			timer := time.AfterFunc(time.Second, func() { _ = conn.Close() })
			defer timer.Stop()
			_, _, _ = c.rtspRequest(p.cleanupMethod, p.cleanupURI, "", nil, p.headers)
		}
		if p.event != nil {
			_ = p.event.conn.Close()
		}
		if p.timing != nil {
			_ = p.timing.Close()
		}
	}()

	if c.encrypted {
		if err := p.setup(ctx, portMin, portMax); err != nil {
			return err
		}
	}
	if v2 {
		return p.playQueue(ctx, u.String())
	}
	return p.playLegacy(ctx, u.String())
}

type urlPlayback struct {
	client           *AirPlayClient
	uri              string
	uuid             string
	media            string
	headers          map[string]string
	cleanupMethod    string
	cleanupURI       string
	timing           net.PacketConn
	event            *eventChannel
	controls         <-chan PlaybackControl
	receiverControls chan PlaybackControl
	queue            *playbackQueue
	skipRecord       bool
	start            time.Duration
	rate             float64
	resumeRate       float64
	scanRestore      *float64
}

func (p *urlPlayback) setup(ctx context.Context, portMin, portMax int) error {
	ports, err := allocateConsecutiveUDPPortsInRange(1, portMin, portMax)
	if err != nil {
		return fmt.Errorf("allocate URL playback timing port: %w", err)
	}
	p.timing = ports[0]
	ready := false
	defer func() {
		if !ready {
			_ = p.timing.Close()
			if p.event != nil {
				_ = p.event.conn.Close()
			}
		}
	}()
	peer := p.client.conn.RemoteAddr().(*net.TCPAddr)
	go respondToNTPTiming(ctx, p.timing, func() uint64 { return wallNTPTimestamp(time.Now()) }, peer.IP)
	id := uuidToMAC(p.client.PairingID)
	var session controlSetupResponse
	request := sessionFields(id, p.uuid, pairingClientName(), timingProtocolNTP)
	request["timingPort"] = p.timing.LocalAddr().(*net.UDPAddr).Port
	err = p.setupStreams(request, &session)
	if err != nil {
		return fmt.Errorf("URL playback session SETUP: %w", err)
	}
	p.skipRecord = session.SkipRecord
	p.cleanupMethod, p.cleanupURI = "TEARDOWN", p.uri

	if session.TimingPort > 0 && session.TimingPort <= 65535 {
		go sendNTPTimingProbesWithClock(ctx, p.timing, p.client.sessionPeerHost(), session.TimingPort, func() uint64 {
			return wallNTPTimestamp(time.Now())
		})
	}
	if session.EventPort < 1 || session.EventPort > 65535 {
		return fmt.Errorf("invalid URL playback event port %d", session.EventPort)
	}
	p.event, err = p.client.dialEventChannel(ctx, session.EventPort)
	if err != nil {
		return err
	}
	ready = true
	return nil
}

func (p *urlPlayback) setupStreams(body map[string]any, response any) error {
	data, err := plist.Marshal(body, plist.BinaryFormat)
	if err != nil {
		return err
	}
	data, _, err = p.client.rtspRequest("SETUP", p.uri, "application/x-apple-binary-plist", data, p.headers)
	if err != nil {
		return err
	}
	_, err = plist.Unmarshal(data, response)
	return err
}

func (p *urlPlayback) record() error {
	if p.skipRecord {
		return nil
	}
	_, _, err := p.client.rtspRequest("RECORD", p.uri, "", nil, p.headers)
	return err
}

func (p *urlPlayback) playQueue(ctx context.Context, source string) error {
	if p.client.info.DeviceID == "" {
		return errors.New("receiver did not provide a device ID for URL playback")
	}
	itemID := remoteUUID()
	requests, cancel := context.WithCancel(ctx)
	defer cancel()
	p.queue = &playbackQueue{itemID: itemID, done: requests.Done(), cancel: cancel}
	events := urlPlaybackEvents{
		sessionID: p.uuid, itemID: itemID, queue: p.queue, controls: p.receiverControls,
		ready: make(chan struct{}), end: make(chan error, 1),
	}
	eventClosed := make(chan error, 1)
	go func() {
		defer cancel()
		eventClosed <- serveEventRequests(ctx, p.event, events.receive)
	}()

	if err := p.record(); err != nil {
		return fmt.Errorf("URL playback RECORD: %w", err)
	}
	var reply struct {
		Streams []struct {
			ID uint64 `plist:"streamID"`
		} `plist:"streams"`
	}
	err := p.setupStreams(map[string]any{"streams": []map[string]any{{
		"type": 130, "controlType": 1,
		"channelID":      p.client.info.DeviceID + "-RCS-2",
		"clientUUID":     remoteUUID(),
		"clientTypeUUID": videoClientTypeUUID,
	}}}, &reply)
	if err != nil {
		return fmt.Errorf("URL playback stream SETUP: %w", err)
	}
	if len(reply.Streams) != 1 || reply.Streams[0].ID == 0 {
		return errors.New("receiver did not return a URL playback stream ID")
	}
	events.streamID.Store(reply.Streams[0].ID)
	p.queue.headers = withHeader(p.headers, "X-Apple-StreamID", fmt.Sprint(reply.Streams[0].ID))
	item := map[string]any{"uuid": itemID, "Content-Location": source, "mediaType": p.media}
	if p.media == "streaming" {
		invalidTime := map[string]int{"flags": 0, "value": 0, "epoch": 0, "timescale": 0}
		item["timeToPausePlayback"], item["timeToPauseBuffering"] = invalidTime, invalidTime
	}
	if p.media != "streaming" || p.start > 0 {
		// Video V2 moves the start time onto the item as a CMTime.
		item["Start-Position"] = map[string]any{"flags": 1, "value": p.start.Nanoseconds(), "epoch": 0, "timescale": 1_000_000_000}
	}
	for _, command := range []map[string]any{
		{"type": "insertPlayQueueItem", "item": item},
		{"type": "setProperty", "property": "actionAtItemEnd", "value": 1},
		{"type": "setRate", "rate": p.resumeRate},
	} {
		if err := p.sendQueueCommand(command); err != nil {
			return fmt.Errorf("URL playback %s: %w", command["type"], err)
		}
	}
	p.rate = p.resumeRate
	return p.waitForQueue(ctx, events.ready, events.end, eventClosed)
}

func (p *urlPlayback) postPlist(uri string, body map[string]any, headers map[string]string) error {
	data, err := plist.Marshal(body, plist.BinaryFormat)
	if err != nil {
		return err
	}
	_, _, err = p.client.rtspRequest("POST", uri, "application/x-apple-binary-plist", data, headers)
	return err
}

func (p *urlPlayback) waitForQueue(ctx context.Context, ready <-chan struct{}, end, closed <-chan error) error {
	feedback := time.NewTicker(p.client.keepAliveInterval())
	defer feedback.Stop()
	timer := time.NewTimer(urlPlaybackStartWait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
			ready = nil
			timer.Stop()
		case <-timer.C:
			return errors.New("receiver did not report that URL playback started")
		case err := <-end:
			return err
		case control, ok := <-p.controls:
			if !ok {
				p.controls = nil
			} else if p.control(control) {
				return nil
			}
		case control := <-p.receiverControls:
			if p.control(control) {
				return nil
			}
		case err := <-closed:
			// A final event and EOF may already be queued together.
			select {
			case result := <-end:
				return result
			default:
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return fmt.Errorf("URL playback event channel: %w", err)
			}
			return errors.New("URL playback event channel closed")
		case <-feedback.C:
			if err := p.feedback(); err != nil {
				return err
			}
		}
	}
}

func (p *urlPlayback) feedback() error {
	if _, _, err := p.client.rtspRequest("POST", "/feedback", "", nil, p.headers); err != nil {
		return fmt.Errorf("URL playback feedback: %w", err)
	}
	return nil
}

type urlPlaybackEvents struct {
	sessionID string
	streamID  atomic.Uint64 // SETUP assigns this after the event reader starts.
	itemID    string
	ready     chan struct{}
	end       chan error
	started   bool
	controls  chan<- PlaybackControl
	remote    playbackRemote
	queue     *playbackQueue
}

func decodePlaybackEvent(request eventRequest) (map[string]any, error) {
	if request.method != "POST" || request.path != "/command" || len(request.body) == 0 {
		return nil, nil
	}
	var command map[string]any
	if _, err := plist.Unmarshal(request.body, &command); err != nil {
		return nil, err
	}
	if params, ok := command["params"].(map[string]any); ok {
		if data, ok := params["data"].([]byte); ok {
			command = nil
			if _, err := plist.Unmarshal(data, &command); err != nil {
				return nil, err
			}
		}
	}
	return command, nil
}

func (events *urlPlaybackEvents) receive(request eventRequest, _ time.Time) error {
	if request.sessionID != "" && !strings.EqualFold(request.sessionID, events.sessionID) {
		return nil
	}
	if request.streamID != "" {
		if id := events.streamID.Load(); id != 0 && request.streamID != strconv.FormatUint(id, 10) {
			return nil
		}
	}

	var command map[string]any
	if request.method == "POST" && request.path == "/event" {
		// Media control events arrive directly as XML or binary plists.
		if _, err := plist.Unmarshal(request.body, &command); err != nil {
			return err
		}
		if command["type"] == nil && command["category"] == "video" {
			command["type"] = "playbackState"
		}
	} else {
		var err error
		command, err = decodePlaybackEvent(request)
		if err != nil {
			return err
		}
	}
	if command["kind"] == "response" {
		if events.queue != nil && events.matchesItem(command) {
			events.queue.receive(command)
		}
		return nil
	}
	if request.path == "/command" {
		if handled, err := handleMediaSessionEvent(command, events.finish); handled {
			return err
		}
		if command["type"] == "sendMediaRemoteCommand" {
			events.remote.receive(command, events.controls, true)
			return nil
		}
	}
	if events.ready != nil {
		events.playbackEvent(command)
	}
	return nil
}

// Apple's media control bridge flattens V2 item.uuid (or itemCurrent.uuid) to uuid.
func (events *urlPlaybackEvents) matchesItem(command map[string]any) bool {
	params, _ := command["params"].(map[string]any)
	for _, fields := range []map[string]any{command, params} {
		item, _ := fields["item"].(map[string]any)
		if item == nil {
			item, _ = fields["itemCurrent"].(map[string]any)
		}
		for _, source := range []map[string]any{item, fields} {
			if id, _ := source["uuid"].(string); id != "" && !strings.EqualFold(id, events.itemID) {
				return false
			}
		}
	}
	return true
}

func (events *urlPlaybackEvents) playbackEvent(command map[string]any) {
	if !events.matchesItem(command) {
		return
	}
	params, _ := command["params"].(map[string]any)
	kind, _ := command["type"].(string)
	name, _ := command["name"].(string)
	if kind == "itemPlayedToEnd" || (kind == "notification" && name == "itemPlayedToEnd") {
		events.finish(playbackStopError(command, params))
		return
	}
	if kind != "playbackState" {
		return
	}
	state, _ := command["state"].(string)
	if state == "" {
		state, _ = params["playbackState"].(string)
	}
	if state == "" {
		state = name
	}
	switch state {
	case "playing", "paused":
		if !events.started {
			events.started = true
			close(events.ready)
		}
	case "stopped":
		reason, _ := command["reason"].(string)
		if reason == "" {
			reason, _ = params["reason"].(string)
		}
		if err := playbackStopError(command, params); err != nil {
			events.finish(err)
		} else if reason == "ended" || (reason == "" && events.started) {
			events.finish(nil)
		} else if reason != "" {
			events.finish(fmt.Errorf("receiver stopped URL playback: %s", reason))
		}
	}
}

// Only terminal events turn the receiver's error.code into a session failure.
// An error in a response to an individual command need not end playback.
func playbackStopError(command, params map[string]any) error {
	for _, fields := range []map[string]any{command, params} {
		details, _ := fields["error"].(map[string]any)
		if code := int32(plistInt(details["code"])); code != 0 {
			return fmt.Errorf("receiver stopped URL playback with error code %d", code)
		}
	}
	return nil
}

func (events *urlPlaybackEvents) finish(err error) {
	select {
	case events.end <- err:
	default:
	}
	if events.queue != nil {
		events.queue.cancel()
	}
}

func (p *urlPlayback) playLegacy(ctx context.Context, source string) error {
	events := urlPlaybackEvents{sessionID: p.uuid, itemID: p.uuid, ready: make(chan struct{}), end: make(chan error, 1), controls: p.receiverControls}
	if p.event != nil {
		go func() { _ = serveEventRequests(ctx, p.event, events.receive) }()
		if err := p.record(); err != nil {
			return fmt.Errorf("URL playback RECORD: %w", err)
		}
	} else if !p.client.encrypted {
		stream, err := openPlaybackReverse(ctx, p.client.conn.RemoteAddr().String(), p.uuid)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			dbg("[PLAYBACK] reverse events unavailable, polling: %v", err)
		} else {
			defer stream.Close()
			go events.serveReverse(stream)
		}
	}
	p.headers = withHeader(p.headers, "X-Apple-Session-ID", p.uuid)
	body := map[string]any{"Content-Location": source}
	if p.client.encrypted {
		body["Start-Position-Seconds"], body["uuid"] = p.start.Seconds(), p.uuid
		body["mediaType"], body["streamType"], body["rate"] = p.media, 1, p.resumeRate
	} else {
		body["Start-Position"] = 0.0
	}
	if err := p.postPlist("/play", body, p.headers); err != nil {
		return fmt.Errorf("receiver rejected /play: %w", err)
	}
	if p.cleanupMethod == "" {
		p.cleanupMethod, p.cleanupURI = "POST", "/stop"
	}
	// Classic /play uses a fraction of the item's duration. The duration
	// isn't known here, so use the absolute /scrub endpoint for offsets.
	if !p.client.encrypted && p.start > 0 {
		if err := p.scrub(p.start.Seconds()); err != nil {
			return fmt.Errorf("URL playback start: %w", err)
		}
	}
	if err := p.setRate(p.resumeRate); err != nil {
		return fmt.Errorf("URL playback rate: %w", err)
	}

	ticker := time.NewTicker(min(time.Second, p.client.keepAliveInterval()))
	defer ticker.Stop()
	started := false
	deadline := time.Now().Add(urlPlaybackStartWait)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-events.end:
			return result
		case control, ok := <-p.controls:
			if !ok {
				p.controls = nil
			} else if p.control(control) {
				return nil
			}
			continue
		case control := <-p.receiverControls:
			if p.control(control) {
				return nil
			}
			continue
		case <-ticker.C:
			if p.client.encrypted {
				if err := p.feedback(); err != nil {
					return err
				}
			}
		}
		info, _, err := p.playbackInfo()
		if err != nil {
			return err
		}
		if info.HasDuration || info.HasPosition {
			started = true
		} else if started {
			return nil
		} else if time.Now().After(deadline) {
			return errors.New("receiver did not report that URL playback started")
		}
	}
}
