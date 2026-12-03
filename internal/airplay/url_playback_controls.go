package airplay

import (
	"fmt"
	"math"
	"time"

	"howett.net/plist"
)

type URLPlaybackAction uint8

const (
	URLPlaybackToggle URLPlaybackAction = iota + 1
	URLPlaybackSeek
	URLPlaybackStatus
	URLPlaybackStop
	urlPlaybackPause
	urlPlaybackResume
)

// URLPlaybackControl is a command for the active receiver-native player.
// Report runs on the playback session's control loop after the request.
type URLPlaybackControl struct {
	Action URLPlaybackAction
	SeekBy time.Duration
	Report func(URLPlaybackState, error)
}

type URLPlaybackState struct {
	Position, Duration, Rate          float64 // seconds and playback multiplier
	HasPosition, HasDuration, HasRate bool
}

func (p *urlPlayback) sendQueueCommand(command map[string]any) error {
	inner, err := plist.Marshal(command, plist.BinaryFormat)
	if err != nil {
		return err
	}
	return p.postPlist("/command", map[string]any{"params": map[string]any{"data": inner}}, p.queueHeaders)
}

func (p *urlPlayback) setRate(paused bool) error {
	rate := 1.0
	if paused {
		rate = 0
	}
	var err error
	if p.queueHeaders != nil {
		err = p.sendQueueCommand(map[string]any{"type": "setRate", "rate": rate})
	} else {
		_, _, err = p.client.rtspRequest("POST", fmt.Sprintf("/rate?value=%f", rate), "", nil, p.headers)
	}
	if err == nil {
		p.paused = paused
	}
	return err
}

func (p *urlPlayback) playbackInfo() (URLPlaybackState, error) {
	headers := p.headers
	if p.queueHeaders != nil {
		headers = p.queueHeaders
	}
	body, _, err := p.client.rtspRequest("GET", "/playback-info", "", nil, headers)
	if err != nil {
		return URLPlaybackState{}, fmt.Errorf("get URL playback state: %w", err)
	}
	var info map[string]any
	if len(body) > 0 {
		if _, err := plist.Unmarshal(body, &info); err != nil {
			return URLPlaybackState{}, fmt.Errorf("decode URL playback state: %w", err)
		}
	}
	state := URLPlaybackState{}
	state.Position, state.HasPosition = playbackSeconds(info, "position", "positionCMTime")
	state.Duration, state.HasDuration = playbackSeconds(info, "duration", "durationCMTime")
	state.Rate, state.HasRate = plistNumericValue(info["rate"])
	state.HasRate = state.HasRate && !math.IsNaN(state.Rate) && !math.IsInf(state.Rate, 0)
	if state.HasRate {
		p.paused = state.Rate == 0
	}
	return state, nil
}

func playbackSeconds(info map[string]any, simple, cmTime string) (float64, bool) {
	value, ok := plistNumericValue(info[simple])
	if !ok {
		clock, _ := info[cmTime].(map[string]any)
		ticks, tickOK := plistNumericValue(clock["value"])
		scale, scaleOK := plistNumericValue(clock["timescale"])
		flags, hasFlags := plistNumericValue(clock["flags"])
		if !tickOK || !scaleOK || scale <= 0 || (hasFlags && (flags < 1 || flags > 3 || int(flags)&1 == 0)) {
			return 0, false
		}
		value = ticks / scale
	}
	return value, value >= 0 && !math.IsInf(value, 0)
}

func (p *urlPlayback) seekBy(delta time.Duration) error {
	state, err := p.playbackInfo()
	if err != nil {
		return err
	}
	if !state.HasPosition {
		return fmt.Errorf("receiver did not report a seekable playback position")
	}
	position := math.Max(0, state.Position+delta.Seconds())
	if state.HasDuration && state.Duration > 0 {
		position = math.Min(position, state.Duration)
	}
	if p.queueHeaders != nil {
		// The receiver's /scrub handler translates to an AirPlay Video V2
		// seek request using a CMTime dictionary with a timescale of 10000.
		const timescale = 10000
		if position >= float64(math.MaxInt64)/timescale {
			return fmt.Errorf("receiver playback position is out of range")
		}
		return p.sendQueueCommand(map[string]any{
			"type": "seek", "kind": "request",
			"time": map[string]any{"value": int64(math.Round(position * timescale)), "timescale": timescale, "flags": 1, "epoch": 0},
		})
	}
	_, _, err = p.client.rtspRequest("POST", fmt.Sprintf("/scrub?position=%f", position), "", nil, p.headers)
	return err
}

// control runs only on the RTSP loop. In particular, the reverse event reader
// must acknowledge the receiver without waiting for a second RTSP request.
func (p *urlPlayback) control(control URLPlaybackControl) (stopped bool) {
	var state URLPlaybackState
	var err error
	switch control.Action {
	case URLPlaybackToggle:
		// Refresh the rate so a change made on the TV is reflected in the
		// next keyboard toggle. Older receivers may omit the rate.
		_, _ = p.playbackInfo()
		err = p.setRate(!p.paused)
	case urlPlaybackPause, urlPlaybackResume:
		err = p.setRate(control.Action == urlPlaybackPause)
	case URLPlaybackSeek:
		err = p.seekBy(control.SeekBy)
	case URLPlaybackStatus:
		state, err = p.playbackInfo()
	case URLPlaybackStop:
		stopped = true
		if p.queueHeaders != nil {
			err = p.sendQueueCommand(map[string]any{"type": "stop"})
		} else {
			_, _, err = p.client.rtspRequest("POST", "/stop", "", nil, p.headers)
			if p.cleanupURI == "/stop" && err == nil {
				p.cleanupMethod = ""
			}
		}
	default:
		err = fmt.Errorf("unknown URL playback action %d", control.Action)
	}
	if control.Report != nil {
		control.Report(state, err)
	} else if err != nil {
		dbg("[PLAYBACK] receiver control %d: %v", control.Action, err)
	}
	return stopped
}

func receiveURLMediaRemote(command map[string]any, controls chan<- URLPlaybackControl) {
	var action URLPlaybackAction
	// Apple sends the MediaRemote command as a decimal string, with the
	// four-character AirPlay command as the alternative on older receivers.
	if modern, _ := command["modernMediaRemoteCommand"].(string); modern != "" {
		switch modern {
		case "0":
			action = urlPlaybackResume
		case "1":
			action = urlPlaybackPause
		case "2":
			action = URLPlaybackToggle
		case "3":
			action = URLPlaybackStop
		}
	} else {
		switch command["value"] {
		case "play", "plrs":
			action = urlPlaybackResume
		case "paus":
			action = urlPlaybackPause
		case "plps":
			action = URLPlaybackToggle
		case "stop":
			action = URLPlaybackStop
		}
	}
	if action != 0 {
		select {
		case controls <- URLPlaybackControl{Action: action}:
		default:
		}
	}
}
