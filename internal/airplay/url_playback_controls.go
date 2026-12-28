package airplay

import (
	"fmt"
	"math"
	"time"

	"howett.net/plist"
)

type PlaybackAction uint8

const (
	PlaybackToggle PlaybackAction = iota + 1
	PlaybackSeek
	PlaybackStatus
	PlaybackStop
	playbackPause
	playbackResume
	PlaybackSeekTo
	playbackFastForward
	playbackRewind
	playbackEndForward
	playbackEndRewind
	playbackSetRate
)

// PlaybackControl is a command for the active media playback session.
// Report runs on the playback session's control loop after the request.
type PlaybackControl struct {
	Action PlaybackAction
	SeekBy time.Duration
	SeekTo time.Duration
	Rate   float64
	Report func(PlaybackState, error)
}

type PlaybackState struct {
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

func (p *urlPlayback) setRate(rate float64) error {
	var err error
	if p.queueHeaders != nil {
		err = p.sendQueueCommand(map[string]any{"type": "setRate", "rate": rate})
	} else {
		_, _, err = p.client.rtspRequest("POST", fmt.Sprintf("/rate?value=%f", rate), "", nil, p.headers)
	}
	if err == nil {
		p.rate = rate
		p.scanRestore = nil
	}
	return err
}

func (p *urlPlayback) playbackInfo() (PlaybackState, any, error) {
	headers := p.headers
	if p.queueHeaders != nil {
		headers = p.queueHeaders
	}
	body, _, err := p.client.rtspRequest("GET", "/playback-info", "", nil, headers)
	if err != nil {
		return PlaybackState{}, nil, fmt.Errorf("get URL playback state: %w", err)
	}
	var info map[string]any
	if len(body) > 0 {
		if _, err := plist.Unmarshal(body, &info); err != nil {
			return PlaybackState{}, nil, fmt.Errorf("decode URL playback state: %w", err)
		}
	}
	state := PlaybackState{}
	state.Position, state.HasPosition = playbackSeconds(info, "position", "positionCMTime")
	state.Duration, state.HasDuration = playbackSeconds(info, "duration", "durationCMTime")
	state.Rate, state.HasRate = plistNumericValue(info["rate"])
	state.HasRate = state.HasRate && !math.IsNaN(state.Rate) && !math.IsInf(state.Rate, 0)
	if state.HasRate {
		p.rate = state.Rate
	}
	return state, info["seekableTimeRanges"], nil
}

func playbackSeconds(info map[string]any, simple, cmTime string) (float64, bool) {
	value, ok := plistNumericValue(info[simple])
	if !ok {
		clock, _ := info[cmTime].(map[string]any)
		if clock == nil {
			clock, _ = info[simple].(map[string]any)
		}
		ticks, tickOK := plistNumericValue(clock["value"])
		scale, scaleOK := plistNumericValue(clock["timescale"])
		flags, hasFlags := plistNumericValue(clock["flags"])
		if !tickOK || !scaleOK || scale <= 0 || math.IsInf(scale, 0) || (hasFlags && flags != 1 && flags != 3) {
			return 0, false
		}
		value = ticks / scale
	}
	return value, value >= 0 && !math.IsInf(value, 0)
}

// Live streams can have a moving window or gaps. Use the closest available
// boundary when the requested position falls outside the advertised ranges.
func boundedSeekPosition(position float64, state PlaybackState, ranges any) (float64, error) {
	if ranges == nil {
		if state.HasDuration && state.Duration > 0 {
			position = math.Min(position, state.Duration)
		}
		return math.Max(0, position), nil
	}
	windows, _ := ranges.([]any)
	closest, distance := 0.0, math.Inf(1)
	for _, window := range windows {
		entry, _ := window.(map[string]any)
		start, startOK := playbackSeconds(entry, "start", "startCMTime")
		length, lengthOK := playbackSeconds(entry, "duration", "durationCMTime")
		if !startOK || !lengthOK || length <= 0 || math.IsInf(start+length, 0) {
			continue
		}
		candidate := math.Max(start, math.Min(position, start+length))
		if delta := math.Abs(candidate - position); delta < distance {
			closest, distance = candidate, delta
		}
	}
	if math.IsInf(distance, 1) {
		return 0, fmt.Errorf("receiver reported no seekable time ranges")
	}
	return closest, nil
}

func (p *urlPlayback) seek(control PlaybackControl) error {
	state, ranges, err := p.playbackInfo()
	if err != nil {
		return err
	}
	position := control.SeekTo.Seconds()
	if control.Action == PlaybackSeek {
		if !state.HasPosition {
			return fmt.Errorf("receiver did not report a seekable playback position")
		}
		position = state.Position + control.SeekBy.Seconds()
	}
	position, err = boundedSeekPosition(position, state, ranges)
	if err != nil {
		return err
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
func (p *urlPlayback) control(control PlaybackControl) (stopped bool) {
	var state PlaybackState
	var err error
	switch control.Action {
	case PlaybackToggle:
		// Refresh the rate so a change made on the TV is reflected in the
		// next keyboard toggle. Older receivers may omit the rate.
		_, _, _ = p.playbackInfo()
		if p.rate == 0 {
			err = p.setRate(1)
		} else {
			err = p.setRate(0)
		}
	case playbackPause:
		err = p.setRate(0)
	case playbackResume:
		err = p.setRate(1)
	case playbackSetRate:
		err = p.setRate(control.Rate)
	case playbackFastForward, playbackRewind:
		restore := p.scanRestore
		if restore == nil {
			// A hold may start while paused or at a nonstandard playback speed.
			// A direction change must preserve the original rate.
			_, _, _ = p.playbackInfo()
			rate := p.rate
			restore = &rate
		}
		speed := 2.0
		if control.Action == playbackRewind {
			speed = -speed
		}
		if err = p.setRate(speed); err == nil {
			p.scanRestore = restore
		}
	case playbackEndForward, playbackEndRewind:
		if p.scanRestore != nil {
			err = p.setRate(*p.scanRestore)
		}
	case PlaybackSeek, PlaybackSeekTo:
		err = p.seek(control)
	case PlaybackStatus:
		state, _, err = p.playbackInfo()
	case PlaybackStop:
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

// MediaRemote supplies seconds. Reject malformed options instead of turning
// them into a jump to zero or overflowing a time.Duration.
func remoteTimeOption(command map[string]any, key string, fallback time.Duration) (time.Duration, bool) {
	params, ok := command["params"].(map[string]any)
	if !ok && command["params"] != nil {
		return 0, false
	}
	raw, present := params[key]
	if !present {
		return fallback, fallback > 0
	}
	seconds, ok := plistNumericValue(raw)
	if !ok || math.IsNaN(seconds) || seconds < 0 || seconds*float64(time.Second) >= float64(math.MaxInt64) {
		return 0, false
	}
	return time.Duration(seconds * float64(time.Second)), true
}

// MediaRemote encodes both the skip interval and playback rate as floats.
func positiveRemoteFloat(value float64) bool {
	return float32(value) > 0 && value <= math.MaxFloat32
}

// AirPlaySender's APMediaRemoteCommandSinkHandleAPCommand translates legacy
// four-character commands to the same IDs as modern MediaRemote commands.
func mediaRemoteControl(command map[string]any) PlaybackControl {
	id, _ := command["modernMediaRemoteCommand"].(string)
	if id == "" {
		switch command["value"] {
		case "play", "plrs":
			id = "0"
		case "paus", "dpau":
			id = "1"
		case "plps":
			id = "2"
		case "stop":
			id = "3"
		case "bffd":
			id = "8"
		case "brwd":
			id = "10"
		case "skpf":
			id = "17"
		case "skpb":
			id = "18"
		case "spos":
			id = "24"
		}
	}
	switch id {
	case "0":
		return PlaybackControl{Action: playbackResume}
	case "1":
		return PlaybackControl{Action: playbackPause}
	case "2":
		return PlaybackControl{Action: PlaybackToggle}
	case "3":
		return PlaybackControl{Action: PlaybackStop}
	case "8":
		return PlaybackControl{Action: playbackFastForward}
	case "9":
		return PlaybackControl{Action: playbackEndForward}
	case "10":
		return PlaybackControl{Action: playbackRewind}
	case "11":
		return PlaybackControl{Action: playbackEndRewind}
	case "17", "18":
		// Match Doubletake's keyboard skip when no interval is supplied.
		delta, ok := remoteTimeOption(command, "kMRMediaRemoteOptionSkipInterval", 10*time.Second)
		if ok && delta > 0 {
			if id == "18" {
				delta = -delta
			}
			return PlaybackControl{Action: PlaybackSeek, SeekBy: delta}
		}
	case "19":
		params, _ := command["params"].(map[string]any)
		if rate, ok := plistNumericValue(params["kMRMediaRemoteOptionPlaybackRate"]); ok && positiveRemoteFloat(rate) {
			return PlaybackControl{Action: playbackSetRate, Rate: rate}
		}
	case "24":
		position, ok := remoteTimeOption(command, "kMRMediaRemoteOptionPlaybackPosition", 0)
		if ok {
			return PlaybackControl{Action: PlaybackSeekTo, SeekTo: position}
		}
	}
	return PlaybackControl{}
}

// Apple's legacy plrs ends the last scan, or plays if there was no hold.
// Pair events on the event reader, leaving rate changes on the RTSP loop.
type playbackRemote struct {
	release PlaybackAction
}

func (r *playbackRemote) receive(command map[string]any, controls chan<- PlaybackControl, seekable bool) {
	control := mediaRemoteControl(command)
	modern, _ := command["modernMediaRemoteCommand"].(string)
	if modern == "" && command["value"] == "plrs" && r.release != 0 {
		control.Action = r.release
	}
	// Track the gesture even for non-seekable audio or a full queue. Otherwise
	// the release of an ignored hold could start playback on a paused stream.
	switch control.Action {
	case 0:
		return
	case playbackFastForward:
		r.release = playbackEndForward
	case playbackRewind:
		r.release = playbackEndRewind
	case playbackEndForward, playbackEndRewind:
		if control.Action != r.release {
			return
		}
		r.release = 0
	}
	if !seekable {
		switch control.Action {
		case playbackResume, playbackPause, PlaybackToggle, PlaybackStop:
		default:
			return
		}
	}
	// Reserve room for the release even during bursts of remote commands.
	if r.release != 0 && len(controls)+1 >= cap(controls) && control.Action != PlaybackStop {
		return
	}
	select {
	case controls <- control:
	default:
	}
}
