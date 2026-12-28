package airplay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"howett.net/plist"
)

const (
	mrpSendCommand       = 1
	mrpSendCommandResult = 2
	mrpSendHIDEvent      = 8
	mrpDeviceInfo        = 15
	mrpClientUpdates     = 16
	mrpSetConnection     = 38
	mrpGeneric           = 42
)

type RemoteAction string

const (
	RemotePlay            RemoteAction = "play"
	RemotePause           RemoteAction = "pause"
	RemotePlayPause       RemoteAction = "play-pause"
	RemoteStop            RemoteAction = "stop"
	RemoteNext            RemoteAction = "next"
	RemotePrevious        RemoteAction = "previous"
	RemoteShuffle         RemoteAction = "shuffle"
	RemoteRepeat          RemoteAction = "repeat"
	RemoteNextChapter     RemoteAction = "next-chapter"
	RemotePreviousChapter RemoteAction = "previous-chapter"
	RemoteSkipForward     RemoteAction = "skip-forward"
	RemoteSkipBack        RemoteAction = "skip-back"
	RemoteRate            RemoteAction = "rate"
	RemoteSeek            RemoteAction = "seek"
	RemoteVolumeUp        RemoteAction = "volume-up"
	RemoteVolumeDown      RemoteAction = "volume-down"
	RemoteUp              RemoteAction = "up"
	RemoteDown            RemoteAction = "down"
	RemoteLeft            RemoteAction = "left"
	RemoteRight           RemoteAction = "right"
	RemoteSelect          RemoteAction = "select"
	RemoteBack            RemoteAction = "back"
	RemoteHome            RemoteAction = "home"
)

// RemoteCommand describes a MediaRemote playback command or a HID button.
type RemoteCommand struct {
	playback    []byte
	page, usage uint16
}

// NewRemoteCommand takes seconds for skips and seeks, a multiplier for rate,
// and no value for buttons. Validate before opening a remote session.
func NewRemoteCommand(action RemoteAction, values ...float64) (RemoteCommand, error) {
	var command uint64
	var options []byte
	var page, usage uint16
	// These are MRSendCommandMessageProtobuf IDs. AirPlay's reverse
	// modernMediaRemoteCommand uses a different numbering scheme.
	switch action {
	case RemotePlay:
		command = 1
	case RemotePause:
		command = 2
	case RemotePlayPause:
		command = 3
	case RemoteStop:
		command = 4
	case RemoteNext:
		command = 5
	case RemotePrevious:
		command = 6
	case RemoteShuffle:
		command = 7
	case RemoteRepeat:
		command = 8
	case RemoteNextChapter:
		command = 25
	case RemotePreviousChapter:
		command = 26
	case RemoteSkipForward, RemoteSkipBack, RemoteRate:
		if len(values) != 1 || !positiveRemoteFloat(values[0]) {
			return RemoteCommand{}, fmt.Errorf("%s requires one positive number within range", action)
		}
		field := protowire.Number(5) // skipInterval
		switch action {
		case RemoteSkipForward:
			command = 18
		case RemoteSkipBack:
			command = 19
		case RemoteRate:
			command, field = 20, 6 // playbackRate
		}
		options = protowire.AppendTag(nil, field, protowire.Fixed32Type)
		options = protowire.AppendFixed32(options, math.Float32bits(float32(values[0])))
	case RemoteSeek:
		if len(values) != 1 || values[0] < 0 || math.IsNaN(values[0]) || math.IsInf(values[0], 0) {
			return RemoteCommand{}, fmt.Errorf("%s requires one nonnegative finite position in seconds", action)
		}
		command = 45
		options = protowire.AppendTag(nil, 9, protowire.Fixed64Type) // playbackPosition
		options = protowire.AppendFixed64(options, math.Float64bits(values[0]))
	case RemoteVolumeUp:
		page, usage = 0x0c, 0xe9
	case RemoteVolumeDown:
		page, usage = 0x0c, 0xea
	case RemoteUp:
		page, usage = 0x01, 0x8c
	case RemoteDown:
		page, usage = 0x01, 0x8d
	case RemoteLeft:
		page, usage = 0x01, 0x8b
	case RemoteRight:
		page, usage = 0x01, 0x8a
	case RemoteSelect:
		page, usage = 0x01, 0x89
	case RemoteBack:
		page, usage = 0x01, 0x86
	case RemoteHome:
		page, usage = 0x0c, 0x40
	default:
		return RemoteCommand{}, fmt.Errorf("unknown remote action %q", action)
	}
	if options == nil && len(values) != 0 {
		return RemoteCommand{}, fmt.Errorf("%s takes no argument", action)
	}
	if command == 0 {
		return RemoteCommand{page: page, usage: usage}, nil
	}
	inner := mrpVarint(nil, 1, command)
	if options != nil {
		inner = mrpBytes(inner, 2, options)
	}
	return RemoteCommand{playback: inner}, nil
}

func (r *AppleTVRemote) Send(ctx context.Context, action RemoteAction, values ...float64) error {
	command, err := NewRemoteCommand(action, values...)
	if err != nil {
		return err
	}
	return r.SendCommand(ctx, command)
}

type remotePending struct {
	id       string
	response chan remoteMessage
}

type remoteProtocol struct {
	data      *eventChannel
	sequence  uint64
	done      chan struct{}
	err       error
	failOnce  sync.Once
	commandMu sync.Mutex
	writeMu   sync.Mutex
	pending   atomic.Pointer[remotePending]
}

func (p *remoteProtocol) start(data *eventChannel, sequence uint64) {
	p.data = data
	p.sequence = sequence
	p.done = make(chan struct{})
	go func() { p.fail(p.receive()) }()
}

func (p *remoteProtocol) fail(err error) {
	p.failOnce.Do(func() {
		p.err = err
		close(p.done)
	})
}

func (p *remoteProtocol) initialize(ctx context.Context, pairingID string) error {
	// MRP starts with the HAP controller ID and protocol capabilities.
	info := mrpBytes(nil, 1, []byte(pairingID))
	info = mrpBytes(info, 2, []byte(pairingClientName()))
	info = mrpBytes(info, 5, []byte("org.doubletake"))
	info = mrpVarint(info, 7, 1)   // protocolVersion
	info = mrpVarint(info, 8, 108) // lastSupportedMessageType
	info = mrpVarint(info, 9, 1)   // supportsSystemPairing
	info = mrpVarint(info, 22, 1)  // logicalDeviceCount
	if _, err := p.exchange(ctx, mrpDeviceInfo, 20, info); err != nil {
		return fmt.Errorf("MRP device information: %w", err)
	}
	if err := p.send(mrpSetConnection, 42, mrpVarint(nil, 1, 2), ""); err != nil {
		return fmt.Errorf("MRP connection state: %w", err)
	}
	if _, err := p.exchange(ctx, mrpClientUpdates, 21, nil); err != nil {
		return fmt.Errorf("MRP client updates: %w", err)
	}
	return nil
}

func (r *AppleTVRemote) SendCommand(ctx context.Context, command RemoteCommand) error {
	p := &r.mrp
	p.commandMu.Lock()
	defer p.commandMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if command.playback != nil {
		result, err := p.exchange(ctx, mrpSendCommand, 6, command.playback)
		if err != nil {
			return err
		}
		if result.kind != mrpSendCommandResult || result.commandResult == nil {
			return fmt.Errorf("expected MRP command result, got message type %d", result.kind)
		}
		return checkMRPCommandResult(result.commandResult)
	}
	if command.page == 0 {
		return errors.New("empty remote command")
	}
	// Apple TV expects separate HID press and release events.
	for _, down := range []bool{true, false} {
		if err := p.send(mrpSendHIDEvent, 13, mrpBytes(nil, 1, remoteHIDEvent(command.page, command.usage, down)), ""); err != nil {
			return err
		}
	}
	// A correlated generic reply confirms delivery of the preceding presses.
	_, err := p.exchange(ctx, mrpGeneric, 0, nil)
	return err
}

func remoteHIDEvent(page, usage uint16, down bool) []byte {
	// Serialized IOHID keyboard event. Header and trailer constants describe
	// one keyboard event; the timestamp, usage and key state are per event.
	event := [60]byte{
		16: 1, 24: 2, 28: 0x20, 32: 3, 36: 1, 56: 1,
	}
	binary.LittleEndian.PutUint64(event[:8], uint64(time.Since(appStartTime).Nanoseconds()))
	binary.BigEndian.PutUint16(event[43:45], page)
	binary.BigEndian.PutUint16(event[45:47], usage)
	if down {
		event[48] = 1
	}
	return event[:]
}

func (p *remoteProtocol) exchange(ctx context.Context, kind uint64, extension protowire.Number, inner []byte) (remoteMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return remoteMessage{}, err
	}
	request := &remotePending{id: remoteUUID(), response: make(chan remoteMessage, 1)}
	p.pending.Store(request)
	defer p.pending.Store(nil)
	if err := p.send(kind, extension, inner, request.id); err != nil {
		return remoteMessage{}, err
	}
	select {
	case message := <-request.response:
		if message.errorCode != 0 {
			return remoteMessage{}, fmt.Errorf("Apple TV returned MRP error %d", message.errorCode)
		}
		return message, nil
	case <-p.done:
		return remoteMessage{}, p.err
	case <-ctx.Done():
		return remoteMessage{}, fmt.Errorf("wait for Apple TV response: %w", ctx.Err())
	}
}

type remotePayload struct {
	Params struct {
		Data []byte `plist:"data"`
	} `plist:"params"`
}

func (p *remoteProtocol) send(kind uint64, extension protowire.Number, inner []byte, id string) error {
	message := mrpVarint(nil, 1, kind)
	if id != "" {
		message = mrpBytes(message, 2, []byte(id))
	}
	if extension != 0 {
		message = mrpBytes(message, extension, inner)
	}
	message = mrpBytes(message, 85, []byte(remoteUUID()))
	var payload remotePayload
	payload.Params.Data = protowire.AppendBytes(nil, message)
	body, err := plist.Marshal(payload, plist.BinaryFormat)
	if err != nil {
		return err
	}
	p.sequence++
	return p.writeFrame("sync", "comm", p.sequence, body)
}

func (p *remoteProtocol) writeFrame(kind, command string, sequence uint64, body []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	select {
	case <-p.done:
		return p.err
	default:
	}
	if err := p.data.conn.SetWriteDeadline(time.Now().Add(remoteTimeout)); err != nil {
		return err
	}
	_, err := p.data.Write(remoteFrame(kind, command, sequence, body))
	if err != nil {
		p.fail(err)
	}
	return err
}

func remoteFrame(kind, command string, sequence uint64, body []byte) []byte {
	frame := make([]byte, dataStreamHeaderSize+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)))
	copy(frame[4:16], kind)
	copy(frame[16:20], command)
	binary.BigEndian.PutUint64(frame[20:28], sequence)
	copy(frame[32:], body)
	return frame
}

func (p *remoteProtocol) receive() error {
	for {
		frame, err := readDataStreamFrame(p.data)
		if err != nil {
			return fmt.Errorf("read Apple TV DataStream: %w", err)
		}
		if string(frame.messageType[:]) == "sync" {
			if err := p.writeFrame("rply", "", frame.replyToken, nil); err != nil {
				return err
			}
		}
		if len(frame.payload) == 0 {
			continue
		}
		var payload remotePayload
		if _, err := plist.Unmarshal(frame.payload, &payload); err != nil {
			return fmt.Errorf("decode Apple TV DataStream payload: %w", err)
		}
		messages := payload.Params.Data
		for len(messages) > 0 {
			wire := messages
			if messages[0] == 0x08 {
				// ConfigureConnection can arrive as a bare protobuf whose
				// first tag is the message type.
				messages = nil
			} else {
				var n int
				wire, n = protowire.ConsumeBytes(messages)
				if n < 0 {
					return protowire.ParseError(n)
				}
				messages = messages[n:]
			}
			message, err := parseRemoteMessage(wire)
			if err != nil {
				return err
			}
			if request := p.pending.Load(); request != nil && message.id == request.id {
				select {
				case request.response <- message:
				default:
				}
			}
		}
	}
}

type remoteMessage struct {
	kind, errorCode uint64
	id              string
	commandResult   []byte
}

func parseRemoteMessage(wire []byte) (remoteMessage, error) {
	var m remoteMessage
	for len(wire) > 0 {
		field, kind, n := protowire.ConsumeTag(wire)
		if n < 0 {
			return m, protowire.ParseError(n)
		}
		wire = wire[n:]
		n = protowire.ConsumeFieldValue(field, kind, wire)
		if n < 0 {
			return m, protowire.ParseError(n)
		}
		switch {
		case field == 1 && kind == protowire.VarintType:
			m.kind, _ = protowire.ConsumeVarint(wire)
		case field == 2 && kind == protowire.BytesType:
			id, _ := protowire.ConsumeBytes(wire)
			m.id = string(id)
		case field == 4 && kind == protowire.VarintType:
			m.errorCode, _ = protowire.ConsumeVarint(wire)
		case field == 7 && kind == protowire.BytesType:
			m.commandResult, _ = protowire.ConsumeBytes(wire)
		}
		wire = wire[n:]
	}
	if m.kind == 0 {
		return m, errors.New("MRP message has no type")
	}
	return m, nil
}

// MRSendCommandResultMessage can report errors directly or in commandResult.
// Each nested status has a separate type field (2), which isn't an error.
type mrpResultFields struct {
	sendError, status, child protowire.Number
}

func checkMRPCommandResult(wire []byte) error {
	return checkMRPResultFields(wire, []mrpResultFields{
		{sendError: 1, status: 2, child: 6}, // MRSendCommandResultMessage
		{sendError: 2, child: 3},            // MRSendCommandResult
		{status: 1},                         // MRSendCommandResultStatus
	})
}

func checkMRPResultFields(wire []byte, schema []mrpResultFields) error {
	fields := schema[0]
	for len(wire) > 0 {
		field, kind, n := protowire.ConsumeTag(wire)
		if n < 0 {
			return protowire.ParseError(n)
		}
		wire = wire[n:]
		n = protowire.ConsumeFieldValue(field, kind, wire)
		if n < 0 {
			return protowire.ParseError(n)
		}
		switch {
		case field == fields.child && kind == protowire.BytesType:
			child, _ := protowire.ConsumeBytes(wire)
			if err := checkMRPResultFields(child, schema[1:]); err != nil {
				return err
			}
		case field == fields.sendError && kind == protowire.VarintType:
			if code, _ := protowire.ConsumeVarint(wire); code != 0 {
				reasons := [...]string{"", "application not found", "connection failed", "ignored",
					"could not launch application", "timed out", "origin does not exist", "invalid options",
					"no command handlers", "application not installed", "not supported"}
				if code < uint64(len(reasons)) {
					return fmt.Errorf("Apple TV rejected playback command: %s", reasons[code])
				}
				return fmt.Errorf("Apple TV rejected playback command (MRP send error %d)", code)
			}
		case field == fields.status && kind == protowire.VarintType:
			if status, _ := protowire.ConsumeVarint(wire); status != 0 {
				return fmt.Errorf("Apple TV rejected playback command (MRP handler status %d)", status)
			}
		}
		wire = wire[n:]
	}
	return nil
}

func mrpVarint(dst []byte, field protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(dst, field, protowire.VarintType), value)
}

func mrpBytes(dst []byte, field protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(dst, field, protowire.BytesType), value)
}
