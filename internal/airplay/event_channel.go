package airplay

import (
	"bufio"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

const (
	eventFrameSizeLimit  = 1024
	eventHeaderSizeLimit = 16 * 1024
	eventBodySizeLimit   = 1024 * 1024
)

// eventChannel is the persistent RTSP connection opened to the eventPort in a
// SETUP response. Its encryption state is independent of the control channel.
type eventChannel struct {
	conn        net.Conn
	readCipher  cipher.AEAD
	writeCipher cipher.AEAD
	readNonce   uint64
	writeNonce  uint64
	readBuf     []byte
	writeMu     sync.Mutex
}

// newEventChannel constructs the sender side of the receiver's event channel.
// The event transport intentionally reverses the normal control-channel key
// direction: receiver commands use the Events-Write key and sender responses
// use the Events-Read key.
func newEventChannel(conn net.Conn, encrypted bool, sharedSecret []byte) (*eventChannel, error) {
	if conn == nil {
		return nil, fmt.Errorf("event connection is nil")
	}
	channel := &eventChannel{conn: conn}
	if !encrypted {
		return channel, nil
	}
	if len(sharedSecret) == 0 {
		return nil, fmt.Errorf("encrypted event channel has no pair-verify shared secret")
	}

	readKey := hkdfSHA512(sharedSecret, []byte("Events-Salt"), []byte("Events-Write-Encryption-Key"), chacha20poly1305.KeySize)
	writeKey := hkdfSHA512(sharedSecret, []byte("Events-Salt"), []byte("Events-Read-Encryption-Key"), chacha20poly1305.KeySize)
	var err error
	channel.readCipher, err = chacha20poly1305.New(readKey)
	if err != nil {
		return nil, fmt.Errorf("create event read cipher: %w", err)
	}
	channel.writeCipher, err = chacha20poly1305.New(writeKey)
	if err != nil {
		return nil, fmt.Errorf("create event write cipher: %w", err)
	}
	return channel, nil
}

func (c *AirPlayClient) connectEventChannel(ctx context.Context, port int, clock *mediaClock, keyFrames chan<- struct{}) (net.Conn, error) {
	return c.connectEventRequests(ctx, port, func(request eventRequest, receivedAt time.Time) error {
		return handleEventRequest(request, clock, keyFrames, receivedAt)
	})
}

func (c *AirPlayClient) connectEventRequests(ctx context.Context, port int, handle func(eventRequest, time.Time) error) (net.Conn, error) {
	if port <= 0 {
		return nil, nil
	}
	channel, err := c.dialEventChannel(ctx, port)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := serveEventRequests(ctx, channel, handle); err != nil {
			dbg("[EVENT] channel failed: %v", err)
			_ = channel.conn.Close()
		}
	}()
	return channel.conn, nil
}

func (c *AirPlayClient) dialEventChannel(ctx context.Context, port int) (*eventChannel, error) {
	address := net.JoinHostPort(c.sessionPeerHost(), strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial event channel %s: %w", address, err)
	}

	var sharedSecret []byte
	if c.PairKeys != nil {
		sharedSecret = c.PairKeys.SharedSecret
	}
	channel, err := newEventChannel(conn, c.encrypted, sharedSecret)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	dbg("[EVENT] connected to receiver event port %s (encrypted=%t)", address, c.encrypted)
	return channel, nil
}

// Read exposes the decrypted event stream. HAP frame boundaries are not RTSP
// message boundaries, so unread plaintext is retained for the next call.
func (c *eventChannel) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if c.readCipher == nil {
		return c.conn.Read(dst)
	}
	if len(c.readBuf) == 0 {
		var sizeBytes [2]byte
		if _, err := io.ReadFull(c.conn, sizeBytes[:]); err != nil {
			return 0, fmt.Errorf("read event frame size: %w", err)
		}
		size := int(binary.LittleEndian.Uint16(sizeBytes[:]))
		if size < 1 || size > eventFrameSizeLimit {
			return 0, fmt.Errorf("invalid event frame size %d", size)
		}

		sealed := make([]byte, size+c.readCipher.Overhead())
		if _, err := io.ReadFull(c.conn, sealed); err != nil {
			return 0, fmt.Errorf("read event frame payload: %w", err)
		}
		nonce := nonceBytes(c.readNonce)
		plain, err := c.readCipher.Open(nil, nonce, sealed, sizeBytes[:])
		if err != nil {
			return 0, fmt.Errorf("decrypt event frame %d: %w", c.readNonce, err)
		}
		c.readNonce++
		c.readBuf = plain
	}

	n := copy(dst, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

// Write sends one logical plaintext buffer, splitting it into HAP frames as
// needed while holding the nonce sequence across the complete write.
func (c *eventChannel) Write(plain []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeCipher == nil {
		length := len(plain)
		if err := writeAll(c.conn, plain); err != nil {
			return 0, err
		}
		return length, nil
	}

	written := 0
	for len(plain) > 0 {
		chunk := plain
		if len(chunk) > eventFrameSizeLimit {
			chunk = chunk[:eventFrameSizeLimit]
		}

		var sizeBytes [2]byte
		binary.LittleEndian.PutUint16(sizeBytes[:], uint16(len(chunk)))
		frame := append([]byte(nil), sizeBytes[:]...)
		frame = c.writeCipher.Seal(frame, nonceBytes(c.writeNonce), chunk, sizeBytes[:])
		if err := writeAll(c.conn, frame); err != nil {
			return written, fmt.Errorf("write event frame %d: %w", c.writeNonce, err)
		}
		c.writeNonce++

		written += len(chunk)
		plain = plain[len(chunk):]
	}
	return written, nil
}

type eventRequest struct {
	method      string
	path        string
	cseq        uint64
	contentType string
	streamID    string
	sessionID   string
	bodyLength  int
	body        []byte
}

func readEventRequest(reader *bufio.Reader, protocol string) (eventRequest, error) {
	requestLine, used, err := readEventLine(reader, eventHeaderSizeLimit)
	if err != nil {
		return eventRequest{}, err
	}
	parts := strings.Fields(requestLine)
	if len(parts) != 3 || parts[2] != protocol {
		return eventRequest{}, fmt.Errorf("invalid event request line %q", requestLine)
	}

	request := eventRequest{
		method: parts[0],
		path:   parts[1],
	}
	contentLength := 0
	hasCSeq := false
	for {
		line, size, err := readEventLine(reader, eventHeaderSizeLimit-used)
		if err != nil {
			return eventRequest{}, err
		}
		used += size
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return eventRequest{}, fmt.Errorf("invalid event header %q", line)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		switch name {
		case "content-length":
			contentLength, err = strconv.Atoi(value)
			if err != nil || contentLength < 0 || contentLength > eventBodySizeLimit {
				return eventRequest{}, fmt.Errorf("invalid event content length %q", value)
			}
		case "cseq":
			request.cseq, err = strconv.ParseUint(value, 10, 64)
			if err != nil {
				return eventRequest{}, fmt.Errorf("invalid event CSeq %q", value)
			}
			hasCSeq = true
		case "x-apple-streamid":
			request.streamID = value
		case "x-apple-session-id":
			request.sessionID = value
		case "content-type":
			request.contentType = value
		}
	}
	if protocol == "RTSP/1.0" && !hasCSeq {
		return eventRequest{}, fmt.Errorf("event request omitted CSeq")
	}

	request.bodyLength = contentLength
	if contentLength > 0 {
		request.body = make([]byte, contentLength)
		if _, err := io.ReadFull(reader, request.body); err != nil {
			return eventRequest{}, fmt.Errorf("read event body: %w", err)
		}
	}
	return request, nil
}

// readEventLine reads one CRLF-terminated line without allowing bufio to grow
// an unbounded allocation for malformed input. The returned size includes CRLF.
func readEventLine(reader *bufio.Reader, limit int) (string, int, error) {
	if limit <= 0 {
		return "", 0, fmt.Errorf("event headers exceed %d bytes", eventHeaderSizeLimit)
	}
	var data []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(data)+len(fragment) > limit {
			return "", 0, fmt.Errorf("event headers exceed %d bytes", eventHeaderSizeLimit)
		}
		data = append(data, fragment...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", 0, err
		}
	}
	if len(data) < 2 || data[len(data)-2] != '\r' {
		return "", 0, fmt.Errorf("event header line is not CRLF terminated")
	}
	return string(data[:len(data)-2]), len(data), nil
}

func handleEventRequest(request eventRequest, clock *mediaClock, keyFrames chan<- struct{}, receivedAt time.Time) error {
	return handleMirrorEvent(request, clock, keyFrames, receivedAt, nil)
}

// AirPlay's dvlc event reports a normalized slider, independently of mute.
// Keep just the latest state. Event acknowledgments must never wait for a
// volume request on the control connection, even when the TV sends the event
// before replying to that request.
type receiverVolumeEvents struct {
	mu      sync.Mutex
	pending *receiverVolumeUpdate
}

type receiverVolumeUpdate struct {
	db             float64
	muted, hasMute bool
}

func (v *receiverVolumeEvents) receive(command map[string]any) error {
	modern, _ := command["modernMediaRemoteCommand"].(string)
	if modern != "" || command["value"] != "dvlc" {
		return nil
	}
	slider, ok := plistNumericValue(command["volume"])
	if !ok || math.IsNaN(slider) || slider < 0 || slider > 1 {
		return errors.New("invalid device volume slider")
	}
	muted, hasMute := command["isMuted"].(bool)
	if _, present := command["isMuted"]; present && !hasMute {
		return errors.New("invalid device mute state")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !hasMute && v.pending != nil {
		muted, hasMute = v.pending.muted, v.pending.hasMute
	}
	v.pending = &receiverVolumeUpdate{db: airPlayMinimumVolumeDB * (1 - slider), muted: muted, hasMute: hasMute}
	return nil
}

func (v *receiverVolumeEvents) take() *receiverVolumeUpdate {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	update := v.pending
	v.pending = nil
	return update
}

// Keep event snapshots independent of the RTSP client's setup and pairing state.
// The event reader can run concurrently with /info and the capture worker.
type mirrorEvents struct {
	volume                    receiverVolumeEvents
	session                   *MirrorSession
	failure                   error
	mu                        sync.Mutex
	info                      *ReceiverInfo
	pending                   map[string]any
	prepared                  bool
	displayChanged            bool
	targetWidth, targetHeight int
}

// ErrPlaybackPrevented indicates that the receiver explicitly revoked playback.
var ErrPlaybackPrevented = errors.New("receiver prevented AirPlay playback")

// Apple treats the DACP prevent-playback command as an endpoint failure.
// A later allow command does not restart the interrupted media session.
func handleMediaSessionEvent(command map[string]any, fail func(error)) (bool, error) {
	switch command["type"] {
	case "handleSessionDowngrade":
		failure, err := sessionDowngrade(command)
		if err != nil {
			return true, err
		}
		fail(failure)
		return true, nil
	case "sendMediaRemoteCommand":
		modern, _ := command["modernMediaRemoteCommand"].(string)
		if modern == "" && command["value"] == "pbpr" {
			fail(ErrPlaybackPrevented)
			return true, nil
		}
	}
	return false, nil
}

// SessionDowngradeError reports loss of the media session. A receiver can
// keep a separate remote control session alive after it stops rendering.
type SessionDowngradeError struct{ ReasonCode int }

func (e *SessionDowngradeError) Error() string {
	return fmt.Sprintf("receiver downgraded the AirPlay media session (reason %d)", e.ReasonCode)
}

func sessionDowngrade(command map[string]any) (*SessionDowngradeError, error) {
	reason, ok := plistNumericValue(command["reasonCode"])
	if !ok || reason < 0 || reason > 0x7fffffff || float64(int(reason)) != reason {
		return nil, errors.New("invalid session downgrade reasonCode")
	}
	return &SessionDowngradeError{ReasonCode: int(reason)}, nil
}

func (e *mirrorEvents) fail(failure error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failure == nil {
		e.failure = failure
		if e.session != nil {
			e.session.failStream(failure)
		}
	}
}

func (e *mirrorEvents) activate(session *MirrorSession) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failure != nil {
		return e.failure
	}
	e.session = session
	return nil
}

func (e *mirrorEvents) prepare(base *ReceiverInfo) (*ReceiverInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.failure != nil {
		return nil, e.failure
	}
	info, err := mergedReceiverInfo(base, e.pending, "")
	if err == nil {
		e.info = info
		e.prepared = true
		e.pending = nil
	}
	return info, err
}

func (e *mirrorEvents) update(fields map[string]any) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	info, err := mergedReceiverInfo(e.info, fields, "")
	if err != nil {
		return err
	}
	if _, ok := fields["displays"]; ok {
		w, h := info.DisplaySize()
		if w <= 0 || h <= 0 || w > 65535 || h > 65535 {
			return errors.New("invalid event display dimensions")
		}
	}
	if !e.prepared {
		if e.pending == nil {
			e.pending = make(map[string]any)
		}
		for k, v := range fields {
			switch k {
			case "displays", "features", "featuresEx", "receiverHDRCapability",
				"supportedFormats", "supportedAudioFormatsExtended", "sourceVersion":
				e.pending[k] = v
			}
		}
	} else {
		if _, ok := fields["displays"]; ok {
			e.displayChanged = true
		}
		e.info = info
	}
	return nil
}

// Receiver snapshots are replaced on update, so a stream can retain the
// capabilities it negotiated even if later events change the endpoint.
func (e *mirrorEvents) streamInfo(fallback *ReceiverInfo) (*ReceiverInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.prepared {
		return e.info, e.failure
	}
	return fallback, e.failure
}

func (e *mirrorEvents) maxFPS() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.info != nil && len(e.info.Displays) > 0 {
		return int(e.info.Displays[0].MaxFPS)
	}
	return 0
}

func handleMirrorEvent(request eventRequest, clock *mediaClock, keyFrames chan<- struct{}, receivedAt time.Time, events *mirrorEvents) error {
	if (events == nil && clock == nil && keyFrames == nil) || request.method != "POST" || request.path != "/command" || len(request.body) == 0 {
		return nil
	}
	mediaType, _, _ := strings.Cut(request.contentType, ";")
	if mediaType != "" && !strings.EqualFold(strings.TrimSpace(mediaType), "application/x-apple-binary-plist") {
		return nil
	}

	var command map[string]interface{}
	if _, err := plist.Unmarshal(request.body, &command); err != nil {
		return fmt.Errorf("decode event command: %w", err)
	}
	if events != nil {
		if handled, err := handleMediaSessionEvent(command, events.fail); handled {
			return err
		}
	}
	commandType, _ := command["type"].(string)
	switch commandType {
	case "sendMediaRemoteCommand":
		if events != nil {
			return events.volume.receive(command)
		}
		return nil
	case "updateDisplayInfo", "updateInfo":
		if events == nil {
			return nil
		}
		fields, _ := command["value"].(map[string]any)
		if commandType == "updateDisplayInfo" {
			displays, _ := command["displays"].([]any)
			if len(displays) != 1 {
				return errors.New("updateDisplayInfo requires one display")
			}
			fields = map[string]any{"displays": displays}
		}
		if fields == nil {
			return errors.New("updateInfo omitted value dictionary")
		}
		if err := events.update(fields); err != nil {
			return err
		}
		if _, changed := fields["displays"]; !changed {
			return nil
		}
		fallthrough
	case "forceKeyFrame":
		select {
		case keyFrames <- struct{}{}:
		default:
		}
	case "updateTimingPeerInfo":
		if clock == nil {
			return nil
		}
		peer, ok := command["value"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("updateTimingPeerInfo omitted value dictionary")
		}
		return clock.updateTimingPeerInfo(peer, receivedAt)
	}
	return nil
}

// serveEventRequests acknowledges receiver-to-sender commands until teardown.
// Command decoding is deliberately best-effort: Apple receivers expect a 200
// acknowledgement even when a command is irrelevant to this sender.
func serveEventRequests(ctx context.Context, channel *eventChannel, handle func(eventRequest, time.Time) error) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = channel.conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	reader := bufio.NewReaderSize(channel, 4096)
	for {
		request, err := readEventRequest(reader, "RTSP/1.0")
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		receivedAt := time.Now()

		dbg("[EVENT] <- %s %s CSeq=%d body=%d", request.method, request.path, request.cseq, request.bodyLength)
		if handle != nil {
			if err := handle(request, receivedAt); err != nil {
				dbg("[EVENT] command ignored: %v", err)
			}
		}

		response := fmt.Sprintf("RTSP/1.0 200 OK\r\nCSeq: %d\r\nContent-Length: 0\r\n\r\n", request.cseq)
		if _, err := channel.Write([]byte(response)); err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("write event response: %w", err)
		}
		dbg("[EVENT] -> 200 CSeq=%d", request.cseq)
	}
}
