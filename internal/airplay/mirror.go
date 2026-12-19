package airplay

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"howett.net/plist"
)

const (
	timingProtocolNTP          = "NTP"
	timingProtocolPTP          = "PTP"
	sessionInfoFallbackTimeout = 3 * time.Second

	airPlaySourceVersion = "980.71.1"

	failedMirrorSetupTeardownTimeout = 2 * time.Second
	asyncPTPClockWaitTimeout         = 2 * time.Second
	// senderPTPClockLockTimeout bounds the wait for a receiver to lock to the
	// sender grandmaster; WaitPeerReady itself needs ptpClockLockInterval.
	senderPTPClockLockTimeout    = 6 * time.Second
	receiverVolumeRequestTimeout = 3 * time.Second

	airPlayDefaultVolumeDB = -20.0
	airPlayQuietVolumeDB   = -27.0
	airPlayMutedVolumeDB   = -144.0
	airPlayMinimumVolumeDB = -30.0
)

type initialVolumeAdjustment uint8

const (
	initialVolumeAdjustmentInvalid initialVolumeAdjustment = 1 << iota
	initialVolumeAdjustmentQuiet
	initialVolumeAdjustmentLoud
	// endpointdelegate_getInitialVolumeDBAndIsMuted also returns this flag
	// for its generic receiver policy. Apple resends volume on engagement even
	// when the reported value needs no numerical correction.
	initialVolumeResendOnStart initialVolumeAdjustment = 1 << 4
)

func (a initialVolumeAdjustment) String() string {
	switch a {
	case 0:
		return "none"
	case initialVolumeAdjustmentInvalid:
		return "invalid"
	case initialVolumeAdjustmentQuiet:
		return "quiet"
	case initialVolumeAdjustmentLoud:
		return "loud"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

type receiverVolumeState struct {
	volumeDB      float64
	muted         bool
	known         bool
	adjusted      bool
	source        string
	family        string
	adjustment    initialVolumeAdjustment
	resendOnStart bool
}

func (s receiverVolumeState) needsInitialSend() bool {
	return s.known && (s.adjusted || s.muted || s.resendOnStart)
}

func receiverVolumeFromInfo(info *ReceiverInfo) receiverVolumeState {
	if info == nil || !info.InitialVolumeKnown {
		return receiverVolumeState{volumeDB: airPlayDefaultVolumeDB, source: "missing initialVolume"}
	}
	return receiverVolumeState{
		volumeDB: info.InitialVolume,
		muted:    info.InitialMutedKnown && info.InitialMuted,
		known:    true,
		source:   "GET /info",
	}
}

func initialVolumeAdjustmentPolicy(info *ReceiverInfo) (string, initialVolumeAdjustment) {
	model := ""
	manufacturer := ""
	if info != nil {
		model = strings.ToLower(strings.TrimSpace(info.Model))
		manufacturer = strings.ToLower(strings.TrimSpace(info.Manufacturer))
	}

	// This is the family order used by
	// endpointdelegate_getInitialVolumeDBAndIsMuted. Apple's endpoint
	// description derives the first three from device subtype, with these model
	// prefixes as its fallback. ThirdPartyTVFamily is feature 49 on a receiver
	// identified as third-party by feature 26 or 51.
	switch {
	case strings.HasPrefix(model, "audioaccessory"):
		return "Apple audio accessory", initialVolumeAdjustmentInvalid
	case strings.HasPrefix(model, "appletv"):
		// A normal, non-clustered Apple TV supports invalid and quiet fixes.
		return "Apple TV", initialVolumeAdjustmentInvalid | initialVolumeAdjustmentQuiet
	case strings.HasPrefix(model, "airport"):
		return "AirPort Express", initialVolumeAdjustmentInvalid | initialVolumeAdjustmentQuiet
	case strings.HasPrefix(manufacturer, "apple"):
		return "Apple receiver", initialVolumeAdjustmentInvalid
	case info != nil && info.isThirdPartyReceiver() && info.HasFeature(featureThirdPartyTVFamily):
		return "third-party TV", initialVolumeAdjustmentInvalid
	default:
		return "unclassified receiver", initialVolumeAdjustmentInvalid | initialVolumeAdjustmentQuiet | initialVolumeAdjustmentLoud | initialVolumeResendOnStart
	}
}

func applyInitialVolumeHeuristics(info *ReceiverInfo, state receiverVolumeState) receiverVolumeState {
	family, supported := initialVolumeAdjustmentPolicy(info)
	state.family = family
	state.resendOnStart = supported&initialVolumeResendOnStart != 0

	adjustment := initialVolumeAdjustment(0)
	targetDB := state.volumeDB
	if !state.known || math.IsNaN(state.volumeDB) || math.IsInf(state.volumeDB, 0) {
		adjustment = initialVolumeAdjustmentInvalid
		targetDB = airPlayDefaultVolumeDB
	} else {
		// Apple converts the float to an integer before classifying it. That
		// makes (-1, 0] a zero/loud value, while values whose truncated integer
		// is -30 or lower are overly quiet.
		integerDB := math.Trunc(state.volumeDB)
		switch {
		case integerDB >= 0:
			adjustment = initialVolumeAdjustmentLoud
			targetDB = airPlayDefaultVolumeDB
		case integerDB <= airPlayMinimumVolumeDB:
			adjustment = initialVolumeAdjustmentQuiet
			targetDB = airPlayQuietVolumeDB
		}
	}

	state.adjustment = adjustment
	if adjustment != 0 && supported&adjustment != 0 {
		state.volumeDB = targetDB
		state.known = true
		state.adjusted = true
	}
	// A receiver may report only the -144 dB mute sentinel, without a separate
	// isMuted value. Retain a useful unmute level while preserving that state.
	if !state.adjusted && state.known && state.volumeDB == airPlayMutedVolumeDB {
		state.volumeDB = airPlayDefaultVolumeDB
		state.muted = true
	}
	return state
}

func normalizeOutgoingVolume(volumeDB float64) float64 {
	if volumeDB == airPlayMutedVolumeDB {
		return volumeDB
	}
	if math.IsNaN(volumeDB) || math.IsInf(volumeDB, 0) || volumeDB < airPlayMinimumVolumeDB || volumeDB > 0 {
		return airPlayDefaultVolumeDB
	}
	return volumeDB
}

func parseReceiverVolume(body []byte) (float64, error) {
	for _, line := range strings.Split(string(body), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "volume") {
			continue
		}
		volumeDB, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || math.IsNaN(volumeDB) || math.IsInf(volumeDB, 0) {
			return 0, fmt.Errorf("invalid volume value %q", strings.TrimSpace(value))
		}
		return volumeDB, nil
	}
	return 0, errors.New("volume parameter missing from response")
}

func audioVolumeBody(volumeDB float64) []byte {
	return []byte(fmt.Sprintf("volume: %.6f\r\n", volumeDB))
}

var errPTPClockUnavailable = errors.New("receiver did not establish a PTP clock")

// mediaClock maps local monotonic time onto the session's PTP timeline. The
// receiver's X-Apple-RequestReceivedTimestamp is in the same boot-relative
// domain as its PTP Follow_Up timestamps, so no local PTP stack is required
// when the receiver provides the clock. A receiver that accepts PTP without
// advertising a ClockID instead follows this sender's grandmaster (sender).
type mediaClock struct {
	mu              sync.RWMutex
	sender          *sharedPTPClock
	anchorLocal     time.Time
	anchorTimestamp uint64
	timelineID      uint64
	ready           chan struct{}
	readyClosed     bool
}

func (c *mediaClock) configureFromSetup(response map[string]interface{}, headers map[string]string, receivedAt time.Time) error {
	peer, _ := response["timingPeerInfo"].(map[string]interface{})
	timelineID := plistUint64(peer["ClockID"])
	if timelineID == 0 {
		return fmt.Errorf("%w: SETUP response omitted timingPeerInfo.ClockID", errPTPClockUnavailable)
	}

	anchorTimestamp, receivedMillis, processingMillis, err := receiverClockTimestamp(headers)
	if err != nil {
		return fmt.Errorf("%w: receiver clock anchor: %v", errPTPClockUnavailable, err)
	}

	c.mu.Lock()
	c.timelineID = timelineID
	c.anchorLocal = receivedAt
	c.anchorTimestamp = anchorTimestamp
	c.signalReadyLocked()
	c.mu.Unlock()
	dbg("[PTP] receiver clock: timeline=0x%016x anchor=%dms processing=%dms",
		timelineID, receivedMillis, processingMillis)
	return nil
}

// useSenderClock places the session on this sender's grandmaster timeline.
// The receiver's own timestamps are then in a different domain and are no
// longer used to re-anchor the mapping.
func (c *mediaClock) useSenderClock(clock *sharedPTPClock) {
	c.mu.Lock()
	c.sender = clock
	c.timelineID = clock.clockID
	c.anchorLocal = clock.epoch
	c.anchorTimestamp = compactTimestamp(time.Duration(clock.nanosecondsAt(clock.epoch)))
	c.signalReadyLocked()
	c.mu.Unlock()
	dbg("[PTP] sender grandmaster clock: timeline=0x%016x", clock.clockID)
}

func (c *mediaClock) senderClock() *sharedPTPClock {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sender
}

func (c *mediaClock) signalReadyLocked() {
	if c.anchorLocal.IsZero() || c.timelineID == 0 || c.readyClosed {
		return
	}
	if c.ready == nil {
		c.ready = make(chan struct{})
	}
	close(c.ready)
	c.readyClosed = true
}

func (c *mediaClock) readySignal() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready == nil {
		c.ready = make(chan struct{})
	}
	c.signalReadyLocked()
	return c.ready
}

func (c *mediaClock) waitUntilReady(ctx context.Context, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c.readySignal():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("%w: asynchronous timing peer update did not arrive within %v", errPTPClockUnavailable, timeout)
	}
}

func (c *mediaClock) identity() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.timelineID
}

func receiverClockTimestamp(headers map[string]string) (timestamp, receivedMillis, processingMillis uint64, err error) {
	receivedMillis, err = strconv.ParseUint(headers["x-apple-requestreceivedtimestamp"], 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid X-Apple-RequestReceivedTimestamp %q", headers["x-apple-requestreceivedtimestamp"])
	}
	processingMillis, err = strconv.ParseUint(headers["x-apple-processingtime"], 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid X-Apple-ProcessingTime %q", headers["x-apple-processingtime"])
	}
	maxMillis := uint64(math.MaxInt64 / int64(time.Millisecond))
	if receivedMillis > maxMillis || processingMillis > maxMillis-receivedMillis {
		return 0, 0, 0, fmt.Errorf("receiver timestamp is out of range")
	}
	return compactTimestamp(time.Duration(receivedMillis+processingMillis) * time.Millisecond), receivedMillis, processingMillis, nil
}

func (c *mediaClock) reanchor(headers map[string]string, receivedAt time.Time) error {
	if c.senderClock() != nil {
		return nil
	}
	anchorTimestamp, _, _, err := receiverClockTimestamp(headers)
	if err != nil {
		return err
	}
	c.mu.Lock()
	// A feedback response carries the receiver's earlier request/processing
	// timestamp but is observed only when the response reaches us. Network delay
	// can therefore make a fresh sample appear older than the mapping already in
	// use. Never move the shared clock backwards: audio and video must observe the
	// same continuous timeline instead of relying on video-only packet clamping.
	if !c.anchorLocal.IsZero() && !receivedAt.Before(c.anchorLocal) {
		projected := c.anchorTimestamp + compactTimestamp(receivedAt.Sub(c.anchorLocal))
		if anchorTimestamp < projected {
			anchorTimestamp = projected
		}
	}
	c.anchorTimestamp = anchorTimestamp
	c.anchorLocal = receivedAt
	c.mu.Unlock()
	return nil
}

// updateTimingPeerInfo switches to a newly advertised PTP timeline without
// introducing a timestamp discontinuity. Event-channel timing updates contain
// only peer metadata (not a receiver timestamp), so carry an existing estimate
// forward or establish the initial mapping from local boot time.
func (c *mediaClock) updateTimingPeerInfo(peer map[string]interface{}, receivedAt time.Time) error {
	if clock := c.senderClock(); clock != nil {
		// This sender is the session's grandmaster; its timeline does not change.
		dbg("[PTP] ignoring event timing peer update while serving timeline 0x%016x", clock.clockID)
		return nil
	}
	timelineID := plistUint64(peer["ClockID"])
	if timelineID == 0 {
		return fmt.Errorf("updateTimingPeerInfo omitted ClockID")
	}

	localNow := time.Now()
	localTimestamp := compactTimestamp(bootRelativeNow())
	if receivedAt.IsZero() {
		receivedAt = localNow
	}

	c.mu.Lock()
	previousTimeline := c.timelineID
	if c.anchorLocal.IsZero() {
		c.anchorLocal = receivedAt
		if timestamp, ok := addTimestampDuration(localTimestamp, receivedAt.Sub(localNow)); ok {
			c.anchorTimestamp = timestamp
		} else {
			c.anchorLocal = localNow
			c.anchorTimestamp = localTimestamp
		}
	} else if !receivedAt.Before(c.anchorLocal) {
		c.anchorTimestamp += compactTimestamp(receivedAt.Sub(c.anchorLocal))
		c.anchorLocal = receivedAt
	}
	c.timelineID = timelineID
	c.signalReadyLocked()
	c.mu.Unlock()

	dbg("[PTP] event timing peer update: timeline=0x%016x (was 0x%016x)", timelineID, previousTimeline)
	return nil
}

func (c *mediaClock) now(bias time.Duration) (timestamp, timelineID uint64, ok bool) {
	c.mu.RLock()
	anchorLocal := c.anchorLocal
	anchorTimestamp := c.anchorTimestamp
	timelineID = c.timelineID
	c.mu.RUnlock()
	if anchorLocal.IsZero() || timelineID == 0 {
		return 0, 0, false
	}
	return anchorTimestamp + compactTimestamp(time.Since(anchorLocal)+bias), timelineID, true
}

// at maps a local monotonic capture time onto the receiver's PTP timeline.
// Unlike now, it preserves time spent in capture, scaling, and encoding.
func (c *mediaClock) at(local time.Time, bias time.Duration) (timestamp, timelineID uint64, ok bool) {
	c.mu.RLock()
	anchorLocal := c.anchorLocal
	anchorTimestamp := c.anchorTimestamp
	timelineID = c.timelineID
	c.mu.RUnlock()
	if local.IsZero() || anchorLocal.IsZero() || timelineID == 0 {
		return 0, 0, false
	}
	timestamp, ok = addTimestampDuration(anchorTimestamp, local.Sub(anchorLocal)+bias)
	return timestamp, timelineID, ok
}

func addTimestampDuration(timestamp uint64, delta time.Duration) (uint64, bool) {
	if delta >= 0 {
		addition := compactTimestamp(delta)
		if addition > ^uint64(0)-timestamp {
			return 0, false
		}
		return timestamp + addition, true
	}
	subtraction := compactTimestamp(-delta)
	if subtraction > timestamp {
		return 0, false
	}
	return timestamp - subtraction, true
}

// MirrorSession manages an active screen mirroring session.
type MirrorSession struct {
	client      *AirPlayClient
	dataConn    net.Conn
	dataMu      sync.Mutex // protects writes to dataConn
	eventConn   net.Conn
	timingConn  net.PacketConn
	cancel      context.CancelFunc
	closeOnce   sync.Once
	workers     sync.WaitGroup
	closeErr    error
	streamDone  chan struct{}
	streamOnce  sync.Once
	streamErrMu sync.Mutex
	streamErr   error
	DataPort    int
	videoWidth  int
	videoHeight int
	videoCodec  VideoCodec
	sessionURI  string // RTSP session URI for TEARDOWN

	streamCipher       func([]byte) []byte // AES-CTR encryption
	chachaCipher       cipher.AEAD         // ChaCha20-Poly1305 AEAD (nil = use AES-CTR)
	chachaNonce        uint64              // per-frame nonce counter
	frameSeq           uint32
	lastFrameTimestamp uint64
	lastSlowWriteLog   time.Time
	firstFrameSent     chan struct{} // closed after first video frame is sent
	latePTSReported    bool
	timestampBias      time.Duration
	frameClockNow      func() time.Time
	timingProtocol     string
	mediaClock         *mediaClock
	releasePTPClock    func() // releases a sender grandmaster, if the session uses one

	// Audio
	audioStream           *AudioStream
	mediaDataConn         net.Conn
	noAudio               bool
	receiverVolumeDB      float64
	receiverVolumeDBKnown bool
	receiverVolumeMu      sync.Mutex
	receiverMuted         bool
}

type mirrorSetupRequest struct {
	deviceID          string
	sessionUUID       string
	sourceVersion     string
	timingProtocol    string
	timingPort        int
	timingPeerID      string
	timingPeerAddress string
	name              string
}

func (r mirrorSetupRequest) sessionPlist() map[string]interface{} {
	request := map[string]interface{}{
		"deviceID":                 r.deviceID,
		"macAddress":               r.deviceID,
		"sessionUUID":              r.sessionUUID,
		"sourceVersion":            r.sourceVersion,
		"isScreenMirroringSession": true,
		"timingProtocol":           r.timingProtocol,
		"osBuildVersion":           "13F69",
		"model":                    "Linux",
		"name":                     r.name,
	}
	if r.timingProtocol == timingProtocolNTP {
		request["timingPort"] = int64(r.timingPort)
	} else if r.timingProtocol == timingProtocolPTP {
		peer := map[string]interface{}{
			"ID":                                r.timingPeerID,
			"SupportsClockPortMatchingOverride": true,
			"DeviceType":                        int64(0),
			"Addresses":                         []interface{}{r.timingPeerAddress},
		}
		request["timingPeerInfo"] = peer
		request["timingPeerList"] = []interface{}{peer}
	}
	return request
}

func (r mirrorSetupRequest) controlPlist() map[string]interface{} {
	request := r.sessionPlist()
	request["updateSessionRequest"] = false
	// Combine GET /info with the control SETUP because display metadata may not
	// exist until this request creates the media session. The receiver returns
	// that ordinary info dictionary under the SETUP response's "info" key before
	// any media stream is configured.
	request["combinedGetInfoWithControlSetup"] = true
	return request
}

func (r mirrorSetupRequest) legacyStreamPlist(stream map[string]interface{}) map[string]interface{} {
	request := r.sessionPlist()
	request["streams"] = []interface{}{stream}
	return request
}

func streamOnlyPlist(stream map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"streams": []interface{}{stream},
	}
}

func clonePlistMap(source map[string]interface{}) map[string]interface{} {
	clone := make(map[string]interface{}, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func setupShapeRejected(err error) bool {
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	switch statusErr.StatusCode {
	case 400, 406, 415, 455, 501:
		return true
	default:
		return false
	}
}

// setupOrderRejected is deliberately narrower than descriptor negotiation.
// These protocol statuses are the bounded evidence used for one transition to
// media-first ordering. A generic server failure, authentication challenge, or
// transport error is not evidence that changing the ordering is valid.
func setupOrderRejected(err error) bool {
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	switch statusErr.StatusCode {
	case 400, 405, 406, 415, 455, 501:
		return true
	default:
		return false
	}
}

func audioLayoutName(layout audioConnectionLayout) string {
	if layout == audioLayoutStreamConnections {
		return "streamConnections"
	}
	return "controlPort"
}

func (c *AirPlayClient) requestSetup(uri, phase string, request map[string]interface{}) (map[string]interface{}, map[string]string, time.Time, bool, bool, error) {
	body, err := plist.Marshal(request, plist.BinaryFormat)
	if err != nil {
		return nil, nil, time.Time{}, false, true, fmt.Errorf("marshal %s SETUP: %w", phase, err)
	}
	responseBody, headers, err := c.rtspRequest("SETUP", uri, "application/x-apple-binary-plist", body, nil)
	receivedAt := time.Now()
	if err != nil {
		return nil, nil, receivedAt, false, !hasIncompleteResponse(err), fmt.Errorf("%s SETUP: %w", phase, err)
	}
	var response map[string]interface{}
	if _, err := plist.Unmarshal(responseBody, &response); err != nil {
		// The receiver accepted this SETUP even though its response body was not
		// usable. The caller must still release the session it just created.
		return nil, headers, receivedAt, true, true, fmt.Errorf("unmarshal %s SETUP response: %w", phase, err)
	}
	dbg("[SETUP] %s response: %+v", phase, response)
	return response, headers, receivedAt, true, true, nil
}

// teardownFailedMirrorSetup releases receiver state created by the first
// accepted SETUP. It has its own short deadline because cleanup must not turn a
// local startup error into another 30-second wait. Any failed cleanup closes
// the control connection: an incomplete response may arrive late, while a
// complete rejection leaves the receiver session's state uncertain.
func (c *AirPlayClient) teardownFailedMirrorSetup(uri string, timeout time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return fmt.Errorf("control connection is nil")
	}
	deadline := time.Now().Add(timeout)
	extraHeaders := map[string]string(nil)
	if authHeader, ok := c.preemptiveAuthHeader("TEARDOWN", uri); ok {
		extraHeaders = map[string]string{"Authorization": authHeader}
	}

	responseHeaders, responseConsumed, err := c.failedSetupTeardownOnce(uri, extraHeaders, deadline)
	if responseConsumed {
		authHeader, retry, authErr := c.digestRetryHeader("TEARDOWN", uri, responseHeaders, err)
		err = authErr
		if retry {
			_, responseConsumed, err = c.failedSetupTeardownOnce(uri, withHeader(extraHeaders, "Authorization", authHeader), deadline)
			c.logIfAuthRejected("TEARDOWN", uri, err)
		}
	}
	if err != nil || !responseConsumed {
		// net.Conn permits Close concurrently with blocked I/O. At this point the
		// request has returned, but closing still isolates an incomplete response or
		// receiver state which the rejected TEARDOWN did not release.
		_ = c.conn.Close()
	}
	return err
}

// failedSetupTeardownOnce is the bounded counterpart of rtspRequestOnce for
// the single cleanup request above. The absolute deadline is shared by a
// possible Digest retry.
func (c *AirPlayClient) failedSetupTeardownOnce(uri string, extraHeaders map[string]string, deadline time.Time) (map[string]string, bool, error) {
	seq := c.cseq.Add(1)
	var request bytes.Buffer
	fmt.Fprintf(&request, "TEARDOWN %s RTSP/1.0\r\n", uri)
	fmt.Fprintf(&request, "CSeq: %d\r\n", seq)
	fmt.Fprintf(&request, "User-Agent: %s\r\n", airPlayUserAgent)
	for key, value := range extraHeaders {
		fmt.Fprintf(&request, "%s: %s\r\n", key, value)
	}
	fmt.Fprintf(&request, "Content-Length: 0\r\n\r\n")

	data := request.Bytes()
	if c.encrypted {
		data = c.encrypt(data)
	}
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return nil, false, fmt.Errorf("set TEARDOWN write deadline: %w", err)
	}
	_, writeErr := c.conn.Write(data)
	clearWriteErr := c.conn.SetWriteDeadline(time.Time{})
	if writeErr != nil {
		return nil, false, fmt.Errorf("write TEARDOWN: %w", writeErr)
	}
	if clearWriteErr != nil {
		return nil, false, fmt.Errorf("clear TEARDOWN write deadline: %w", clearWriteErr)
	}

	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, false, context.DeadlineExceeded
	}
	_, responseHeaders, err := c.readHTTPResponseWithTimeout(remaining)
	if err != nil {
		return responseHeaders, !hasIncompleteResponse(err), err
	}
	return responseHeaders, true, nil
}

func (c *AirPlayClient) closeUnsafeMirrorControlConnection() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

// setupMirrorSession selects PTP from the receiver's advertised capabilities.
// If the receiver then rejects that session timing or never supplies a clock,
// release the partial session and retry once with NTP. The fallback is based on
// the live protocol exchange rather than a receiver model or software version.
func (c *AirPlayClient) setupMirrorSession(ctx context.Context, cfg StreamConfig, prepareVideoCapture func(width, height int, codec VideoCodec) (VideoPreparationResult, error), captureMayReportMinimumLead bool) (*MirrorSession, error) {
	timingOverride := ""
	if c.ntpFallback {
		timingOverride = timingProtocolNTP
	}
	c.failedSetupTeardownErr = nil
	session, err := c.setupMirrorSessionAttempt(ctx, cfg, prepareVideoCapture, captureMayReportMinimumLead, timingOverride)
	if !errors.Is(err, errPTPClockUnavailable) || c.ntpFallback || ctx.Err() != nil {
		return session, err
	}
	if teardownErr := c.failedSetupTeardownErr; teardownErr != nil {
		// The receiver still holds the PTP session it did not release. Opening a
		// second session against that state has left receivers unreachable until
		// restarted, so report the failure instead of retrying immediately.
		return nil, fmt.Errorf("%w; not retrying with NTP because the receiver did not acknowledge TEARDOWN (%v)", err, teardownErr)
	}
	dbg("[SETUP] advertised PTP was unavailable during SETUP; retrying the session with NTP")
	c.ntpFallback = true
	if reconnectErr := c.reconnectMirrorControl(ctx); reconnectErr != nil {
		return nil, fmt.Errorf("PTP timing unavailable (%v); reconnect for NTP: %w", err, reconnectErr)
	}
	return c.setupMirrorSessionAttempt(ctx, cfg, prepareVideoCapture, captureMayReportMinimumLead, timingProtocolNTP)
}

func (c *AirPlayClient) setupMirrorSessionAttempt(ctx context.Context, cfg StreamConfig, prepareVideoCapture func(width, height int, codec VideoCodec) (VideoPreparationResult, error), captureMayReportMinimumLead bool, timingOverride string) (*MirrorSession, error) {
	if err := ValidateVideoCodec(string(cfg.VideoCodec)); err != nil {
		return nil, err
	}
	sessionUUID := generateUUID()
	clientDeviceID := uuidToMAC(c.sessionID)
	senderName := pairingClientName()
	policy, err := compatibilityForReceiver(c.info, c.encrypted, !cfg.NoAudio)
	if err != nil {
		return nil, fmt.Errorf("negotiate screen audio: %w", err)
	}
	if cfg.PreferredAudioCodec == AudioCodecALAC && (c.info == nil || uint64(c.info.effectiveSupportedFormats().ScreenStream)&screenAudioFormatALAC != 0) {
		// A shared lossless stream avoids redundant codec work and format-specific
		// priming differences when peers offer both codecs. Never override an
		// ELD-only offer or infer support from receiver identity.
		policy.audioCodec = AudioCodecALAC
	}
	if !cfg.NoAudio {
		codec := "ALAC"
		if policy.audioCodec == AudioCodecAACELD {
			codec = "AAC-ELD"
		}
		var formats FormatMask
		if c.info != nil {
			formats = c.info.effectiveSupportedFormats().ScreenStream
		}
		dbg("[SETUP] screen audio codec=%s (advertised formats=0x%x, AAC-ELD encoder=%t)", codec, uint64(formats), aacELDEncoderAvailable)
	}
	if timingOverride != "" {
		policy.timing = timingOverride
	}
	sourceVersion := airPlaySourceVersion
	timingProtocol := policy.timing
	var clock *mediaClock
	if timingProtocol == timingProtocolPTP {
		clock = &mediaClock{}
	}
	setupRequest := mirrorSetupRequest{
		deviceID:       clientDeviceID,
		sessionUUID:    sessionUUID,
		sourceVersion:  sourceVersion,
		timingProtocol: timingProtocol,
		name:           senderName,
	}
	if timingProtocol == timingProtocolPTP {
		localAddress, err := localIPForConnection(c.conn)
		if err != nil {
			return nil, fmt.Errorf("determine PTP peer address: %w", err)
		}
		setupRequest.timingPeerID = generateUUID()
		setupRequest.timingPeerAddress = localAddress
		dbg("[PTP] local timing peer: id=%s address=%s", setupRequest.timingPeerID, localAddress)
	}
	dbg("[SETUP] timing protocol: %s (sourceVersion=%s)", timingProtocol, sourceVersion)

	// Determine stream encryption key
	encKey := c.fpKey
	encIV := c.fpIV
	if encKey == nil {
		if c.streamKey == nil {
			if err := c.deriveStreamKeys(); err != nil {
				return nil, fmt.Errorf("derive stream keys: %w", err)
			}
		}
		encKey = c.streamKey
		encIV = c.streamIV
	}
	if len(encKey) == 0 {
		return nil, errors.New("video encryption key unavailable")
	}
	dbg("[SETUP] using encryption (key: %d bytes, IV: %d bytes)", len(encKey), len(encIV))

	// Allocate separate consecutive sockets for timing, RTCP, and RTP. Only the
	// RTCP port is advertised; the receiver accepts RTP from the data socket's
	// independently allocated source port.
	audioPorts, err := allocateConsecutiveUDPPortsInRange(3, cfg.PortMin, cfg.PortMax)
	if err != nil {
		return nil, fmt.Errorf("allocate audio ports: %w", err)
	}
	timingConn := audioPorts[0]
	audioCtrlConn := audioPorts[1]
	audioDataConn := audioPorts[2]
	sessionCtx, cancelSession := context.WithCancel(ctx)
	var receiverEventConn, dataConn net.Conn
	var releaseSenderClock func()
	setupSucceeded := false
	controlConnectionUsable := true
	acceptedSessionURI := ""
	defer func() {
		if setupSucceeded {
			return
		}
		// Once SETUP has created receiver state, release it before closing the
		// local media transports.
		if !controlConnectionUsable {
			c.closeUnsafeMirrorControlConnection()
		} else if acceptedSessionURI != "" {
			if err := c.teardownFailedMirrorSetup(acceptedSessionURI, failedMirrorSetupTeardownTimeout); err != nil {
				c.failedSetupTeardownErr = err
				dbg("[TEARDOWN] failed setup cleanup for %s: %v", acceptedSessionURI, err)
			} else {
				dbg("[TEARDOWN] released failed setup for %s", acceptedSessionURI)
			}
		}
		cancelSession()
		if releaseSenderClock != nil {
			releaseSenderClock()
		}
		if dataConn != nil {
			dataConn.Close()
		}
		if receiverEventConn != nil {
			receiverEventConn.Close()
		}
		for _, conn := range audioPorts {
			conn.Close()
		}
	}()
	timingPort := timingConn.LocalAddr().(*net.UDPAddr).Port
	setupRequest.timingPort = timingPort
	dbg("[SETUP] consecutive UDP ports: base=%d ctrl=%d data=%d", timingPort, timingPort+1, timingPort+2)

	// NTP sessions establish their mapping by probing this port during SETUP.
	// PTP sessions instead use the receiver's advertised network clock.
	if timingProtocol == timingProtocolNTP {
		go ntpTimingResponder(sessionCtx, timingConn)
	}

	// Select the same low/normal/high screen profiles from the control route's
	// interface latency hint. Timing protocol only changes clock conversion.
	latencyHint, routeInterface := connectionLatencyHintForConnection(c.conn)
	latencies := screenLatenciesForHint(latencyHint)
	if cfg.PlayoutLatency > 0 {
		if cfg.PlayoutLatency > 2*time.Second {
			return nil, fmt.Errorf("shared playout latency exceeds two seconds")
		}
		latencies = screenLatencyTargets{video: cfg.PlayoutLatency, audio: cfg.PlayoutLatency}
		if cfg.MeasuredVideoLatency > cfg.PlayoutLatency {
			return nil, fmt.Errorf("capture requires %v but shared playout budget is %v; raise -target-latency-ms for the daemon", cfg.MeasuredVideoLatency, cfg.PlayoutLatency)
		}
	}
	if routeInterface == "" {
		dbg("[SETUP] base screen latency policy: hint=%s interface=unknown video=%v audio=%v",
			connectionLatencyHintName(latencyHint), latencies.video, latencies.audio)
	} else {
		dbg("[SETUP] base screen latency policy: hint=%s interface=%s video=%v audio=%v",
			connectionLatencyHintName(latencyHint), routeInterface, latencies.video, latencies.audio)
	}

	// Prepare the receiver with a control-only SETUP before creating media
	// streams. Older protocol implementations can explicitly reject that control
	// shape; in that case, make exactly one transition to the legacy media-first
	// sequence. No receiver identity or unrelated feature bit is used to infer
	// SETUP ordering.
	sessionFirstSetup := true

	audioStreamConnectionID := int64(time.Now().UnixNano() & 0x7FFFFFFFFFFFFFFF)
	selectedAudioCodec := policy.audioCodec
	// Use streamConnectionID as the RTSP URI path. Control, audio, RECORD, and
	// SET_PARAMETER share the audio URI; video uses a separate URI with its own
	// streamConnectionID.
	// The receiving interface is local to this host and belongs on the dial
	// address only. The RTSP authority brackets IPv6 without that scope.
	wireHost, _, _ := strings.Cut(c.host, "%")
	rtspAuthority := net.JoinHostPort(wireHost, strconv.Itoa(c.port))
	audioURI := fmt.Sprintf("rtsp://%s/%d", rtspAuthority, audioStreamConnectionID)
	audioMode := policy.mediaSecurity
	var audioKey, audioIV, audioChaChaKey []byte
	if audioMode == mediaSecurityChaCha {
		var err error
		audioChaChaKey, err = generateAudioChaChaKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ChaCha20-Poly1305 audio key: %w", err)
		}
		dbg("[SETUP] audio encryption: ChaCha20-Poly1305 direct stream key (streamConnectionID=%d, shk=%d bytes)", audioStreamConnectionID, len(audioChaChaKey))
	}
	if audioMode == mediaSecurityLegacyAES && c.fpKey != nil && c.fpIV != nil {
		audioKey = c.fpKey
		audioIV = c.fpIV
		dbg("[SETUP] audio encryption: AES-128-CBC (fpKey/hashed %d bytes)", len(audioKey))
	} else if audioMode == mediaSecurityLegacyAES {
		dbg("[SETUP] audio encryption: disabled (no FairPlay key available)")
	}

	audioDataPort := 0
	audioControlPort := 0
	mediaDataControlPort := 0
	var receiverEventPort int
	var attemptedEventPort int
	audioControlLPort := audioCtrlConn.LocalAddr().(*net.UDPAddr).Port
	audioLatencySamples := samplesFor44k1(latencies.audio)
	measuredLatencyApplied := false
	audioSetupCommitted := false
	applyMeasuredCaptureLatency := func(codec VideoCodec, minimumVideoLead time.Duration) error {
		if cfg.PlayoutLatency > 0 && minimumVideoLead > latencies.video {
			return fmt.Errorf("capture requires %v but shared playout budget is %v; raise -target-latency-ms for the daemon", minimumVideoLead, latencies.video)
		}
		if measuredLatencyApplied || codec != VideoCodecHEVC || targetLatencyIsExplicit() || minimumVideoLead <= latencies.video {
			return nil
		}
		if audioSetupCommitted {
			// A legacy media-first receiver has already accepted latencyMax. Failing
			// is safer than creating a descriptor/TimeAnnounce mismatch after that
			// protocol boundary. Automatic selection avoids this path by choosing H.264
			// before the production capture is launched.
			return fmt.Errorf("production HEVC requires %v video lead, but media-first audio SETUP already committed %v; use H.264 or an explicit joint target of at least %v", minimumVideoLead, latencies.video, minimumVideoLead)
		}
		before := latencies
		latencies = latencies.withMinimumVideoLead(minimumVideoLead)
		audioLatencySamples = samplesFor44k1(latencies.audio)
		measuredLatencyApplied = true
		dbg("[SETUP] local capture budget raised playout leads: video=%v->%v audio=%v->%v",
			before.video, latencies.video, before.audio, latencies.audio)
		return nil
	}
	recordPending := true

	firstSetup := true
	sendSetup := func(uri, phase string, request map[string]interface{}) (map[string]interface{}, map[string]string, time.Time, error) {
		perform := func() (map[string]interface{}, map[string]string, time.Time, error) {
			response, headers, receivedAt, accepted, connectionUsable, requestErr := c.requestSetup(uri, phase, request)
			if !connectionUsable {
				controlConnectionUsable = false
			}
			if accepted && acceptedSessionURI == "" {
				acceptedSessionURI = uri
			}
			return response, headers, receivedAt, requestErr
		}
		if !firstSetup {
			return perform()
		}
		firstSetup = false
		setupHintDone := make(chan struct{})
		go func() {
			select {
			case <-setupHintDone:
			case <-time.After(3 * time.Second):
				log.Printf("warning: AirPlay receiver at %s has not responded to SETUP after 3s.", c.host)
				if timingProtocol == timingProtocolNTP {
					log.Printf("  this usually means a host firewall is blocking the receiver's NTP probe.")
					log.Printf("  re-run with -port-range MIN-MAX (e.g. -port-range 60000-60010) and allow")
					log.Printf("  that UDP range inbound from %s. See the Firewall section of the README.", c.host)
				}
			}
		}()
		defer close(setupHintDone)
		return perform()
	}
	setupRTSPRequest := func(method, uri, contentType string, body []byte, headers map[string]string) ([]byte, map[string]string, error) {
		responseBody, responseHeaders, requestErr := c.rtspRequest(method, uri, contentType, body, headers)
		if hasIncompleteResponse(requestErr) {
			controlConnectionUsable = false
		}
		return responseBody, responseHeaders, requestErr
	}

	recordSession := func() error {
		if !recordPending {
			return nil
		}
		recordHeaders := map[string]string{
			"Session":  sessionUUID,
			"Range":    "npt=0-",
			"RTP-Info": "seq=0;rtptime=0",
		}
		_, responseHeaders, err := setupRTSPRequest("RECORD", audioURI, "", nil, recordHeaders)
		if err != nil {
			return fmt.Errorf("RECORD: %w", err)
		}
		if value, ok := responseHeaders["audio-latency"]; ok {
			parsed, parseErr := strconv.ParseUint(value, 10, 32)
			if parseErr != nil {
				dbg("[SETUP] invalid Audio-Latency header %q: %v", value, parseErr)
			} else if parsed > 0 {
				receiverLatency := time.Duration(parsed) * time.Second / 44100
				dbg("[SETUP] receiver Audio-Latency telemetry: %d samples (%v)", parsed, receiverLatency)
			}
		}
		recordPending = false
		return nil
	}

	connectEvent := func() error {
		if receiverEventConn != nil {
			return nil
		}
		if receiverEventPort == 0 {
			return nil
		}
		if attemptedEventPort == receiverEventPort {
			return nil
		}
		attemptedEventPort = receiverEventPort
		var err error
		receiverEventConn, err = c.connectEventChannel(sessionCtx, receiverEventPort, clock)
		if err != nil {
			return fmt.Errorf("connect receiver event channel: %w", err)
		}
		return nil
	}
	observeEventPort := func(response map[string]interface{}) {
		if port := plistInt(response["eventPort"]); port > 0 {
			receiverEventPort = port
		}
	}
	timingProbesStarted := false
	startReceiverTimingProbes := func(response map[string]interface{}) {
		if timingProbesStarted || timingProtocol != timingProtocolNTP {
			return
		}
		receiverTimingPort := plistInt(response["timingPort"])
		if receiverTimingPort <= 0 {
			return
		}
		timingProbesStarted = true
		go sendNTPTimingProbes(sessionCtx, timingConn, c.sessionPeerHost(), receiverTimingPort)
	}
	// startSenderPTPClock serves a receiver that accepted PTP but advertised no
	// ClockID, as third-party AirPlay receivers do: like the AirPlay 2 audio
	// path, this sender becomes the grandmaster, names both peers with SETPEERS
	// and waits until the receiver has exchanged timing with that clock.
	startSenderPTPClock := func() error {
		pool := c.ptpPool
		if pool == nil {
			pool = &directAudioPTP
		}
		remote, ok := c.conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return fmt.Errorf("%w: control connection has no TCP peer", errPTPClockUnavailable)
		}
		peer := remote.AddrPort().Addr().Unmap()
		senderClock, release, err := pool.acquire(peer)
		if err != nil {
			if errors.Is(err, errAudioPTPUnavailable) {
				log.Printf("warning: receiver needs this sender's PTP clock, but %v", err)
				log.Printf("  allow doubletake to bind UDP ports 319 and 320 (see the README's PTP notes)")
			}
			return fmt.Errorf("%w: start sender clock: %v", errPTPClockUnavailable, err)
		}
		releaseSenderClock = release
		peers, err := plist.Marshal([]string{peer.String(), setupRequest.timingPeerAddress}, plist.BinaryFormat)
		if err != nil {
			return fmt.Errorf("marshal SETPEERS: %w", err)
		}
		if _, _, err := setupRTSPRequest("SETPEERS", audioURI, "application/x-apple-binary-plist", peers, nil); err != nil {
			var statusErr *HTTPStatusError
			if errors.As(err, &statusErr) {
				return fmt.Errorf("%w: receiver rejected SETPEERS (%v)", errPTPClockUnavailable, err)
			}
			return fmt.Errorf("SETPEERS: %w", err)
		}
		lockCtx, cancelLock := context.WithTimeout(sessionCtx, senderPTPClockLockTimeout)
		defer cancelLock()
		if err := senderClock.WaitPeerReady(lockCtx, peer); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: receiver did not follow the sender clock: %v", errPTPClockUnavailable, err)
		}
		clock.useSenderClock(senderClock)
		return nil
	}
	configurePTPClock := func(response map[string]interface{}, headers map[string]string, receivedAt time.Time) error {
		if timingProtocol != timingProtocolPTP {
			return nil
		}
		if err := clock.configureFromSetup(response, headers, receivedAt); err != nil {
			if errors.Is(err, errPTPClockUnavailable) {
				async, _ := response["asyncPTPClockConfig"].(bool)
				if async {
					if receiverEventConn == nil {
						return fmt.Errorf("configure PTP media clock: %w: receiver requested asynchronous clock configuration without an event channel", errPTPClockUnavailable)
					}
					dbg("[PTP] waiting for asynchronous timing peer information on the event channel")
					if waitErr := clock.waitUntilReady(sessionCtx, asyncPTPClockWaitTimeout); waitErr != nil {
						return fmt.Errorf("configure PTP media clock: %w", waitErr)
					}
					dbg("[PTP] asynchronous receiver clock: timeline=0x%016x", clock.identity())
					return nil
				}
				dbg("[PTP] %v; serving this sender's PTP clock to the receiver", err)
				if senderErr := startSenderPTPClock(); senderErr != nil {
					return fmt.Errorf("configure PTP media clock: %w", senderErr)
				}
				return nil
			}
			return fmt.Errorf("configure PTP media clock: %w", err)
		}
		return nil
	}

	dbg("[SETUP] phase 1 (control): preparing media session")
	controlPlist := setupRequest.controlPlist()
	if policy.fairPlayOnSessionRoot() {
		addFairPlayRootFields(controlPlist, c.FpEkey, c.fpIV, true)
	}
	controlResp, controlHeaders, receivedAt, err := sendSetup(audioURI, "control", controlPlist)
	videoPrepared := false
	videoCodec := VideoCodecH264
	prepareVideo := func(info *ReceiverInfo) error {
		if videoPrepared {
			return nil
		}
		selection, selectionErr := info.selectVideoTarget(cfg.VideoCodec, cfg.AutomaticHEVCAvailable, cfg.TargetWidth, cfg.TargetHeight)
		if selectionErr != nil {
			return selectionErr
		}
		if selection.codec == VideoCodecHEVC && cfg.VideoCodec == VideoCodecAuto && audioSetupCommitted &&
			!targetLatencyIsExplicit() && (cfg.MeasuredVideoLatency > latencies.video || captureMayReportMinimumLead) {
			// The legacy media-first flow exposes dynamic display metadata only after
			// latencyMax has been accepted. Keep the descriptor and TimeAnnounce
			// coherent by retaining the nominal H.264 path for this session rather
			// than selecting a calibrated HEVC clock too late.
			selection, selectionErr = info.selectVideoTarget(VideoCodecH264, false, cfg.TargetWidth, cfg.TargetHeight)
			if selectionErr != nil {
				return selectionErr
			}
			selection.reason = "media-first audio latency was committed before HEVC calibration"
		}
		prepareSelection := func(selected videoSelection) (time.Duration, error) {
			canvasW, canvasH := selected.width, selected.height
			maxW, maxH := info.MaxVideoSize()
			dbg("[SETUP] receiver video canvas: %dx%d (maximum %dx%d, codec=%s, requested=%s: %s)", canvasW, canvasH, maxW, maxH, selected.codec, normalizeVideoCodec(cfg.VideoCodec), selected.reason)
			minimumVideoLead := time.Duration(0)
			if selected.codec == VideoCodecHEVC {
				minimumVideoLead = cfg.MeasuredVideoLatency
			}
			if prepareVideoCapture == nil {
				return minimumVideoLead, nil
			}
			result, err := prepareVideoCapture(canvasW, canvasH, selected.codec)
			if err != nil {
				return 0, fmt.Errorf("prepare %dx%d video capture: %w", canvasW, canvasH, err)
			}
			if result.MinimumVideoLead > minimumVideoLead {
				minimumVideoLead = result.MinimumVideoLead
			}
			return minimumVideoLead, nil
		}

		minimumVideoLead, prepareErr := prepareSelection(selection)
		if prepareErr != nil && cfg.VideoCodec == VideoCodecAuto && selection.codec == VideoCodecHEVC &&
			errors.Is(prepareErr, ErrAutomaticVideoCodecUnavailable) {
			dbg("[SETUP] automatic high-resolution capture failed; retrying the nominal H.264 canvas: %v", prepareErr)
			selection, selectionErr = info.selectVideoTarget(VideoCodecH264, false, cfg.TargetWidth, cfg.TargetHeight)
			if selectionErr != nil {
				return selectionErr
			}
			selection.reason = "production high-resolution capture unavailable"
			minimumVideoLead, prepareErr = prepareSelection(selection)
		}
		if prepareErr != nil {
			return prepareErr
		}
		videoCodec = selection.codec
		if err := applyMeasuredCaptureLatency(videoCodec, minimumVideoLead); err != nil {
			return err
		}
		videoPrepared = true
		return nil
	}
	refreshSessionInfo := func(phase string) (*ReceiverInfo, error) {
		refreshed, refreshErr := c.getInfoWithTimeout(sessionInfoFallbackTimeout)
		if refreshErr == nil {
			return refreshed, nil
		}
		// A complete HTTP error response has been consumed, so the connection is
		// still synchronized and the provisional snapshot remains usable. A Digest
		// challenge here is too late for the ordinary whole-SETUP retry: the receiver
		// has already accepted control or audio SETUP and may own media-session state.
		// Report it as a non-retryable setup error so the next connection can begin
		// with the credential configured. Any transport/read failure is also fatal:
		// continuing after a timed-out sequential request would let its late response
		// be mistaken for the following SETUP response.
		if errors.Is(refreshErr, ErrCredentialsRequired) {
			return nil, fmt.Errorf("%s GET /info requested credentials after session creation; reconnect with the receiver code/password configured before SETUP (%v)", phase, refreshErr)
		}
		var statusErr *HTTPStatusError
		if errors.As(refreshErr, &statusErr) {
			dbg("[SETUP] %s GET /info fallback was declined: %v", phase, refreshErr)
			return c.info, nil
		}
		if hasIncompleteResponse(refreshErr) {
			controlConnectionUsable = false
		}
		return nil, fmt.Errorf("%s GET /info fallback: %w", phase, refreshErr)
	}
	if err != nil {
		if !setupOrderRejected(err) {
			return nil, err
		}
		sessionFirstSetup = false
		dbg("[SETUP] receiver rejected control-first SETUP; negotiating legacy media-first SETUP")
	} else {
		resolvedInfo := c.info
		sessionDisplayResolved := false
		if update, ok := controlResp["info"].(map[string]interface{}); ok {
			updatedInfo, updateErr := c.applyReceiverInfoUpdate(update, controlHeaders["server"])
			if updateErr != nil {
				dbg("[SETUP] invalid combined receiver info: %v", updateErr)
			} else {
				resolvedInfo = updatedInfo
				_, displaysPresent := update["displays"]
				displayW, displayH := updatedInfo.DisplaySize()
				sessionDisplayResolved = displaysPresent && displayW > 0 && displayH > 0
			}
		}
		// Combined GetInfo is optional, and older implementations may accept its
		// keys without returning an info dictionary. Once control SETUP has created
		// the media session, a normal encrypted GET /info observes the same dynamic
		// display state. Refresh whenever the accepted combined response did not
		// explicitly supply a usable display; a nonzero pre-session display can be
		// provisional too.
		startReceiverTimingProbes(controlResp)
		skipRecord, _ := controlResp["skipRecord"].(bool)
		recordPending = !skipRecord
		observeEventPort(controlResp)
		if err := connectEvent(); err != nil {
			return nil, err
		}
		if err := configurePTPClock(controlResp, controlHeaders, receivedAt); err != nil {
			return nil, err
		}
		if prepareVideoCapture != nil && !sessionDisplayResolved {
			refreshed, refreshErr := refreshSessionInfo("post-control")
			if refreshErr != nil {
				return nil, refreshErr
			}
			resolvedInfo = refreshed
		}
		if err := prepareVideo(resolvedInfo); err != nil {
			return nil, err
		}
		// Apple's real-time audio SETUP starts packet processing only after
		// RECORD has prepared the media session. A control-first session can do
		// that before creating its audio stream. With HAP control and legacy AES
		// media, video must receive its stream keys before RECORD starts the
		// decoder, even if the receiver accepts an earlier RECORD. Other peers
		// can explicitly reject early RECORD with 455 and use the same late path.
		if !cfg.NoAudio && policy.recordBeforeMediaSetup {
			if err := recordSession(); err != nil {
				var statusErr *HTTPStatusError
				if !errors.As(err, &statusErr) || statusErr.StatusCode != 455 {
					return nil, err
				}
				dbg("[SETUP] receiver requires stream SETUP before RECORD; deferring media preparation")
			}
		}
		if skipRecord {
			dbg("[SETUP] receiver returned skipRecord=true; skipping RECORD")
		}
	}
	// Create the audio stream after the control-first probe, or make it the first
	// accepted request after a legacy-order rejection.
	audioCT, audioSPF, audioFmt, latMin, latMax, _ := selectedAudioCodec.Info()
	audioLatencyTiers, profileSupportsDynamicLatency := dynamicAudioLatencyTiers(audioLatencySamples)
	adaptiveAudioLatency := !cfg.NoAudio && cfg.PlayoutLatency <= 0 && !targetLatencyIsExplicit() && profileSupportsDynamicLatency
	mediaDataControlEnabled := adaptiveAudioLatency && policy.audioMediaDataControl &&
		policy.audioConnections == audioLayoutStreamConnections && c.encrypted &&
		c.PairKeys != nil && len(c.PairKeys.SharedSecret) > 0
	var mediaDataControlSeed uint64
	if mediaDataControlEnabled {
		var seedBytes [8]byte
		if _, err := io.ReadFull(rand.Reader, seedBytes[:]); err != nil {
			return nil, fmt.Errorf("generate MediaDataControl seed: %w", err)
		}
		mediaDataControlSeed = binary.BigEndian.Uint64(seedBytes[:])
	}
	// Screen audio has no sender-side minimum latency. The maximum is the
	// profile's initial (and largest) mapping; using that lead as the minimum too
	// makes the receiver add it again when calculating its render offset.
	latMin = 0
	latMax = int64(audioLatencySamples)
	audioStreamBase := map[string]interface{}{
		"type":               int64(96),
		"streamConnectionID": audioStreamConnectionID,
		"ct":                 audioCT,
		"spf":                audioSPF,
		"sr":                 int64(44100),
		"audioFormat":        audioFmt,
		"audioMode":          "default",
		"usingScreen":        true,
		"latencyMin":         latMin,
		"latencyMax":         latMax,
	}
	if useAudioRedundancy(selectedAudioCodec) {
		audioStreamBase["redundantAudio"] = int64(audioRedundancyCount)
	}

	// Audio encryption and descriptor shape are separate protocol axes. The
	// advertised stream-connection capability selects the initial shape; a
	// protocol rejection below permits one alternate-shape probe.
	audioLayout := policy.audioConnections
	buildAudioSetup := func(layout audioConnectionLayout) (map[string]interface{}, map[string]interface{}) {
		stream := clonePlistMap(audioStreamBase)
		addScreenAudioStreamFields(stream, audioChaChaKey, audioControlLPort, layout)
		if mediaDataControlEnabled && layout == audioLayoutStreamConnections {
			addMediaDataControlStreamConnection(stream, mediaDataControlSeed)
		}
		var request map[string]interface{}
		if sessionFirstSetup {
			request = streamOnlyPlist(stream)
		} else {
			request = setupRequest.legacyStreamPlist(stream)
		}
		// When control SETUP was rejected, this audio request creates the media
		// session and therefore carries the session's FairPlay root material. Once
		// a session exists, later stream SETUPs contain only their descriptors.
		if !sessionFirstSetup && policy.fairPlayOnSessionRoot() {
			if !addFairPlayRootFields(request, c.FpEkey, c.fpIV, true) && audioMode == mediaSecurityLegacyAES {
				dbg("[SETUP] WARNING: no FairPlay ekey/eiv — audio will likely not work")
			}
		}
		return request, stream
	}
	audioSetupPlist, audioStreamDesc := buildAudioSetup(audioLayout)
	debugDumpPlist("audio setup plist", audioSetupPlist)
	debugDumpPlist("audio stream descriptor", audioStreamDesc)

	audioPhase := 1
	videoPhase := 2
	if sessionFirstSetup {
		audioPhase = 2
		videoPhase = 3
	}
	dbg("[SETUP] phase %d (audio): ct=%d spf=%d audioFormat=0x%x controlPort=%d", audioPhase, audioCT, audioSPF, audioFmt, audioControlLPort)
	audioResp, audioRespHeaders, audioRespReceivedAt, err := sendSetup(audioURI, "audio stream", audioSetupPlist)
	// Feature 59 is Apple's advertised streamConnections selector. If the peer
	// explicitly rejects that shape (or the legacy shape selected when it is
	// absent), negotiate the alternate descriptor exactly once. This never
	// changes an already accepted SETUP.
	if err != nil && setupShapeRejected(err) {
		alternate := audioLayoutControlPort
		if audioLayout == audioLayoutControlPort {
			alternate = audioLayoutStreamConnections
		}
		dbg("[SETUP] receiver rejected %s audio descriptor; retrying with %s", audioLayoutName(audioLayout), audioLayoutName(alternate))
		audioSetupPlist, audioStreamDesc = buildAudioSetup(alternate)
		debugDumpPlist("alternate audio setup plist", audioSetupPlist)
		debugDumpPlist("alternate audio stream descriptor", audioStreamDesc)
		audioResp, audioRespHeaders, audioRespReceivedAt, err = sendSetup(audioURI, "audio stream alternate descriptor", audioSetupPlist)
		if err == nil {
			audioLayout = alternate
		}
	}
	if err != nil {
		if timingProtocol == timingProtocolPTP && !sessionFirstSetup && setupShapeRejected(err) {
			return nil, fmt.Errorf("%w: receiver rejected the PTP session descriptor (%v)", errPTPClockUnavailable, err)
		}
		return nil, err
	}
	mediaDataControlEnabled = mediaDataControlEnabled && audioLayout == audioLayoutStreamConnections
	audioSetupCommitted = true
	startReceiverTimingProbes(audioResp)
	observeEventPort(audioResp)
	if err := connectEvent(); err != nil {
		return nil, err
	}
	if !sessionFirstSetup {
		skipRecord, _ := audioResp["skipRecord"].(bool)
		recordPending = !skipRecord
		if err := configurePTPClock(audioResp, audioRespHeaders, audioRespReceivedAt); err != nil {
			return nil, err
		}
		resolvedInfo := c.info
		// A media-first receiver creates its session with the accepted audio
		// SETUP, so this is the earliest point where its dynamic display metadata
		// can exist. It has no combined-control response; refresh once before the
		// video stream is configured.
		if prepareVideoCapture != nil {
			refreshed, refreshErr := refreshSessionInfo("post-audio")
			if refreshErr != nil {
				return nil, refreshErr
			}
			resolvedInfo = refreshed
		}
		if err := prepareVideo(resolvedInfo); err != nil {
			return nil, err
		}
	}

	// Extract audio ports
	if streams, ok := audioResp["streams"].([]interface{}); ok {
		for _, s := range streams {
			stream, ok := s.(map[string]interface{})
			if !ok {
				continue
			}
			streamType := plistInt(stream["type"])
			if streamType == 96 {
				audioDataPort, audioControlPort = plistStreamPorts(stream)
				if mediaDataControlEnabled {
					mediaDataControlPort = plistMediaDataControlPort(stream)
				}
				if latency := plistInt(stream["arrivalToRenderLatencyMs"]); latency > 0 {
					// This is the receiver's platform/I/O delay, not the RTP
					// playout lead negotiated in latencyMax and TimeAnnounce.
					dbg("[SETUP] receiver arrival-to-render latency: %dms", latency)
				}
				dbg("[SETUP] audio stream: dataPort=%d controlPort=%d", audioDataPort, audioControlPort)
			}
		}
	}

	// Attach the video stream to the prepared session.
	// Video SETUP uses the same sessionUUID but a different streamConnectionID.
	// The receiver attaches this video stream to the existing session.
	videoStreamConnectionID := int64(time.Now().UnixNano() & 0x7FFFFFFFFFFFFFFF)
	videoURI := fmt.Sprintf("rtsp://%s/%d", rtspAuthority, videoStreamConnectionID)

	videoStreamDesc := map[string]interface{}{
		"type":               int64(110),
		"streamConnectionID": videoStreamConnectionID,
		"latencyMs":          latencies.video.Milliseconds(),
		"shiv":               encIV,
		"timestampInfo": []interface{}{
			map[string]interface{}{"name": "SubSu"},
			map[string]interface{}{"name": "BePxT"},
			map[string]interface{}{"name": "AfPxT"},
			map[string]interface{}{"name": "BefEn"},
			map[string]interface{}{"name": "EmEnc"},
		},
	}

	// On plaintext control, a FairPlay receiver gets its key from the session
	// root. Sending shk again would expose the derived key on the network.
	// Peers without FairPlay need the descriptor key to use legacy AES.
	if c.encrypted || c.fpKey == nil {
		videoStreamDesc["shk"] = encKey
	}

	// Audio SETUP has established the session in both negotiated orderings. The
	// video request now attaches one stream and must not repeat session timing or
	// FairPlay root material.
	videoSetupPlist := streamOnlyPlist(videoStreamDesc)
	dbg("[SETUP] phase %d (video): streamConnectionID=%d", videoPhase, videoStreamConnectionID)

	var dataPort int
	videoResp, _, _, err := sendSetup(videoURI, "video stream", videoSetupPlist)
	if err != nil {
		return nil, err
	}
	startReceiverTimingProbes(videoResp)
	observeEventPort(videoResp)

	if receiverEventConn == nil {
		if err := connectEvent(); err != nil {
			return nil, err
		}
		if receiverEventConn == nil {
			dbg("[EVENT] receiver omitted or declined the optional event channel; continuing without it")
		}
	}

	// Extract video data port
	if streams, ok := videoResp["streams"].([]interface{}); ok {
		for _, s := range streams {
			stream, ok := s.(map[string]interface{})
			if !ok {
				continue
			}
			streamType := plistInt(stream["type"])
			if streamType == 110 {
				dataPort = plistInt(stream["dataPort"])
			}
		}
	}

	if dataPort == 0 {
		return nil, fmt.Errorf("no video data port in SETUP response")
	}

	// Connect to the video data port
	dataAddr := net.JoinHostPort(c.sessionPeerHost(), strconv.Itoa(dataPort))
	dataConn, err = net.DialTimeout("tcp", dataAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect data port %s: %w", dataAddr, err)
	}
	if tc, ok := dataConn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetWriteBuffer(64 * 1024)
	}
	dbg("[SETUP] data channel connected: %s (TCP_NODELAY, sndbuf=64K)", dataAddr)

	// Apple distinguishes an explicit 0 dB initial volume from an omitted
	// initialVolume. When it is omitted, fetch the current stream value before
	// RECORD if the receiver satisfies AirPlaySender's SupportsInitialVolume
	// capability rule. Family-specific correction happens after that fetch.
	receiverVolume := receiverVolumeFromInfo(c.info)
	if !cfg.NoAudio && !receiverVolume.known && supportsInitialVolume(c.info) {
		body, _, fetchErr := c.httpRequestWithHeadersTimeout(
			"GET_PARAMETER", audioURI, "text/parameters", []byte("volume\r\n"), receiverVolumeRequestTimeout,
		)
		if fetchErr != nil {
			if hasIncompleteResponse(fetchErr) {
				controlConnectionUsable = false
				return nil, fmt.Errorf("GET_PARAMETER initial volume: %w", fetchErr)
			}
			dbg("[SETUP] receiver declined GET_PARAMETER volume; applying Apple's missing-volume family policy: %v", fetchErr)
		} else if volumeDB, parseErr := parseReceiverVolume(body); parseErr != nil {
			// Apple's parser substitutes -20 dB for a successful but malformed
			// GetVolume response. Do the same, while keeping a protocol refusal
			// above non-fatal for broader receiver compatibility.
			receiverVolume = receiverVolumeState{volumeDB: math.NaN(), source: "malformed GET_PARAMETER"}
			dbg("[SETUP] invalid GET_PARAMETER volume response: %v", parseErr)
		} else {
			receiverVolume = receiverVolumeState{volumeDB: volumeDB, known: true, source: "GET_PARAMETER"}
			dbg("[SETUP] initial receiver volume fetched: %.3f dB", volumeDB)
		}
	}
	receiverVolume = applyInitialVolumeHeuristics(c.info, receiverVolume)

	// Legacy media-first sessions and peers which rejected early RECORD still
	// need activation here. A successful early RECORD must not be repeated.
	if err := recordSession(); err != nil {
		return nil, err
	}

	// Apply Apple's initial correction/mute policy and generic receiver volume
	// resync. The latter initializes the new stream's gain without overwriting
	// the receiver's reported value. Known unchanged values on other families
	// need no SET_PARAMETER.
	if cfg.NoAudio {
		dbg("[SETUP] no-audio session: skipping SET_PARAMETER volume")
	} else if receiverVolume.needsInitialSend() {
		volumeDB := receiverVolume.volumeDB
		if receiverVolume.muted {
			volumeDB = airPlayMutedVolumeDB
		}
		volumeBody := audioVolumeBody(volumeDB)
		if _, _, err := setupRTSPRequest("SET_PARAMETER", audioURI, "text/parameters", volumeBody, nil); err != nil {
			if !controlConnectionUsable {
				return nil, fmt.Errorf("SET_PARAMETER volume: %w", err)
			}
			dbg("[SETUP] SET_PARAMETER volume failed (non-fatal): %v", err)
		} else {
			dbg("[SETUP] applied initial receiver volume %.3f dB (source=%s, family=%s, adjustment=%s)", volumeDB, receiverVolume.source, receiverVolume.family, receiverVolume.adjustment)
		}
	} else if receiverVolume.known {
		dbg("[SETUP] preserving initial receiver volume %.3f dB (source=%s, family=%s)", receiverVolume.volumeDB, receiverVolume.source, receiverVolume.family)
	} else {
		dbg("[SETUP] initial receiver volume unavailable; leaving it untouched")
	}

	if timingProtocol == timingProtocolPTP {
		// PTP uses the receiver's fixed 319/320 ports. The first socket was only
		// reserved while allocating consecutive audio control/data ports.
		_ = timingConn.Close()
		timingConn = nil
	}

	session := &MirrorSession{
		client:                c,
		dataConn:              dataConn,
		eventConn:             receiverEventConn,
		cancel:                cancelSession,
		DataPort:              dataPort,
		videoCodec:            videoCodec,
		firstFrameSent:        make(chan struct{}),
		streamDone:            make(chan struct{}),
		noAudio:               cfg.NoAudio,
		receiverVolumeDB:      normalizeOutgoingVolume(receiverVolume.volumeDB),
		receiverVolumeDBKnown: receiverVolume.known,
		sessionURI:            audioURI,
		timingConn:            timingConn,
		timestampBias:         latencies.video,
		timingProtocol:        timingProtocol,
		mediaClock:            clock,
		releasePTPClock:       releaseSenderClock,
	}

	// Video and audio use the same negotiated media key holder, independently
	// of control-channel encryption: CoreUtils uses ChaCha, legacy uses AES.
	if policy.mediaSecurity == mediaSecurityChaCha && ((c.PairKeys != nil && len(c.PairKeys.SharedSecret) > 0) || c.fpAesKey != nil) {
		// ChaCha20-Poly1305 path: HKDF-SHA512 key derivation with the pair-verify
		// X25519 ECDH shared secret as IKM.
		ikm := c.fpAesKey
		if c.PairKeys != nil && len(c.PairKeys.SharedSecret) > 0 {
			ikm = c.PairKeys.SharedSecret
			dbg("[SETUP] using pair-verify shared secret as DataStream HKDF IKM (%d bytes)", len(ikm))
		} else {
			dbg("[SETUP] using raw FairPlay AES key as DataStream HKDF IKM (%d bytes)", len(ikm))
		}
		chachaKey, err := deriveChaChaKey(ikm, videoStreamConnectionID)
		if err != nil {
			return nil, fmt.Errorf("derive chacha key: %w", err)
		}
		aead, err := chacha20poly1305.New(chachaKey)
		if err != nil {
			return nil, fmt.Errorf("chacha20poly1305: %w", err)
		}
		session.chachaCipher = aead
		dbg("[SETUP] using ChaCha20-Poly1305 (HKDF-SHA512)")
		dbg("[SETUP] streamConnectionID: %d", videoStreamConnectionID)
		dbg("[SETUP] IKM (%d bytes):   %02x", len(ikm), ikm)
		dbg("[SETUP] chacha key:       %02x", chachaKey)
	} else {
		// AES-CTR path: Apple derives the per-stream key and IV from shk and the
		// streamConnectionID rather than using the FairPlay material directly.
		cipherKey, cipherIV := deriveVideoKeys(encKey, videoStreamConnectionID)
		dbg("[SETUP] using SHA-512 derived keys (AES-CTR)")
		dbg("[SETUP] streamConnectionID: %d", videoStreamConnectionID)
		dbg("[SETUP] shk (raw key):    %02x", encKey)
		dbg("[SETUP] shiv (raw IV):    %02x", encIV)
		dbg("[SETUP] cipher key:       %02x", cipherKey)
		dbg("[SETUP] cipher IV:        %02x", cipherIV)
		mc, err := newMirrorCipher(cipherKey, cipherIV)
		if err != nil {
			return nil, fmt.Errorf("stream cipher: %w", err)
		}
		session.streamCipher = mc.EncryptFrame
	}

	// Set up audio stream if the receiver provided audio ports
	if audioDataPort > 0 {
		audioCT := byte(selectedAudioCodec) // ALAC=2 (matches SETUP descriptor)
		if !adaptiveAudioLatency || !mediaDataControlEnabled || mediaDataControlPort <= 0 {
			audioLatencyTiers = nil
		}
		as, err := c.setupAudioStream(audioDataPort, audioControlPort, audioKey, audioIV, audioChaChaKey, audioMode, audioCT, audioLatencySamples, policy.audioRFC2198, audioLatencyTiers, audioCtrlConn, audioDataConn)
		if err != nil {
			audioCtrlConn.Close()
			audioDataConn.Close()
			dbg("[SETUP] audio stream setup failed: %v (continuing without audio)", err)
		} else {
			session.audioStream = as
			dbg("[SETUP] audio stream ready")
		}
	} else {
		audioCtrlConn.Close()
		audioDataConn.Close()
		dbg("[SETUP] receiver did not provide audio ports, skipping audio")
	}

	if mediaDataControlEnabled && mediaDataControlPort > 0 && session.audioStream != nil {
		channel, channelErr := c.dialMediaDataControl(mediaDataControlPort, mediaDataControlSeed)
		if channelErr != nil {
			dbg("[AUDIO-DLM] MediaDataControl unavailable; retaining profile maximum: %v", channelErr)
		} else {
			session.mediaDataConn = channel.conn
			session.startWorker(func() {
				if err := serveMediaDataControl(sessionCtx, channel, session.audioStream); err != nil {
					dbg("[AUDIO-DLM] MediaDataControl stream failed: %v", err)
				}
			})
		}
	} else if adaptiveAudioLatency {
		dbg("[AUDIO-DLM] receiver did not establish MediaDataControl; retaining profile maximum")
	}

	// Monitor the data connection so a receiver-side disconnect terminates the
	// stream even when capture is blocked waiting for its next frame.
	if dataConn != nil {
		go session.monitorDataConnection(dataConn)
	}

	// Keep video alive with the data-channel heartbeat and /feedback. Do not
	// additionally send GET_PARAMETER on this RTSP connection: some receivers
	// leave it unanswered, and every control request is serialized on the same
	// connection. A stuck GET_PARAMETER would therefore block /feedback long
	// enough for the receiver to stop rendering video while audio continues.
	session.startWorker(func() { session.dataHeartbeatLoop(sessionCtx) })
	session.startWorker(func() { session.feedbackLoop(sessionCtx) })

	setupSucceeded = true
	return session, nil
}

func addModernScreenAudioStreamFields(stream map[string]interface{}, key []byte, controlPort int) {
	// Modern connection dictionaries replace the legacy top-level controlPort.
	delete(stream, "controlPort")
	if len(key) > 0 {
		stream["shk"] = key
	} else {
		delete(stream, "shk")
	}
	// Screen audio is routed separately from the receiver's primary media
	// session. usingScreen identifies it as screen audio; isMedia=true instead
	// sends grouped receivers through the main-media readiness path and can leave
	// their audio output waiting indefinitely.
	stream["isMedia"] = false
	stream["supportsDynamicStreamID"] = true
	stream["streamConnections"] = map[string]interface{}{
		"streamConnectionTypeRTP": map[string]interface{}{
			"streamConnectionKeyUseStreamEncryptionKey": len(key) > 0,
		},
		"streamConnectionTypeRTCP": map[string]interface{}{
			"streamConnectionKeyPort": int64(controlPort),
		},
	}
}

func addMediaDataControlStreamConnection(stream map[string]interface{}, seed uint64) bool {
	connections, ok := stream["streamConnections"].(map[string]interface{})
	if !ok {
		return false
	}
	connections["streamConnectionTypeMediaDataControl"] = map[string]interface{}{
		// CFNumber carries the seed as 64 raw bits. The DataStream salt formats
		// that value as an unsigned decimal, including when its high bit is set.
		"streamConnectionKeyEncryptionSeed": int64(seed),
	}
	return true
}

func addScreenAudioStreamFields(stream map[string]interface{}, key []byte, controlPort int, layout audioConnectionLayout) {
	if layout == audioLayoutStreamConnections {
		addModernScreenAudioStreamFields(stream, key, controlPort)
		dbg("[SETUP] audio stream descriptor includes shk (%d bytes) with streamConnections", len(key))
		return
	}

	stream["controlPort"] = int64(controlPort)
	if len(key) == chacha20poly1305.KeySize {
		stream["shk"] = key
		dbg("[SETUP] audio stream descriptor includes shk (%d bytes) with legacy controlPort", len(key))
	}
}

func addFairPlayRootFields(request map[string]interface{}, ekey, eiv []byte, includeEncryptionType bool) bool {
	if len(ekey) == 0 || len(eiv) == 0 {
		return false
	}
	request["ekey"] = ekey
	request["eiv"] = eiv
	if includeEncryptionType {
		request["et"] = int64(32)
	}
	dbg("[SETUP] FairPlay root fields: ekey=%d bytes, eiv=%d bytes", len(ekey), len(eiv))
	return true
}

func (s *MirrorSession) monitorDataConnection(conn net.Conn) {
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			dbg("[DATA-READ] data conn closed: %v", err)
			s.failStream(fmt.Errorf("video data channel closed: %w", err))
			return
		}
		dbg("[DATA-READ] received %d bytes from receiver: %02x", n, buf[:min(n, 64)])
	}
}

func (s *MirrorSession) failStream(err error) {
	if err == nil || s.streamDone == nil {
		return
	}
	s.streamOnce.Do(func() {
		s.streamErrMu.Lock()
		s.streamErr = err
		s.streamErrMu.Unlock()
		close(s.streamDone)
	})
}

func (s *MirrorSession) streamFailure() error {
	if s.streamDone == nil {
		return nil
	}
	select {
	case <-s.streamDone:
		s.streamErrMu.Lock()
		defer s.streamErrMu.Unlock()
		return s.streamErr
	default:
		return nil
	}
}

// stopCaptureOnStreamFailure interrupts a pending capture read when the
// receiver closes its data channel. For daemon broadcasts, Stop removes only
// this session's sink; a directly owned capture is stopped with the dead
// session.
func (s *MirrorSession) stopCaptureOnStreamFailure(capture *ScreenCapture) func() {
	if s.streamDone == nil || capture == nil {
		return func() {}
	}
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-s.streamDone:
			capture.Stop()
		case <-watchDone:
		}
	}()
	return func() { close(watchDone) }
}

// StreamFrames forwards complete encoded pictures with their capture PTS.
// Decoder configuration is sent separately; picture samples retain encoder SEI.
func (s *MirrorSession) StreamFrames(ctx context.Context, capture *ScreenCapture, startDelay time.Duration) error {
	if capture == nil {
		return fmt.Errorf("video capture is nil")
	}
	stopWatching := s.stopCaptureOnStreamFailure(capture)
	defer stopWatching()
	if err := s.streamFailure(); err != nil {
		return err
	}
	var rateReceiverID uint64
	var transportSampler *videoTransportSampler
	if capture.rate != nil {
		rateReceiverID = capture.rate.attachReceiver()
		defer capture.rate.detachReceiver(rateReceiverID)
		transportSampler = newVideoTransportSampler(s.dataConn)
	}
	codec := normalizeVideoCodec(s.videoCodec)
	var reader videoAccessUnitReader = capture
	if capture.frames == nil {
		if codec == VideoCodecHEVC {
			return fmt.Errorf("HEVC requires timestamped access-unit capture")
		}
		reader = newRawH264AccessUnitReader(capture)
	}
	if startDelay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.streamDone:
			return s.streamFailure()
		case <-time.After(startDelay):
		}
	}

	packetizer := mirrorVideoPacketizer{codec: codec}
	frameCount := 0
	var lastMediaPTS time.Time
	var lastProgress time.Time
	var maximumWriteDuration time.Duration
	nextTransportSample := time.Now()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		unit, readErr := reader.ReadVideoAccessUnit()
		if len(unit.AnnexB) != 0 {
			frame := packetizer.packetize(unit.AnnexB)
			if packetizer.ready(frame) {
				timestamp, timeline, ok := s.frameTimeAt(unit.PTS)
				if !ok {
					return fmt.Errorf("map %s capture PTS %v to receiver clock", codec, unit.PTS)
				}
				if frame.keyframe && packetizer.needsConfiguration() {
					config, width, height, err := packetizer.configuration()
					if err != nil {
						return err
					}
					if width > 0 && height > 0 {
						s.videoWidth, s.videoHeight = width, height
					}
					if err := s.sendCodecFrame(config, timestamp); err != nil {
						return fmt.Errorf("send %s codec: %w", codec, err)
					}
					packetizer.configured()
				}
				payload := frame.payload
				if s.streamCipher != nil {
					payload = s.streamCipher(payload)
				}
				writeStarted := time.Now()
				if err := s.sendFrame(payload, frame.keyframe, timestamp, timeline); err != nil {
					return fmt.Errorf("send %s frame: %w", codec, err)
				}
				writeEnded := time.Now()
				if duration := writeEnded.Sub(writeStarted); duration > maximumWriteDuration {
					maximumWriteDuration = duration
				}
				if capture.rate != nil && !writeEnded.Before(nextTransportSample) {
					metrics := videoTransportMetrics{At: writeEnded}
					if transportSampler != nil {
						if sampled, ok := transportSampler.sample(writeEnded); ok {
							metrics = sampled
						}
					}
					metrics.WriteDuration = maximumWriteDuration
					capture.rate.observe(rateReceiverID, metrics)
					maximumWriteDuration = 0
					nextTransportSample = writeEnded.Add(videoTelemetryInterval)
				}
				// Configuration alone does not start audio: wait for a picture.
				if frameCount == 0 {
					select {
					case <-s.firstFrameSent:
					default:
						close(s.firstFrameSent)
					}
				}
				frameCount++
				if capture.finite {
					lastMediaPTS = unit.PTS
				}
				if frameCount <= 12 {
					dbg("[STREAM] %s frame %d key=%v bytes=%d", codec, frameCount, frame.keyframe, len(payload))
				}
				if time.Since(lastProgress) >= 5*time.Second {
					if unit.PTS.IsZero() {
						dbg("[STREAM] %s video progress: sent frame %d, source PTS unavailable", codec, frameCount)
					} else {
						age := time.Since(unit.PTS)
						dbg("[STREAM] %s video progress: sent frame %d, source age=%v local presentation slack=%v",
							codec, frameCount, age, s.timestampBias-age)
					}
					lastProgress = time.Now()
				}
			}
		}
		if readErr != nil {
			if streamErr := s.streamFailure(); streamErr != nil {
				return streamErr
			}
			if readErr == io.EOF {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if capture.finite {
					if frameCount == 0 {
						return fmt.Errorf("video source ended without producing a playable picture")
					}
					// The receiver still has the last pictures queued by PTS.
					lead := s.timestampBias
					if lead <= 0 {
						lead = videoTimestampBias()
					}
					if fps := capture.Format().FPS; fps > 0 {
						lead += time.Second / time.Duration(fps)
					}
					timer := time.NewTimer(time.Until(lastMediaPTS.Add(lead)))
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-s.streamDone:
						return s.streamFailure()
					case <-timer.C:
						return nil
					}
				}
				return fmt.Errorf("capture process exited unexpectedly (EOF)")
			}
			return fmt.Errorf("read %s capture: %w", codec, readErr)
		}
	}
}

func codecConfigNeedsSend(streamPrimed bool, latestSPS, latestPPS, sentSPS, sentPPS []byte) bool {
	return !streamPrimed || !bytes.Equal(latestSPS, sentSPS) || !bytes.Equal(latestPPS, sentPPS)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// h264Parser incrementally extracts NAL units from either Annex-B or length-prefixed AVC streams.
type h264Parser struct {
	buf []byte
}

func newH264Parser() *h264Parser {
	return &h264Parser{buf: make([]byte, 0, 512*1024)}
}

func (p *h264Parser) Push(data []byte) [][]byte {
	p.buf = append(p.buf, data...)

	if hasStartCode(p.buf) {
		return p.pushAnnexB()
	}
	return p.pushAVCC()
}

func (p *h264Parser) pushAnnexB() [][]byte {
	var out [][]byte

	for {
		start := findStartCode(p.buf, 0)
		if start < 0 {
			if len(p.buf) > 1024*1024 {
				p.buf = p.buf[len(p.buf)-128*1024:]
			}
			break
		}

		next := findStartCode(p.buf, start+3)
		if next < 0 {
			if start > 0 {
				p.buf = append([]byte(nil), p.buf[start:]...)
			}
			break
		}

		nal := append([]byte(nil), p.buf[start:next]...)
		out = append(out, nal)
		p.buf = p.buf[next:]
	}

	return out
}

func (p *h264Parser) pushAVCC() [][]byte {
	var out [][]byte

	for {
		if len(p.buf) < 4 {
			break
		}

		nalLen := int(binary.BigEndian.Uint32(p.buf[:4]))
		if nalLen <= 0 || nalLen > 16*1024*1024 {
			dbg("[STREAM] invalid AVCC NAL length %d, dropping %d buffered bytes", nalLen, len(p.buf))
			p.buf = p.buf[:0]
			break
		}
		if len(p.buf) < 4+nalLen {
			break
		}

		nal := make([]byte, 4+nalLen)
		binary.BigEndian.PutUint32(nal[:4], uint32(1))
		copy(nal[4:], p.buf[4:4+nalLen])
		out = append(out, nal)
		p.buf = p.buf[4+nalLen:]
	}

	return out
}

func hasStartCode(b []byte) bool {
	return findStartCode(b, 0) >= 0
}

func findStartCode(b []byte, from int) int {
	if from < 0 {
		from = 0
	}
	for i := from; i+3 < len(b); i++ {
		if b[i] == 0x00 && b[i+1] == 0x00 {
			if b[i+2] == 0x01 {
				return i
			}
			if i+3 < len(b) && b[i+2] == 0x00 && b[i+3] == 0x01 {
				return i
			}
		}
	}
	return -1
}

// splitAnnexBAccessUnit splits a complete, marker-delimited access unit. Unlike
// h264Parser it can return the final NAL immediately because the RTP marker has
// already established the end of the frame.
func splitAnnexBAccessUnit(data []byte) [][]byte {
	start := findStartCode(data, 0)
	if start < 0 {
		return nil
	}
	var nals [][]byte
	for start >= 0 {
		next := findStartCode(data, start+3)
		if next < 0 {
			nals = append(nals, data[start:])
			break
		}
		nals = append(nals, data[start:next])
		start = next
	}
	return nals
}

// stripStartCode removes the Annex-B start code prefix (00 00 01 or 00 00 00 01).
func stripStartCode(nal []byte) []byte {
	if len(nal) >= 4 && nal[0] == 0 && nal[1] == 0 && nal[2] == 0 && nal[3] == 1 {
		return nal[4:]
	}
	if len(nal) >= 3 && nal[0] == 0 && nal[1] == 0 && nal[2] == 1 {
		return nal[3:]
	}
	return nal
}

// h264BitReader reads bits and Exp-Golomb codes from an H.264 RBSP byte slice.
type h264BitReader struct {
	data []byte
	pos  int  // bit position
	err  bool // set if a read ran past the end of data
}

func (r *h264BitReader) readBit() uint {
	if r.pos >= len(r.data)*8 {
		r.err = true
		return 0
	}
	b := r.data[r.pos>>3]
	bit := (b >> uint(7-(r.pos&7))) & 1
	r.pos++
	return uint(bit)
}

func (r *h264BitReader) readBits(n int) uint {
	var v uint
	for i := 0; i < n; i++ {
		v = (v << 1) | r.readBit()
	}
	return v
}

// readUE reads an unsigned Exp-Golomb coded value.
func (r *h264BitReader) readUE() uint {
	zeros := 0
	for r.readBit() == 0 {
		if r.err || zeros > 31 {
			r.err = true
			return 0
		}
		zeros++
	}
	if zeros == 0 {
		return 0
	}
	return (1 << uint(zeros)) - 1 + r.readBits(zeros)
}

// readSE reads a signed Exp-Golomb coded value.
func (r *h264BitReader) readSE() int {
	k := r.readUE()
	if k&1 != 0 {
		return int((k + 1) / 2)
	}
	return -int(k / 2)
}

// stripEmulationPrevention removes H.264 emulation prevention bytes
// (00 00 03 -> 00 00) from an RBSP byte slice.
func stripEmulationPrevention(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for i := 0; i < len(b); i++ {
		if zeros >= 2 && b[i] == 0x03 && i+1 < len(b) && b[i+1] <= 0x03 {
			zeros = 0
			continue // drop the emulation prevention byte
		}
		if b[i] == 0 {
			zeros++
		} else {
			zeros = 0
		}
		out = append(out, b[i])
	}
	return out
}

// spsDimensions parses an H.264 SPS NAL (raw, including the 1-byte NAL header,
// without a start code) and returns the coded picture width and height in
// pixels. ok is false if the SPS could not be parsed. Crop offsets are
// interpreted assuming 4:2:0 chroma, which is the only format the capture
// encoders emit.
func spsDimensions(sps []byte) (width, height int, ok bool) {
	if len(sps) < 4 || sps[0]&0x1f != 7 {
		return 0, 0, false
	}
	r := &h264BitReader{data: stripEmulationPrevention(sps[1:])}

	profileIDC := r.readBits(8)
	r.readBits(8) // constraint_set flags + reserved
	r.readBits(8) // level_idc
	r.readUE()    // seq_parameter_set_id

	switch profileIDC {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chromaFormatIDC := r.readUE()
		if chromaFormatIDC == 3 {
			r.readBit() // separate_colour_plane_flag
		}
		r.readUE()  // bit_depth_luma_minus8
		r.readUE()  // bit_depth_chroma_minus8
		r.readBit() // qpprime_y_zero_transform_bypass_flag
		if r.readBit() == 1 {
			n := 8
			if chromaFormatIDC == 3 {
				n = 12
			}
			for i := 0; i < n; i++ {
				if r.readBit() == 1 {
					size := 16
					if i >= 6 {
						size = 64
					}
					lastScale := 8
					nextScale := 8
					for j := 0; j < size; j++ {
						if nextScale != 0 {
							nextScale = (lastScale + r.readSE() + 256) % 256
						}
						if nextScale != 0 {
							lastScale = nextScale
						}
					}
				}
			}
		}
	}

	r.readUE() // log2_max_frame_num_minus4
	picOrderCntType := r.readUE()
	if picOrderCntType == 0 {
		r.readUE() // log2_max_pic_order_cnt_lsb_minus4
	} else if picOrderCntType == 1 {
		r.readBit() // delta_pic_order_always_zero_flag
		r.readSE()  // offset_for_non_ref_pic
		r.readSE()  // offset_for_top_to_bottom_field
		for n := r.readUE(); n > 0; n-- {
			r.readSE() // offset_for_ref_frame[i]
		}
	}
	r.readUE()  // max_num_ref_frames
	r.readBit() // gaps_in_frame_num_value_allowed_flag

	picWidthInMbsMinus1 := r.readUE()
	picHeightInMapUnitsMinus1 := r.readUE()
	frameMbsOnlyFlag := r.readBit()
	if frameMbsOnlyFlag == 0 {
		r.readBit() // mb_adaptive_frame_field_flag
	}
	r.readBit() // direct_8x8_inference_flag

	var cropLeft, cropRight, cropTop, cropBottom uint
	if r.readBit() == 1 { // frame_cropping_flag
		cropLeft = r.readUE()
		cropRight = r.readUE()
		cropTop = r.readUE()
		cropBottom = r.readUE()
	}
	if r.err {
		return 0, 0, false
	}

	w := int(picWidthInMbsMinus1+1) * 16
	h := int(2-frameMbsOnlyFlag) * int(picHeightInMapUnitsMinus1+1) * 16
	// 4:2:0: CropUnitX = SubWidthC = 2, CropUnitY = SubHeightC*(2-frameMbsOnlyFlag).
	cropUnitX := 2
	cropUnitY := 2 * int(2-frameMbsOnlyFlag)
	w -= int(cropLeft+cropRight) * cropUnitX
	h -= int(cropTop+cropBottom) * cropUnitY
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

// buildAVCCConfig builds an AVCDecoderConfigurationRecord (avcC) from raw SPS
// and PPS, including the required 4-byte trailer (02 00 00 00).
func buildAVCCConfig(sps, pps []byte) []byte {
	avcCLen := 6 + 2 + len(sps) + 1 + 2 + len(pps)
	payload := make([]byte, avcCLen+4) // +4 for trailer
	payload[0] = 0x01                  // configurationVersion = 1
	payload[1] = sps[1]                // AVCProfileIndication
	payload[2] = sps[2]                // profile_compatibility
	payload[3] = sps[3]                // AVCLevelIndication
	payload[4] = 0xff                  // lengthSizeMinusOne = 3 (4-byte NALU lengths)
	payload[5] = 0xe1                  // numSequenceParameterSets = 1
	binary.BigEndian.PutUint16(payload[6:8], uint16(len(sps)))
	copy(payload[8:], sps)
	off := 8 + len(sps)
	payload[off] = 0x01 // numPictureParameterSets = 1
	binary.BigEndian.PutUint16(payload[off+1:off+3], uint16(len(pps)))
	copy(payload[off+3:], pps)
	// 4-byte trailer
	payload[avcCLen] = 0x02
	return payload
}

// isFirstSlice returns true if the raw NAL (without start code) represents the
// first slice of a new access unit. It reads first_mb_in_slice (the first
// Exp-Golomb coded value in the slice header, right after the NAL header byte).
// A value of 0 means this slice starts at macroblock 0 — i.e. a new frame.
// This is used to detect AU boundaries when AUD NALUs are absent.
func isFirstSlice(raw []byte) bool {
	if len(raw) < 2 {
		return false
	}
	// raw[0] is the NAL header byte; slice header starts at raw[1].
	// first_mb_in_slice is Exp-Golomb coded: leading zeros + 1 + value bits.
	// If the first bit is 1, the value is 0 (i.e. first macroblock).
	return raw[1]&0x80 != 0
}

// sendCodecFrame sends an unencrypted decoder-configuration packet (header
// type 0x01 0x00). H.264 carries avcC with option 0x16; HEVC carries a complete
// hvc1/hvcC sample description with option 0x1e.
func (s *MirrorSession) sendCodecFrame(payload []byte, ntpTimestamp uint64, codecs ...VideoCodec) error {
	s.frameSeq++
	var header [128]byte
	binary.LittleEndian.PutUint32(header[0:4], uint32(len(payload)))
	header[4] = 0x01 // payload type = SPS+PPS codec packet (unencrypted)
	header[5] = 0x00
	codec := normalizeVideoCodec(s.videoCodec)
	if len(codecs) > 0 {
		codec = normalizeVideoCodec(codecs[0])
	}
	header[6] = 0x16 // H.264 generic format description
	if codec == VideoCodecHEVC {
		header[6] = 0x1e // HEVC hvc1/hvcC generic format description
	}
	header[7] = 0x01
	binary.LittleEndian.PutUint64(header[8:16], ntpTimestamp)
	// APScreenProtocolHeader carries the encoded video size followed by source
	// and destination CGRects. Genuine senders populate the rects from sample
	// buffer metadata. Our capture has no separate placement metadata, so both
	// rects describe the complete encoded raster with zero origins. The receiver's
	// advertised display size is a decoder/capture constraint, not a substitute
	// destination rect.
	putFloat32LE(header[16:20], float32(s.videoWidth))
	putFloat32LE(header[20:24], float32(s.videoHeight))
	putFloat32LE(header[40:44], float32(s.videoWidth))
	putFloat32LE(header[44:48], float32(s.videoHeight))
	putFloat32LE(header[56:60], float32(s.videoWidth))
	putFloat32LE(header[60:64], float32(s.videoHeight))

	dbg("[SEND] codec frame: seq=%d payLen=%d hdr[4:6]=%02x%02x ts=%d",
		s.frameSeq, len(payload), header[4], header[5], ntpTimestamp)
	dbg("[SEND] codec full header: %02x", header)
	dbg("[SEND] codec payload: %02x", payload)

	bufs := net.Buffers{header[:], payload}
	s.dataMu.Lock()
	s.dataConn.SetWriteDeadline(time.Now().Add(1 * time.Second))
	_, err := bufs.WriteTo(s.dataConn)
	s.dataMu.Unlock()
	return err
}

// sendFrame writes a single encrypted VCL frame with the mirroring protocol header.
// payload must be AVCC-encoded (4-byte BE length per NALU, no start codes).
// Header layout (128 bytes), matching APScreenProtocolHeader:
//
//	[0:4]   payload size (LE uint32)
//	[4]     payload type: 0x00 = encrypted video data
//	[5]     0x10 = IDR (keyframe), 0x00 = non-IDR
//	[6:8]   payload option: 0x00 0x00 for encrypted packets
//	[8:16]  NTP network time (LE seconds.32-bit-fraction)
//	[40:48] timeline ID (zero for NTP, receiver ClockID for PTP)
func (s *MirrorSession) sendFrame(auData []byte, isKeyframe bool, networkTimestamp, timelineID uint64) error {
	s.frameSeq++

	// For ChaCha20-Poly1305, the header size includes the 16-byte Poly1305 tag.
	payloadSize := len(auData)
	if s.chachaCipher != nil {
		payloadSize += s.chachaCipher.Overhead() // +16 for Poly1305 tag
	}

	var header [128]byte
	binary.LittleEndian.PutUint32(header[0:4], uint32(payloadSize))
	header[4] = 0x00 // payload type = encrypted video data
	if isKeyframe {
		header[5] = 0x10 // IDR frame indicator
	} else {
		header[5] = 0x00 // non-IDR
	}
	// header[6:8] = 0x00 0x00 for encrypted packets (already zeroed)
	binary.LittleEndian.PutUint64(header[8:16], networkTimestamp)
	binary.LittleEndian.PutUint64(header[40:48], timelineID)

	var framePayload []byte
	if s.chachaCipher != nil {
		// ChaCha20-Poly1305: encrypt with 128-byte header as AAD.
		// Receiver uses chacha20_poly1305_init_64x64 (64-bit counter + 64-bit nonce).
		// Go's IETF ChaCha20-Poly1305 uses 32-bit counter + 96-bit nonce.
		// To make IETF state match 64x64: nonce = [0,0,0,0] + LE64(N)
		// so state[13]=0, state[14]=N_lo, state[15]=N_hi (matching 64x64 layout).
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[4:], s.chachaNonce)
		framePayload = s.chachaCipher.Seal(nil, nonce[:], auData, header[:])
		if s.frameSeq <= 3 {
			dbg("[CHACHA] nonce=%d nonce_hex=%02x plaintext_len=%d ciphertext_len=%d",
				s.chachaNonce, nonce[:], len(auData), len(framePayload))
			dbg("[CHACHA] plaintext[0:min(32)]=%02x", auData[:min(32, len(auData))])
			dbg("[CHACHA] ciphertext[0:min(32)]=%02x", framePayload[:min(32, len(framePayload))])
			dbg("[CHACHA] tag=%02x", framePayload[len(framePayload)-16:])
		}
		s.chachaNonce++
	} else {
		framePayload = auData
	}

	keyframeStr := "non-IDR"
	if isKeyframe {
		keyframeStr = "IDR"
	}

	if s.frameSeq <= 3 {
		dbg("[SEND] %s full header: %02x", keyframeStr, header)
	}

	if s.frameSeq <= 3 || s.frameSeq%300 == 0 {
		dbg("[SEND] %s frame: seq=%d payLen=%d hdr[4:6]=%02x%02x ts=%d",
			keyframeStr, s.frameSeq, len(auData), header[4], header[5], networkTimestamp)
	}

	// Use vectored I/O (writev) to send header + payload in a single syscall,
	// avoiding a copy into a combined buffer.
	bufs := net.Buffers{header[:], framePayload}
	writeStarted := time.Now()
	s.dataMu.Lock()
	s.dataConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := bufs.WriteTo(s.dataConn)
	writeEnded := time.Now()
	reportSlowWrite := writeEnded.Sub(writeStarted) >= 25*time.Millisecond &&
		(s.lastSlowWriteLog.IsZero() || writeEnded.Sub(s.lastSlowWriteLog) >= 5*time.Second)
	if reportSlowWrite {
		s.lastSlowWriteLog = writeEnded
	}
	s.dataMu.Unlock()
	if err != nil {
		dbg("[SEND] write error on frame seq=%d: %v", s.frameSeq, err)
	} else if reportSlowWrite {
		dbg("[SEND] video frame seq=%d spent %v waiting for/local-writing to the TCP socket", s.frameSeq, writeEnded.Sub(writeStarted))
	}
	return err
}

// writeAll handles short writes from an io.Writer.
func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return fmt.Errorf("short write: wrote %d of %d bytes", n, len(data))
		}
		data = data[n:]
	}
	return nil
}

func putFloat32LE(dst []byte, value float32) {
	binary.LittleEndian.PutUint32(dst, math.Float32bits(value))
}

// deriveVideoKeys derives the AES-128-CTR key/IV for video encryption.
// Per UxPlay mirror_buffer.c: SHA-512("AirPlayStreamKey<id>" + shk)[:16] and SHA-512("AirPlayStreamIV<id>" + shk)[:16].
func deriveVideoKeys(shk []byte, streamConnectionID int64) (key, iv []byte) {
	h := sha512.New()
	h.Write([]byte(fmt.Sprintf("AirPlayStreamKey%d", uint64(streamConnectionID))))
	h.Write(shk)
	key = h.Sum(nil)[:16]

	h.Reset()
	h.Write([]byte(fmt.Sprintf("AirPlayStreamIV%d", uint64(streamConnectionID))))
	h.Write(shk)
	iv = h.Sum(nil)[:16]
	return
}

// generateAudioChaChaKey creates the direct 32-byte RTP audio key published in
// shk. Modern buffered audio does not HKDF-derive this key from the HAP session;
// the sender generates a fresh random key, creates the audio cryptor from it,
// and publishes that same value via shk + streamConnectionKeyUseStreamEncryptionKey.
func generateAudioChaChaKey(randReader io.Reader) ([]byte, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(randReader, key); err != nil {
		return nil, fmt.Errorf("generate audio chacha key: %w", err)
	}
	return key, nil
}

// deriveChaChaKey derives a 32-byte ChaCha20-Poly1305 key using HKDF-SHA512 for
// mirroring data streams such as encrypted video/control channels, not RTP audio:
//   - IKM: pair-verify X25519 ECDH shared secret (or raw FP aesKey as fallback)
//   - Salt: "DataStream-Salt" + decimal(streamConnectionID)
//   - Info: "DataStream-Output-Encryption-Key" (sender→receiver screen data direction)
//
// "Output" refers to the sender's output direction.
func deriveChaChaKey(ikm []byte, streamConnectionID int64) ([]byte, error) {
	salt := []byte(fmt.Sprintf("DataStream-Salt%d", uint64(streamConnectionID)))
	info := []byte("DataStream-Output-Encryption-Key")

	hkdfReader := hkdf.New(sha512.New, ikm, salt, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, fmt.Errorf("hkdf expand: %w", err)
	}
	return key, nil
}

// dataHeartbeatLoop sends periodic heartbeat frames on the data channel.
// AirMyPC sends these every ~1s: 128-byte header with byte4=0x02, bytes6-7=0x1e00, no payload.
// Waits until the first video frame has been sent before starting.
func (s *MirrorSession) dataHeartbeatLoop(ctx context.Context) {
	// Wait for first video frame before sending heartbeats
	select {
	case <-ctx.Done():
		return
	case <-s.firstFrameSent:
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			header := make([]byte, 128)
			header[4] = 0x02
			header[6] = 0x1e
			s.dataMu.Lock()
			s.dataConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			err := writeAll(s.dataConn, header)
			s.dataMu.Unlock()
			if err != nil {
				dbg("[HEARTBEAT] data channel heartbeat failed: %v", err)
				s.failStream(fmt.Errorf("video data channel heartbeat: %w", err))
				return
			}
		}
	}
}

// feedbackLoop sends AirPlay's periodic POST /feedback request every two
// seconds. The first request is immediate, matching Apple sender captures and
// keeping the session alive while interactive capture permission is pending.
func (s *MirrorSession) feedbackLoop(ctx context.Context) {
	// Start immediately after SETUP. Wayland's permission UI can delay the first
	// captured frame for several seconds, but the receiver's feedback timeout is
	// already running by then.
	sendFeedback := func() {
		body, headers, err := s.client.rtspRequest("POST", "/feedback", "", nil, nil)
		receivedAt := time.Now()
		if err != nil {
			dbg("[FEEDBACK] error: %v", err)
			return
		}
		if s.mediaClock != nil {
			if err := s.mediaClock.reanchor(headers, receivedAt); err != nil {
				dbg("[PTP] feedback clock update ignored: %v", err)
			}
		}
		if len(body) == 0 {
			return
		}
		var fbResp map[string]interface{}
		if _, err := plist.Unmarshal(body, &fbResp); err == nil {
			dbg("[FEEDBACK] response: %+v", fbResp)
		} else {
			dbg("[FEEDBACK] response (%d bytes): %02x", len(body), body)
		}
	}

	// Send immediate first feedback — iPhone does this within ~1s of streaming.
	sendFeedback()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// /feedback is a connection-scoped AirPlay endpoint, not a media-session
			// URI underneath the session UUID.
			sendFeedback()
		}
	}
}

func (s *MirrorSession) startWorker(worker func()) {
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		worker()
	}()
}

func (s *MirrorSession) Close() error {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		s.workers.Wait()

		// Send TEARDOWN to cleanly end the RTSP session on the receiver.
		if s.sessionURI != "" && s.client != nil {
			_, _, err := s.client.rtspRequest("TEARDOWN", s.sessionURI, "", nil, nil)
			if err != nil {
				dbg("[TEARDOWN] error: %v", err)
			} else {
				dbg("[TEARDOWN] sent for %s", s.sessionURI)
			}
		}
		if s.audioStream != nil {
			s.audioStream.Close()
		}
		if s.mediaDataConn != nil {
			_ = s.mediaDataConn.Close()
		}
		if s.eventConn != nil {
			_ = s.eventConn.Close()
		}
		if s.timingConn != nil {
			_ = s.timingConn.Close()
		}
		if s.releasePTPClock != nil {
			s.releasePTPClock()
		}
		if s.dataConn != nil {
			s.closeErr = s.dataConn.Close()
		}
	})
	return s.closeErr
}

// plistInt extracts an integer from a plist value (uint64, int64, or float64).
func plistInt(v interface{}) int {
	switch n := v.(type) {
	case uint64:
		return int(n)
	case uint32:
		return int(n)
	case int64:
		return int(n)
	case int32:
		return int(n)
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}

func plistUint64(v interface{}) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case uint32:
		return uint64(n)
	case int64:
		return uint64(n)
	case int32:
		return uint64(n)
	case int:
		return uint64(n)
	}
	return 0
}

func localIPForConnection(conn net.Conn) (string, error) {
	if conn == nil {
		return "", fmt.Errorf("connection is not open")
	}
	address, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || address.IP == nil || address.IP.IsUnspecified() {
		return "", fmt.Errorf("connection has unusable local address %v", conn.LocalAddr())
	}
	return address.IP.String(), nil
}

// plistStreamPorts extracts RTP/RTCP ports from either legacy stream fields or
// modern streamConnections dictionaries.
func plistStreamPorts(stream map[string]interface{}) (dataPort, controlPort int) {
	dataPort = plistInt(stream["dataPort"])
	controlPort = plistInt(stream["controlPort"])

	streamConnections, ok := stream["streamConnections"].(map[string]interface{})
	if !ok {
		return dataPort, controlPort
	}
	if rtp, ok := streamConnections["streamConnectionTypeRTP"].(map[string]interface{}); ok {
		if port := plistInt(rtp["streamConnectionKeyPort"]); port > 0 {
			dataPort = port
		}
	}
	if rtcp, ok := streamConnections["streamConnectionTypeRTCP"].(map[string]interface{}); ok {
		if port := plistInt(rtcp["streamConnectionKeyPort"]); port > 0 {
			controlPort = port
		}
	}
	return dataPort, controlPort
}

func plistMediaDataControlPort(stream map[string]interface{}) int {
	streamConnections, ok := stream["streamConnections"].(map[string]interface{})
	if !ok {
		return 0
	}
	control, ok := streamConnections["streamConnectionTypeMediaDataControl"].(map[string]interface{})
	if !ok {
		return 0
	}
	return plistInt(control["streamConnectionKeyPort"])
}

// HasAudio returns true if the session has an active audio stream.
func (s *MirrorSession) HasAudio() bool {
	return s.audioStream != nil
}

// PlayoutTiming reports the timing protocol and current capture-to-playout leads.
func (s *MirrorSession) PlayoutTiming() (clock string, video, audio time.Duration) {
	if s.audioStream != nil && !s.noAudio {
		audio = audioLatencyDuration(s.audioStream.currentLatencySamples())
	}
	return s.timingProtocol, s.timestampBias, audio
}

// SetAudioMuted updates mirrored audio volume on the receiver. AirPlay uses
// -144 dB as its mute sentinel. Unmute restores the last known playback level.
func (s *MirrorSession) SetAudioMuted(muted bool) error {
	if s == nil || s.client == nil || s.sessionURI == "" {
		return fmt.Errorf("audio control unavailable")
	}
	// A session started with audio disabled must not write the receiver's volume.
	// The session still negotiates an audio stream, so HasAudio() alone is not
	// sufficient to distinguish this mode.
	if s.noAudio {
		return fmt.Errorf("audio control unavailable: session was started with audio disabled")
	}

	s.receiverVolumeMu.Lock()
	defer s.receiverVolumeMu.Unlock()
	volumeDB := s.receiverVolumeDB
	if !s.receiverVolumeDBKnown {
		volumeDB = airPlayDefaultVolumeDB
	}
	if muted {
		volumeDB = airPlayMutedVolumeDB
	}
	volumeDB = normalizeOutgoingVolume(volumeDB)
	if _, err := s.requestReceiverVolume("SET_PARAMETER", audioVolumeBody(volumeDB)); err != nil {
		return fmt.Errorf("set audio muted=%t: %w", muted, err)
	}
	s.receiverMuted = muted
	return nil
}

// ReceiverVolume reads the receiver's current AirPlay volume.
func (s *MirrorSession) ReceiverVolume() (float64, error) {
	if s.noAudio {
		return 0, errors.New("session audio is disabled")
	}
	s.receiverVolumeMu.Lock()
	defer s.receiverVolumeMu.Unlock()
	body, err := s.requestReceiverVolume("GET_PARAMETER", []byte("volume\r\n"))
	if err != nil {
		return 0, err
	}
	db, err := parseReceiverVolume(body)
	if err == nil && !s.receiverMuted && validateReceiverVolume(db) == nil {
		s.receiverVolumeDB, s.receiverVolumeDBKnown = db, true
	}
	return db, err
}

// SetReceiverVolume sets the playback level. A muted stream keeps the new
// level for unmute.
func (s *MirrorSession) SetReceiverVolume(db float64) error {
	if err := validateReceiverVolume(db); err != nil {
		return err
	}
	if s.noAudio {
		return errors.New("session audio is disabled")
	}
	s.receiverVolumeMu.Lock()
	defer s.receiverVolumeMu.Unlock()
	if !s.receiverMuted {
		if _, err := s.requestReceiverVolume("SET_PARAMETER", audioVolumeBody(db)); err != nil {
			return err
		}
	}
	s.receiverVolumeDB, s.receiverVolumeDBKnown = db, true
	return nil
}

func (s *MirrorSession) requestReceiverVolume(method string, parameters []byte) ([]byte, error) {
	body, _, err := s.client.httpRequestWithHeadersTimeout(method, s.sessionURI, "text/parameters", parameters, receiverVolumeRequestTimeout)
	if hasIncompleteResponse(err) {
		// A partial reply makes the shared control connection unusable. A
		// complete refusal can be reported without interrupting playback.
		_ = s.client.Close()
		s.failStream(fmt.Errorf("receiver volume request: %w", err))
	}
	return body, err
}

func validateReceiverVolume(db float64) error {
	if math.IsNaN(db) || db < airPlayMinimumVolumeDB || db > 0 {
		return fmt.Errorf("receiver volume must be between %.0f and 0 dB", airPlayMinimumVolumeDB)
	}
	return nil
}

// AudioStream returns the audio stream for this session (may be nil).
func (s *MirrorSession) AudioStream() *AudioStream {
	return s.audioStream
}

// ntpTimingResponder replies to NTP timing requests from the receiver.
func ntpTimingResponder(ctx context.Context, conn net.PacketConn) {
	respondToNTPTiming(ctx, conn, ntpBootTimestamp, nil)
}

func respondToNTPTiming(ctx context.Context, conn net.PacketConn, clock func() uint64, peer net.IP) {
	buf := make([]byte, 128)
	for {
		select {
		case <-ctx.Done():
			conn.Close()
			return
		default:
		}
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			dbg("[NTP] read error: %v", err)
			return
		}
		dbg("[NTP] received %d bytes from %s: %02x", n, addr, buf[:min(n, 32)])

		// 0xd2 is the timing request and 0xd3 its response. A receiver may
		// answer a sender-initiated probe on this same socket; never answer that
		// response or the peers form a response loop.
		if !isNTPTimingRequest(buf[:n]) {
			continue
		}

		if peer != nil {
			udpAddr, ok := addr.(*net.UDPAddr)
			if !ok || !udpAddr.IP.Equal(peer) {
				continue
			}
		}

		// Log the receiver's send timestamp for timing analysis.
		senderTS := binary.BigEndian.Uint64(buf[24:32])
		dbg("[NTP] receiver transmit timestamp: 0x%016x (sec=%d)", senderTS, senderTS>>32)

		// Build response: echo back with our timestamps. Timing responses add the
		// NTP epoch while video frame timestamps use raw boot-relative time. A
		// receiver subtracts the epoch from the timing response so both resolve to
		// the same boot-relative time base.
		reply := make([]byte, 32)
		copy(reply, buf[:32])
		reply[0] = 0x80
		reply[1] = 0xd3

		now := clock()
		// Bytes 8-15: Reference = sender's transmit timestamp
		copy(reply[8:16], buf[24:32])
		// Bytes 16-23: Receive timestamp = now (NTP format, BE)
		binary.BigEndian.PutUint64(reply[16:24], now)
		// Bytes 24-31: Transmit timestamp = now (NTP format, BE)
		binary.BigEndian.PutUint64(reply[24:32], now)

		if _, err := conn.WriteTo(reply, addr); err != nil {
			dbg("[NTP] write error: %v", err)
		} else {
			dbg("[NTP] sent timing reply to %s", addr)
		}
	}
}

func isNTPTimingRequest(packet []byte) bool {
	return len(packet) >= 32 && packet[0] == 0x80 && packet[1] == 0xd2
}

// sendNTPTimingProbes initiates timing with receivers that return their own
// timingPort instead of probing the sender's advertised port. The responder on
// conn consumes and ignores the corresponding 0xd3 packets.
func sendNTPTimingProbes(ctx context.Context, conn net.PacketConn, host string, port int) {
	sendNTPTimingProbesWithClock(ctx, conn, host, port, ntpBootTimestamp)
}

func sendNTPTimingProbesWithClock(ctx context.Context, conn net.PacketConn, host string, port int, clock func() uint64) {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		dbg("[NTP] resolve receiver timing port: %v", err)
		return
	}
	for sequence := uint16(1); sequence <= 3; sequence++ {
		request := make([]byte, 32)
		request[0], request[1] = 0x80, 0xd2
		binary.BigEndian.PutUint16(request[2:4], sequence)
		binary.BigEndian.PutUint64(request[24:32], clock())
		if _, err := conn.WriteTo(request, addr); err != nil {
			dbg("[NTP] send timing probe to %s: %v", addr, err)
			return
		}
		if sequence == 3 {
			return
		}

		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		}
	}
}

// uuidToMAC converts a UUID-ish string to a stable locally-administered MAC address.
// Falls back to a fixed MAC if the UUID does not contain enough hex digits.
func uuidToMAC(id string) string {
	hex := strings.ReplaceAll(strings.ToLower(id), "-", "")
	if len(hex) < 12 {
		return "02:00:00:00:00:01"
	}
	b := []byte(hex[:12])
	parts := []string{
		string(b[0:2]),
		string(b[2:4]),
		string(b[4:6]),
		string(b[6:8]),
		string(b[8:10]),
		string(b[10:12]),
	}
	parts[0] = "02"
	return strings.ToUpper(strings.Join(parts, ":"))
}

// appStartTime is the fallback reference when a system boot clock is unavailable.
var appStartTime = time.Now()

// ntpTimeNow returns a 64-bit NTP fixed-point timestamp for mirroring frame headers.
// Format: upper 32 bits = seconds, lower 32 bits = fractional seconds (1/2^32).
// It uses boot-relative time without an epoch offset.
//
// A forward bias is added so that frame timestamps are intentionally ahead of
// wall-clock boot time. This avoids first-frame base_time edge cases and also
// acts as the sender-side playout latency target.
func videoTimestampBias() time.Duration {
	bias := TargetLatency()
	if bias < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return bias
}

func ntpTimeNow() uint64 {
	return ntpTimeWithBias(videoTimestampBias())
}

// frameTimeNow returns one atomic timestamp/timeline pair for a VCL header.
func (s *MirrorSession) frameTimeNow() (timestamp, timelineID uint64) {
	timestamp, timelineID, _ = s.frameTimeAt(time.Time{})
	return timestamp, timelineID
}

// frameTimeAt converts an encoded access unit's original local capture PTS to
// the receiver's media timeline, then adds this session's negotiated playout
// lead. An expired PTS cannot be repaired by assigning old content a new
// output-time timestamp. Plausible late frames keep their original timestamp:
// dropping an encoded reference picture would invalidate the rest of its GOP.
// A false result is reserved for an invalid or unmappable timestamp and
// terminates the stream rather than silently poisoning the decoder reference
// chain.
// Only a zero PTS, used by the legacy unframed capture path, intentionally
// retains the historical output-time fallback. A malformed nonzero PTS is not
// safe to relabel and is rejected.
func (s *MirrorSession) frameTimeAt(capturedAt time.Time) (timestamp, timelineID uint64, mapped bool) {
	now := time.Now()
	if s.frameClockNow != nil {
		now = s.frameClockNow()
	}
	return s.frameTimeAtNow(capturedAt, now)
}

func (s *MirrorSession) frameTimeAtNow(capturedAt, now time.Time) (timestamp, timelineID uint64, mapped bool) {
	bias := s.timestampBias
	if bias <= 0 {
		bias = videoTimestampBias()
	}
	if !capturedAt.IsZero() {
		age := now.Sub(capturedAt)
		if age >= -time.Second && age <= 30*time.Second {
			// Leave a small delivery margin for diagnostics. A late encoded frame must
			// still be sent at its original deadline so H.264 reference continuity is
			// preserved; the receiver decides whether its presentation is too late.
			if age > bias-5*time.Millisecond {
				if !s.latePTSReported {
					dbg("[STREAM] capture PTS is %v old with %v playout lead; forwarding late frame with original timestamp", age, bias)
				}
				s.latePTSReported = true
			}
			if s.mediaClock != nil {
				if timestamp, timelineID, ok := s.mediaClock.at(capturedAt, bias); ok {
					return s.monotonicFrameTime(timestamp), timelineID, true
				}
			} else if presentation, ok := addDurationToBootTime(capturedAt.Sub(now) + bias); ok {
				return s.monotonicFrameTime(compactTimestamp(presentation)), 0, true
			}
			if !s.latePTSReported {
				dbg("[STREAM] could not map nonzero capture PTS")
			}
			s.latePTSReported = true
			return 0, 0, false
		} else {
			if !s.latePTSReported {
				dbg("[STREAM] capture PTS has implausible age %v", age)
			}
			s.latePTSReported = true
			return 0, 0, false
		}
	}
	if s.mediaClock != nil {
		if timestamp, timelineID, ok := s.mediaClock.at(now, bias); ok {
			return s.monotonicFrameTime(timestamp), timelineID, true
		}
	}
	return s.monotonicFrameTime(ntpTimeWithBias(bias)), 0, true
}

func addDurationToBootTime(delta time.Duration) (time.Duration, bool) {
	presentation := bootRelativeNow() + delta
	if presentation < 0 {
		return 0, false
	}
	return presentation, true
}

func (s *MirrorSession) monotonicFrameTime(timestamp uint64) uint64 {
	if timestamp <= s.lastFrameTimestamp {
		timestamp = s.lastFrameTimestamp + 1
	}
	s.lastFrameTimestamp = timestamp
	return timestamp
}

// audioClockNow returns the current clock time without video's playout lead.
// The receiver applies the negotiated audio latency separately.
func (s *MirrorSession) audioClockNow() (timestamp, timelineID uint64) {
	if s.mediaClock != nil {
		if timestamp, timelineID, ok := s.mediaClock.now(0); ok {
			return timestamp, timelineID
		}
	}
	return ntpBootTimestamp(), 0
}

func ntpTimeWithBias(bias time.Duration) uint64 {
	if bias < 5*time.Millisecond {
		bias = 5 * time.Millisecond
	}
	return compactTimestamp(bootRelativeNow() + bias)
}

func compactTimestamp(d time.Duration) uint64 {
	if d < 0 {
		d = 0
	}
	sec := uint64(d / time.Second)
	nsecFrac := uint64(d % time.Second)
	frac := (nsecFrac << 32) / uint64(time.Second)
	return (sec << 32) | frac
}

// allocateConsecutiveUDPPorts allocates `count` consecutive UDP port numbers:
// timing(N), control(N+1), and data(N+2).
func allocateConsecutiveUDPPorts(count int) ([]net.PacketConn, error) {
	return allocateConsecutiveUDPPortsInRange(count, 0, 0)
}

// allocateConsecutiveUDPPortsInRange allocates `count` consecutive UDP ports.
// When portMin/portMax are zero, the OS picks ephemeral ports. Otherwise the
// search is limited to [portMin, portMax] inclusive.
func allocateConsecutiveUDPPortsInRange(count, portMin, portMax int) ([]net.PacketConn, error) {
	if portMin == 0 && portMax == 0 {
		for attempt := 0; attempt < 20; attempt++ {
			conns, ok := tryConsecutiveUDP(0, count)
			if ok {
				return conns, nil
			}
			for _, c := range conns {
				c.Close()
			}
		}
		return nil, fmt.Errorf("could not allocate %d consecutive UDP ports after 20 attempts", count)
	}
	if portMin <= 0 || portMax <= 0 || portMin > portMax {
		return nil, fmt.Errorf("invalid UDP port range %d-%d", portMin, portMax)
	}
	if portMax-portMin+1 < count {
		return nil, fmt.Errorf("UDP port range %d-%d too small for %d consecutive ports", portMin, portMax, count)
	}
	for base := portMin; base <= portMax-count+1; base++ {
		conns, ok := tryConsecutiveUDP(base, count)
		if ok {
			return conns, nil
		}
		for _, c := range conns {
			c.Close()
		}
	}
	return nil, fmt.Errorf("no %d consecutive free UDP ports in range %d-%d", count, portMin, portMax)
}

// tryConsecutiveUDP attempts to bind `count` consecutive UDP ports starting at
// `base`. When base==0 the first port is OS-assigned and subsequent ports are
// base+1, base+2, ... Returns the conns and whether all binds succeeded;
// caller is responsible for closing partial results on failure.
func tryConsecutiveUDP(base, count int) ([]net.PacketConn, bool) {
	first, err := net.ListenPacket("udp", fmt.Sprintf(":%d", base))
	if err != nil {
		return nil, false
	}
	actualBase := first.LocalAddr().(*net.UDPAddr).Port
	conns := []net.PacketConn{first}
	for i := 1; i < count; i++ {
		c, err := net.ListenPacket("udp", fmt.Sprintf(":%d", actualBase+i))
		if err != nil {
			return conns, false
		}
		conns = append(conns, c)
	}
	return conns, true
}

// ntpBootTimestamp returns a 64-bit NTP fixed-point timestamp using boot-relative
// time with the NTP epoch (1900-01-01) added. Removing that epoch yields the same
// boot-relative seconds carried by video frame headers via ntpTimeNow().
const secondsFrom1900To1970 = 2208988800

func ntpBootTimestamp() uint64 {
	d := bootRelativeNow()
	sec := uint64(d/time.Second) + secondsFrom1900To1970
	nsecFrac := uint64(d % time.Second)
	frac := (nsecFrac << 32) / uint64(time.Second)
	return (sec << 32) | frac
}

func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// debugDumpPlist logs a plist map in a stable key order, summarising byte
// slices by length and hex prefix. Lets the whole SETUP descriptor be diffed
// between receiver configurations that accept it and ones that reject it.
func debugDumpPlist(label string, m map[string]interface{}) {
	if !DebugMode() {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	dbg("[SETUP] %s (%d keys):", label, len(keys))
	for _, k := range keys {
		switch v := m[k].(type) {
		case []byte:
			dbg("[SETUP]   %s = <%d bytes> %s", k, len(v), hex.EncodeToString(v[:min(len(v), 16)]))
		case map[string]interface{}:
			inner := make([]string, 0, len(v))
			for ik := range v {
				inner = append(inner, ik)
			}
			sort.Strings(inner)
			dbg("[SETUP]   %s = map%v", k, inner)
		case []interface{}:
			dbg("[SETUP]   %s = list of %d", k, len(v))
		default:
			dbg("[SETUP]   %s = %v", k, v)
		}
	}
}
