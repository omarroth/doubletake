package airplay

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

// AirPlaySender on macOS 27.3.1 (26C91) uses the short form of
// 1015.8.1.5.3 for both control SETUP and the RTSP User-Agent.
const (
	airPlaySourceVersion = "1015.8.1"
	airPlayUserAgent     = "AirPlay/" + airPlaySourceVersion
)

// The control session identifies the sender independently of the media
// streams that follow it. Use the host OS and avoid inventing an OS build.
func sessionFields(deviceID, uuid, name, timing string) map[string]any {
	return map[string]any{
		"deviceID": deviceID, "macAddress": deviceID,
		"sessionUUID": uuid, "sourceVersion": airPlaySourceVersion,
		"name": name, "osName": runtime.GOOS, "model": "doubletake",
		"timingProtocol": timing,
	}
}

type controlSetupResponse struct {
	EventPort  int  `plist:"eventPort"`
	TimingPort int  `plist:"timingPort"`
	SkipRecord bool `plist:"skipRecord"`
}

// ReceiverInfo contains the capabilities returned by GET /info.
type ReceiverInfo struct {
	Name                          string              `plist:"name"`
	Model                         string              `plist:"model"`
	Manufacturer                  string              `plist:"manufacturer"`
	DeviceID                      string              `plist:"deviceID"`
	ProtocolVersion               string              `plist:"protocolVersion"`
	SourceVersion                 string              `plist:"sourceVersion"`
	Server                        string              `plist:"-"`
	VV                            uint64              `plist:"vv"`
	Features                      uint64              `plist:"features"`
	FeaturesEx                    FeatureSet          `plist:"featuresEx"`
	StatusFlags                   uint64              `plist:"statusFlags"`
	PK                            plistData           `plist:"pk"`
	TXTAirPlay                    []byte              `plist:"txtAirPlay"`
	SupportedFormats              StreamFormats       `plist:"supportedFormats"`
	SupportedAudioFormatsExtended map[string][]uint64 `plist:"supportedAudioFormatsExtended"`
	HasUDPMirror                  bool                `plist:"hasUDPMirroringSupport"`
	HDRCapability                 string              `plist:"receiverHDRCapability"`
	VolumeControlType             int                 `plist:"volumeControlType"`
	InitialVolume                 float64             `plist:"initialVolume"`
	InitialMuted                  bool                `plist:"isMuted"`
	InitialVolumeKnown            bool                `plist:"-"`
	InitialMutedKnown             bool                `plist:"-"`
	KeepAliveBody                 plistFlag           `plist:"keepAliveSendStatsAsBody"`
	PSI                           string              `plist:"psi"`
	PI                            string              `plist:"pi"`
	MacAddress                    string              `plist:"macAddress"`
	Displays                      []DisplayInfo       `plist:"displays"`
	hasPTPInfo                    bool
	hasSupportedFormats           bool
}

// FormatMask preserves the unsigned bit pattern of signed or unsigned plist
// integers. Some Apple receivers encode bufferStream with bit 63 set, which
// appears as a negative integer in the plist.
type FormatMask uint64

func (m *FormatMask) UnmarshalPlist(unmarshal func(interface{}) error) error {
	var signed int64
	if err := unmarshal(&signed); err == nil {
		*m = FormatMask(uint64(signed))
		return nil
	}
	var unsigned uint64
	if err := unmarshal(&unsigned); err != nil {
		return err
	}
	*m = FormatMask(unsigned)
	return nil
}

// StreamFormats contains the audio format masks from /info supportedFormats.
type StreamFormats struct {
	AudioStream           FormatMask `plist:"audioStream"`
	BufferStream          FormatMask `plist:"bufferStream"`
	LowLatencyAudioStream FormatMask `plist:"lowLatencyAudioStream"`
	ScreenStream          FormatMask `plist:"screenStream"`
}

// SupportsAudioFormat reports whether every requested format bit is advertised
// for the named supportedFormats stream.
func (i *ReceiverInfo) SupportsAudioFormat(stream string, mask uint64) bool {
	if i == nil || mask == 0 {
		return false
	}
	formats := i.effectiveSupportedFormats()
	var advertised FormatMask
	switch stream {
	case "audioStream":
		advertised = formats.AudioStream
	case "bufferStream":
		advertised = formats.BufferStream
	case "lowLatencyAudioStream":
		advertised = formats.LowLatencyAudioStream
	case "screenStream":
		advertised = formats.ScreenStream
	default:
		return false
	}
	formatsMask, _ := i.streamFormatMask(stream, advertised)
	return formatsMask&mask == mask
}

func (info *ReceiverInfo) streamFormatMask(stream string, legacy FormatMask) (uint64, bool) {
	// The extended table lists format indices. The older table stores those
	// same indices as a bitmask, including bit 63 on some Apple receivers.
	var formats uint64
	if advertised, ok := info.SupportedAudioFormatsExtended[stream]; ok {
		for _, index := range advertised {
			if index < 64 {
				formats |= 1 << index
			}
		}
		return formats, true
	}
	return uint64(legacy), false
}

// effectiveSupportedFormats reproduces the legacy capability fallback used
// when a receiver omits the entire supportedFormats dictionary. An explicitly
// supplied dictionary, including an empty stream mask, always takes precedence.
func (i *ReceiverInfo) effectiveSupportedFormats() StreamFormats {
	if i == nil {
		return StreamFormats{}
	}
	if i.hasSupportedFormats || i.SupportedFormats != (StreamFormats{}) {
		return i.SupportedFormats
	}
	var mask uint64
	for _, format := range []struct {
		feature uint
		mask    uint64
	}{
		{featureAudioFormatPCM44100Stereo, screenAudioFormatPCM44100Stereo},
		{featureAudioFormatALAC44100Stereo, screenAudioFormatALAC},
		{featureAudioFormatAACLC44100Stereo, screenAudioFormatAACLC44100Stereo},
		{featureAudioFormatAACELD44100Stereo, screenAudioFormatAACELD44100Stereo},
	} {
		if i.HasFeature(format.feature) {
			mask |= format.mask
		}
	}
	formats := FormatMask(mask)
	return StreamFormats{AudioStream: formats, BufferStream: formats, ScreenStream: formats}
}

// AirPlay receiver status flags used to choose one authentication prompt.
// Apple's receiver publishes a configured playback password as bit 7 and
// one-time on-screen PIN pairing as bit 9. Password takes precedence when both
// are present, matching the sender framework's AirPlay security selection.
const (
	statusFlagPasswordRequired      uint64 = 1 << 7
	statusFlagPINRequiredForPairing uint64 = 1 << 9
)

// PairingCredential describes the value, if any, that belongs in full SRP
// pair-setup. A receiver's fixed playback password is normally only an HTTP
// Digest credential; legacy receivers are the exception and also use it for
// pair-setup.
type PairingCredential uint8

const (
	PairingCredentialNone PairingCredential = iota
	PairingCredentialPIN
	PairingCredentialPassword
)

// RequiresPassword reports whether the receiver has a configured password.
// The value should be requested once and retained for Digest authentication;
// legacy pairing implementations may also use it for SRP pair-setup.
func (i *ReceiverInfo) RequiresPassword() bool {
	return i != nil && i.StatusFlags&statusFlagPasswordRequired != 0
}

// RequiresPINPairing reports whether the receiver requires one-time pairing
// with an onscreen code. This is distinct from the receiver's per-session PIN
// and fixed-password status bits. The pairing implementation chooses the
// receiver's modern or legacy wire format separately.
func (i *ReceiverInfo) RequiresPINPairing() bool {
	return i != nil && i.StatusFlags&statusFlagPINRequiredForPairing != 0
}

// RequiredPairingCredential resolves the receiver's password and PIN flags
// against its pairing generation. Some modern receivers advertise both: the
// fixed password takes precedence for the user-facing prompt, but is retained
// exclusively for Digest while transient HAP pairing proceeds without a code.
func (i *ReceiverInfo) RequiredPairingCredential() PairingCredential {
	if i == nil {
		return PairingCredentialNone
	}
	if i.RequiresPassword() {
		if i.PrefersLegacyPairing() {
			return PairingCredentialPassword
		}
		return PairingCredentialNone
	}
	if i.RequiresPINPairing() {
		return PairingCredentialPIN
	}
	return PairingCredentialNone
}

// DisplayInfo describes a receiver display advertised in the /info response.
type DisplayInfo struct {
	MaxFPS            plistNumber      `plist:"maxFPS"`
	Width             plistNumber      `plist:"width"`
	Height            plistNumber      `plist:"height"`
	WidthPixels       plistNumber      `plist:"widthPixels"`
	HeightPixels      plistNumber      `plist:"heightPixels"`
	WidthPixelsMax    plistNumber      `plist:"widthPixelsMax"`
	HeightPixelsMax   plistNumber      `plist:"heightPixelsMax"`
	HDRInfo           DisplayHDRInfo   `plist:"HDRInfo"`
	HDRSupportedModes []DisplayHDRInfo `plist:"HDRSupportedModes"`
}

// DisplayHDRInfo contains the codec sample entries accepted by one advertised
// display mode. A codec string begins with its ISO BMFF sample-entry fourcc.
type DisplayHDRInfo struct {
	HDRMode      string   `plist:"HDRMode"`
	CodecStrings []string `plist:"codecStrings"`
}

// DisplaySize returns the receiver's primary display resolution in pixels, or
// (0, 0) if the receiver did not advertise a usable display size.
func (i *ReceiverInfo) DisplaySize() (int, int) {
	if i == nil || len(i.Displays) == 0 {
		return 0, 0
	}
	d := i.Displays[0]
	w, h := d.WidthPixels, d.HeightPixels
	if w <= 0 || h <= 0 {
		w, h = d.Width, d.Height
	}
	if w <= 0 || h <= 0 {
		return 0, 0
	}
	return int(w), int(h)
}

// MirrorSize returns the receiver's nominal screen-mirroring canvas. This is
// deliberately distinct from MaxVideoSize: current receivers can advertise a
// 1920x1080 canvas and a 3840x2160 maximum. The ordinary screen path uses the
// nominal dimensions unless high-resolution mode is selected.
//
// Before a media session exists, some receivers omit displays entirely. In
// that provisional state feature 28 selects the 1920x1080 default.
func (i *ReceiverInfo) MirrorSize() (int, int) {
	if i == nil {
		return 0, 0
	}
	if w, h := i.DisplaySize(); w > 0 && h > 0 {
		return w, h
	}
	if i.HasFeature(7) {
		if i.HasFeature(28) {
			return 1920, 1080
		}
		return 1280, 720
	}
	return 0, 0
}

// MaxVideoSize returns the largest encoded frame the receiver says its decoder
// accepts. Receivers that omit explicit maxima fall back to their display size.
//
// Screen receivers often omit display metadata entirely. Feature 28 selects a
// 1920x1080 default; otherwise the legacy default is 1280x720.
func (i *ReceiverInfo) MaxVideoSize() (int, int) {
	if i == nil {
		return 0, 0
	}
	if len(i.Displays) > 0 {
		d := i.Displays[0]
		if d.WidthPixelsMax > 0 && d.HeightPixelsMax > 0 {
			return int(d.WidthPixelsMax), int(d.HeightPixelsMax)
		}
	}
	return i.MirrorSize()
}

// HTTPStatusError is returned when a receiver responds with a non-2xx RTSP/HTTP status.
type HTTPStatusError struct {
	StatusCode int
	Body       []byte
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("HTTP %d (body: %s)", e.StatusCode, string(e.Body))
}

// incompleteResponseError marks a request which did not consume one complete
// response from the sequential RTSP connection. The wrapped cause may be a
// network failure, a malformed response boundary, or a framing/decryption
// error. In every case the connection must not carry another request because a
// late or partially buffered response could be mistaken for that request's
// response.
type incompleteResponseError struct {
	err error
}

func (e *incompleteResponseError) Error() string { return e.err.Error() }
func (e *incompleteResponseError) Unwrap() error { return e.err }

func markIncompleteResponse(err error) error {
	if err == nil {
		return nil
	}
	var incomplete *incompleteResponseError
	if errors.As(err, &incomplete) {
		return err
	}
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		// The response readers create HTTPStatusError only after consuming the
		// complete body declared by the receiver.
		return err
	}
	return &incompleteResponseError{err: err}
}

func hasIncompleteResponse(err error) bool {
	var incomplete *incompleteResponseError
	return errors.As(err, &incomplete)
}

// ErrCredentialsRequired identifies a Digest challenge that the client cannot
// answer because no receiver code/password has been configured. Callers may
// obtain the credential, call SetPassword, and retry the failed operation on
// the same connection. The concrete error also unwraps the original
// HTTPStatusError.
var ErrCredentialsRequired = errors.New("receiver credentials required")

// CredentialsRequiredError describes the Digest realm which requested a
// receiver code/password. Use errors.Is(err, ErrCredentialsRequired) when the
// realm itself is not needed.
type CredentialsRequiredError struct {
	Realm string
	err   error
}

func (e *CredentialsRequiredError) Error() string {
	return fmt.Sprintf("receiver requires a code or password for Digest realm %q: %v", e.Realm, e.err)
}

func (e *CredentialsRequiredError) Unwrap() error { return e.err }

func (e *CredentialsRequiredError) Is(target error) bool {
	return target == ErrCredentialsRequired
}

// AirPlayClient manages the connection to an AirPlay receiver.
type AirPlayClient struct {
	host string
	port int
	// advertisement is the optional mDNS snapshot used only to fill fields
	// omitted by /info. Explicit /info values always take precedence.
	advertisement *AirPlayDevice

	conn        net.Conn
	mu          sync.Mutex
	cseq        atomic.Int64
	info        *ReceiverInfo
	PairKeys    *PairKeys
	rtspSession rtspSession // Receiver-issued session, guarded by mu.
	sessionID   string      // X-Apple-Session-ID, set once per connection
	PairingID   string      // Our pairing identifier (UUID)
	pairType    int         // X-Apple-HKP pairing type for the current exchange
	// pairingProtocol records the wire protocol that actually completed on this
	// connection. It starts unset because feature flags choose only which
	// protocol to probe first; a receiver may advertise HAP while implementing
	// only the original raw AirPlay exchange.
	pairingProtocol pairingProtocol
	// receiver is the paired receiver's long-term identity, learned during a
	// PIN/password pair-setup or restored from saved credentials. Every
	// pair-verify that has one requires the receiver to prove it.
	receiver *ReceiverIdentity
	// transientSetup records that this session's keys came from a transient
	// (PIN-less) or raw pair-setup just performed on this connection. Only
	// then may pair-verify proceed without a receiver identity to check:
	// transient pairing is unauthenticated by design, and there is nothing
	// long-term to verify. A pair-verify with neither is refused.
	transientSetup bool
	// A transient HAP identity is scoped to its original control connection.
	pairedTransient bool
	ntpFallback     bool // live PTP negotiation failed on this client

	// Encryption state after pair-verify
	encrypted     bool
	encWriteKey   []byte
	encReadKey    []byte
	encWriteNonce uint64
	encReadNonce  uint64
	encCipher     cipher.AEAD

	// FairPlay derived key for stream encryption
	fpKey    []byte
	fpIV     []byte
	FpEkey   []byte // 72-byte wrapped key for SETUP
	fpM3     []byte // 164-byte FPLY-wrapped m3 (needed for ekey construction)
	fpAesKey []byte // 16-byte raw aesKey from FairPlay key unwrap (IKM for HKDF)

	fairPlayVersion  int // configured version preference for new SAP exchanges
	fpEncryptionType int // wire ET of the completed SAP exchange

	// Stream encryption key (from FP or pair-verify)
	streamKey []byte
	streamIV  []byte

	// HTTP Digest credentials, used only when the receiver has "Require
	// Password" enabled and challenges a request with 401. Pair-setup and
	// Digest are separate protocols, but a non-empty Pair code is retained here
	// because receivers may use the same user-facing value for both.
	authPassword string
	// Most recent Digest challenge seen on this connection. Cached so later
	// requests can authenticate up front instead of relying on a retry.
	authChallenge *digestChallenge
}

func NewAirPlayClient(host string, port int) *AirPlayClient {
	return &AirPlayClient{
		host:      host,
		port:      port,
		sessionID: generateUUID(),
		PairingID: generateUUID(),
		pairType:  pairingTypeScreenCapture,
	}
}

// NewAirPlayClientForDevice creates a client seeded with the complete mDNS
// advertisement. GetInfo uses it only for values omitted by the receiver.
func NewAirPlayClientForDevice(device AirPlayDevice) *AirPlayClient {
	client := NewAirPlayClient(device.IP, device.Port)
	client.SetAdvertisement(device)
	return client
}

// SetAdvertisement seeds the mDNS capability snapshot used by GetInfo.
func (c *AirPlayClient) SetAdvertisement(device AirPlayDevice) {
	copy := cloneAirPlayDevice(device)
	c.mu.Lock()
	c.advertisement = &copy
	c.mu.Unlock()
}

func cloneAirPlayDevice(device AirPlayDevice) AirPlayDevice {
	device.FeaturesEx = device.FeaturesEx.clone()
	device.RawTXT = cloneTXT(device.RawTXT)
	if device.RAOP != nil {
		endpoint := *device.RAOP
		endpoint.TXT = cloneTXT(endpoint.TXT)
		device.RAOP = &endpoint
	}
	return device
}

// SetPassword configures the password used to answer HTTP Digest challenges
// from receivers with "Require Password" enabled. An empty password leaves
// authentication disabled; a valid Digest challenge then surfaces as
// ErrCredentialsRequired. Pair also calls this automatically when given a
// non-empty PIN/password.
func (c *AirPlayClient) SetPassword(password string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authPassword = password
}

// digestRetryHeader returns an Authorization header value when err is a 401
// carrying a Digest challenge we hold credentials for. When no credential is
// configured, it replaces the opaque 401 with ErrCredentialsRequired while
// preserving that HTTPStatusError in the unwrap chain. Callers retry at most
// once: if the authenticated request is rejected too, that error surfaces
// rather than looping.
//
// Must be called with c.mu held.
func (c *AirPlayClient) digestRetryHeader(method, uri string, respHeaders map[string]string, err error) (string, bool, error) {
	if err == nil {
		return "", false, nil
	}
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != 401 {
		return "", false, err
	}

	// Indexing a nil map is fine; a 401 without the header just means we
	// cannot answer it.
	ch, ok := parseDigestChallenge(respHeaders["www-authenticate"])
	if !ok {
		log.Printf("warning: %s %s was rejected with 401 but sent no Digest challenge to answer", method, uri)
		return "", false, err
	}
	// Cache it even when we cannot answer right now, so the rest of the session
	// authenticates up front: a receiver that challenges one request challenges
	// them all, and a mirroring session issues around two dozen.
	c.authChallenge = ch

	if c.authPassword == "" {
		return "", false, &CredentialsRequiredError{Realm: ch.Realm, err: err}
	}

	return authorizationHeader(DigestUsername, c.authPassword, ch, method, uri), true, err
}

// preemptiveAuthHeader returns an Authorization header built from the cached
// challenge, so a request that already knows it will be challenged answers up
// front rather than being sent twice.
//
// Must be called with c.mu held.
func (c *AirPlayClient) preemptiveAuthHeader(method, uri string) (string, bool) {
	if c.authPassword == "" || c.authChallenge == nil {
		return "", false
	}
	return authorizationHeader(DigestUsername, c.authPassword, c.authChallenge, method, uri), true
}

// logIfAuthRejected reports a second 401 distinctly from the first. Reaching
// here means a password was sent and refused -- a different problem from
// having none at all.
func (c *AirPlayClient) logIfAuthRejected(method, uri string, err error) {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) && statusErr.StatusCode == 401 {
		log.Printf("%s %s: receiver rejected the code (Digest username %q)", method, uri, DigestUsername)
	}
}

// withHeader returns a copy of hdrs with key set. Call sites reuse their header
// maps across requests, so mutating the original would leak a stale nonce into
// later ones.
func withHeader(hdrs map[string]string, key, value string) map[string]string {
	out := make(map[string]string, len(hdrs)+1)
	for k, v := range hdrs {
		out[k] = v
	}
	out[key] = value
	return out
}

func (c *AirPlayClient) Connect(ctx context.Context) error {
	if ip := net.ParseIP(c.host); ip != nil && ip.To4() == nil && ip.IsLinkLocalUnicast() {
		return fmt.Errorf("IPv6 link-local address %s needs an interface scope (for example %s%%eth0)", c.host, c.host)
	}
	addr := net.JoinHostPort(c.host, fmt.Sprintf("%d", c.port))
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	c.conn = conn
	c.rtspSession = rtspSession{}
	return nil
}

// sessionPeerHost returns the receiver address selected by the established
// RTSP connection. Every additional media, timing, and event socket belongs to
// that session and must use the same address. Re-resolving a dual-stack name
// can choose another family (or another host), leaving the receiver's
// session-bound ports unreachable. Keep an IPv6 scope zone when one was used.
func (c *AirPlayClient) sessionPeerHost() string {
	if c != nil && c.conn != nil {
		if peer, ok := c.conn.RemoteAddr().(*net.TCPAddr); ok && len(peer.IP) != 0 {
			host := peer.IP.String()
			if peer.IP.To4() == nil && peer.Zone != "" {
				host += "%" + peer.Zone
			}
			return host
		}
	}
	if c == nil {
		return ""
	}
	return c.host
}

func (c *AirPlayClient) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// reconnectMirrorControl replaces a torn-down session's control transport.
// Pair-verify keys, framing counters, media keys, and FairPlay SAP state all
// belong to the old connection and must be established again before SETUP.
func (c *AirPlayClient) reconnectMirrorControl(ctx context.Context) (err error) {
	redoTransient := c.pairedTransient
	hadFairPlay := c.fpKey != nil
	previousID := ""
	if c.info != nil {
		previousID = c.info.DeviceID
	}
	_ = c.Close()
	c.encrypted = false
	c.encWriteKey, c.encReadKey, c.encCipher = nil, nil, nil
	c.encWriteNonce, c.encReadNonce = 0, 0
	c.streamKey, c.streamIV = nil, nil
	c.fpKey, c.fpIV, c.FpEkey, c.fpM3, c.fpAesKey = nil, nil, nil, nil, nil
	c.fpEncryptionType = 0
	c.transientSetup = false
	info, err := c.reopenMirrorControl(ctx)
	if err != nil {
		return err
	}
	conn := c.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if !strings.EqualFold(previousID, info.DeviceID) {
		return fmt.Errorf("%w: receiver changed device ID from %q to %q during timing fallback",
			ErrReceiverNotAuthenticated, previousID, info.DeviceID)
	}
	if redoTransient {
		err = c.pairTransient(ctx)
	} else {
		err = c.PairVerify(ctx)
	}
	if err != nil {
		return fmt.Errorf("authenticate replacement control connection: %w", err)
	}
	if hadFairPlay {
		if err = c.FairPlaySetup(ctx); err != nil {
			return fmt.Errorf("renew FairPlay session: %w", err)
		}
	}
	return nil
}

// A receiver can briefly refuse or reset the replacement connection while
// releasing its previous session. Retry only transport failures before pairing.
func (c *AirPlayClient) reopenMirrorControl(ctx context.Context) (*ReceiverInfo, error) {
	var lastErr error
	for _, delay := range [...]time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond} {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		info, err := c.reopenMirrorControlAttempt(attempt)
		cancel()
		if err == nil {
			return info, nil
		}
		var networkErr *net.OpError
		if !errors.As(err, &networkErr) && !errors.Is(err, io.EOF) &&
			!errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		dbg("[SETUP] replacement control connection unavailable: %v", err)
		lastErr = err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, lastErr
}

func (c *AirPlayClient) reopenMirrorControlAttempt(ctx context.Context) (*ReceiverInfo, error) {
	c.authChallenge = nil
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	conn := c.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	info, err := c.GetInfo()
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("refresh receiver info: %w", err)
	}
	return info, nil
}

// ClearSessionID clears the session ID so requests don't include X-Apple-Session-ID.
// Used for the raw/legacy protocol path (raw pair-verify).
func (c *AirPlayClient) ClearSessionID() {
	c.sessionID = ""
}

func (c *AirPlayClient) GetInfo() (*ReceiverInfo, error) {
	return c.getInfoWithTimeout(0)
}

func (c *AirPlayClient) getInfoWithTimeout(timeout time.Duration) (*ReceiverInfo, error) {
	resp, responseHeaders, err := c.httpRequestWithHeadersTimeout("GET", "/info", "application/x-apple-binary-plist", nil, timeout)
	if err != nil {
		return nil, err
	}

	// Log the full /info response for debugging audio format support
	var fullInfo map[string]interface{}
	if _, err2 := plist.Unmarshal(resp, &fullInfo); err2 == nil {
		dbg("[INFO] full /info response keys: %v", func() []string {
			keys := make([]string, 0, len(fullInfo))
			for k := range fullInfo {
				keys = append(keys, k)
			}
			return keys
		}())
		for _, key := range []string{"audioFormats", "audioLatencies", "displays", "features", "featuresEx", "statusFlags", "initialVolume", "volumeControlType", "keepAliveSendStatsAsBody", "supportedAudioFormatsExtended", "supportedFormats", "PTPInfo"} {
			if v, ok := fullInfo[key]; ok {
				dbg("[INFO] %s: %+v", key, v)
			}
		}
	}

	var info ReceiverInfo
	if _, err := plist.Unmarshal(resp, &info); err != nil {
		return nil, fmt.Errorf("decode info plist: %w", err)
	}
	info.Server = responseHeaders["server"]
	_, info.hasPTPInfo = fullInfo["PTPInfo"]
	_, info.hasSupportedFormats = fullInfo["supportedFormats"]
	_, info.InitialVolumeKnown = fullInfo["initialVolume"]
	_, info.InitialMutedKnown = fullInfo["isMuted"]

	c.mu.Lock()
	var advertisement *AirPlayDevice
	if c.advertisement != nil {
		copy := cloneAirPlayDevice(*c.advertisement)
		advertisement = &copy
	}
	c.mu.Unlock()
	mergeAdvertisementIntoReceiverInfo(&info, fullInfo, advertisement)
	c.info = &info
	return &info, nil
}

// applyReceiverInfoUpdate merges a partial receiver-info dictionary into the
// current capability snapshot. Control SETUP can return this dictionary under
// its "info" key after the receiver has created the media session; at that
// point displays may be present even though the initial GET /info omitted them.
//
// Decode into a copy so keys omitted by a qualified response retain their
// earlier values. The update itself has higher precedence than the initial
// response and mDNS snapshot.
func (c *AirPlayClient) applyReceiverInfoUpdate(update map[string]interface{}, server string) (*ReceiverInfo, error) {
	info, err := mergedReceiverInfo(c.info, update, server)
	if err == nil {
		c.info = info
	}
	return info, err
}

func mergedReceiverInfo(base *ReceiverInfo, update map[string]any, server string) (*ReceiverInfo, error) {
	if update == nil {
		return base, nil
	}
	body, err := plist.Marshal(update, plist.BinaryFormat)
	if err != nil {
		return nil, fmt.Errorf("encode receiver info update: %w", err)
	}
	var info ReceiverInfo
	if base != nil {
		info = *base
		info.FeaturesEx = base.FeaturesEx.clone()
		info.PK = append(plistData(nil), base.PK...)
		info.TXTAirPlay = append([]byte(nil), base.TXTAirPlay...)
		info.Displays = append([]DisplayInfo(nil), base.Displays...)
		info.SupportedAudioFormatsExtended = cloneAudioFormats(base.SupportedAudioFormatsExtended)
	}
	// howett/plist appends slices and merges maps when decoding into a populated
	// value. Session-time values are replacements, not additions: in particular,
	// retaining the provisional display ahead of the authenticated display would
	// keep MirrorSize pinned to the old 720p entry. Clear explicitly present
	// aggregate fields before decoding while leaving omitted fields untouched.
	if _, ok := update["featuresEx"]; ok {
		info.FeaturesEx = nil
	}
	if _, ok := update["pk"]; ok {
		info.PK = nil
	}
	if _, ok := update["txtAirPlay"]; ok {
		info.TXTAirPlay = nil
	}
	if _, ok := update["supportedFormats"]; ok {
		info.SupportedFormats = StreamFormats{}
		info.hasSupportedFormats = true
	}
	if _, ok := update["supportedAudioFormatsExtended"]; ok {
		info.SupportedAudioFormatsExtended = nil
	}
	if _, ok := update["displays"]; ok {
		info.Displays = nil
	}
	if _, err := plist.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("decode receiver info update: %w", err)
	}
	if _, hasFeatures := update["features"]; !hasFeatures {
		if _, hasFeaturesEx := update["featuresEx"]; hasFeaturesEx {
			info.Features = info.FeaturesEx.Low64()
		}
	}
	if server != "" {
		info.Server = server
	}
	if _, ok := update["PTPInfo"]; ok {
		info.hasPTPInfo = true
	}
	if _, ok := update["initialVolume"]; ok {
		info.InitialVolumeKnown = true
	}
	if _, ok := update["isMuted"]; ok {
		info.InitialMutedKnown = true
	}
	return &info, nil
}

func cloneAudioFormats(source map[string][]uint64) map[string][]uint64 {
	if source == nil {
		return nil
	}
	clone := make(map[string][]uint64, len(source))
	for stream, formats := range source {
		clone[stream] = append([]uint64(nil), formats...)
	}
	return clone
}

func mergeAdvertisementIntoReceiverInfo(info *ReceiverInfo, fullInfo map[string]interface{}, mdns *AirPlayDevice) {
	if info == nil {
		return
	}
	present := make(map[string]bool, len(fullInfo)+10)
	for key := range fullInfo {
		present[key] = true
	}
	// When /info omits the legacy integer but supplies its complete extended
	// representation, derive the low prefix before considering lower-precedence
	// embedded or mDNS advertisements.
	if !present["features"] && present["featuresEx"] && len(info.FeaturesEx) > 0 {
		info.Features = info.FeaturesEx.Low64()
		present["features"] = true
	}

	// Current Apple receivers repeat mDNS as DNS TXT wire data inside /info.
	// It is newer than the discovery snapshot but remains subordinate to
	// explicit top-level /info fields.
	if len(info.TXTAirPlay) > 0 {
		embedded := &AirPlayDevice{}
		populateDeviceFromTXT(embedded, parseTXTWire(info.TXTAirPlay))
		mergeAdvertisementFields(info, present, embedded)
	}
	mergeAdvertisementFields(info, present, mdns)

	// featuresEx contains the complete legacy prefix on current receivers. If
	// the numeric legacy field was omitted, recover it from that prefix.
	if !present["features"] && len(info.FeaturesEx) > 0 {
		info.Features = info.FeaturesEx.Low64()
		present["features"] = true
	}
	if !present["sourceVersion"] {
		if version, ok := airTunesServerVersion(info.Server); ok {
			info.SourceVersion = version
			present["sourceVersion"] = true
		}
	}
}

func airTunesServerVersion(server string) (string, bool) {
	name, version, ok := strings.Cut(strings.TrimSpace(server), "/")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), "AirTunes") {
		return "", false
	}
	version = strings.TrimSpace(version)
	return version, version != ""
}

func mergeAdvertisementFields(info *ReceiverInfo, present map[string]bool, source *AirPlayDevice) {
	if source == nil {
		return
	}
	hasTXT := func(key string) bool {
		_, ok := source.RawTXT[key]
		return ok
	}
	fillString := func(infoKey, txtKey string, destination *string, value string) {
		if !present[infoKey] && (value != "" || hasTXT(txtKey)) {
			*destination = value
			present[infoKey] = true
		}
	}

	fillString("name", "name", &info.Name, source.Name)
	fillString("model", "model", &info.Model, source.Model)
	fillString("deviceID", "deviceid", &info.DeviceID, source.DeviceID)
	fillString("protocolVersion", "protovers", &info.ProtocolVersion, source.ProtocolVersion)
	fillString("sourceVersion", "srcvers", &info.SourceVersion, source.SourceVersion)
	fillString("pi", "pi", &info.PI, source.PI)
	fillString("psi", "psi", &info.PSI, source.PSI)

	if !present["vv"] && (source.VV != 0 || hasTXT("vv")) {
		info.VV = source.VV
		present["vv"] = true
	}
	if !present["features"] && (source.Features != 0 || hasTXT("features") || hasTXT("fex")) {
		info.Features = source.Features
		present["features"] = true
	}
	if !present["featuresEx"] && (len(source.FeaturesEx) > 0 || hasTXT("fex")) {
		info.FeaturesEx = source.FeaturesEx.clone()
		present["featuresEx"] = true
	}
	if !present["statusFlags"] && (source.Flags != 0 || hasTXT("flags")) {
		info.StatusFlags = source.Flags
		present["statusFlags"] = true
	}
	if !present["pk"] && (source.PK != "" || hasTXT("pk")) {
		if publicKey, err := hex.DecodeString(strings.TrimSpace(source.PK)); err == nil {
			info.PK = plistData(publicKey)
			present["pk"] = true
		}
	}
}

func parseTXTWire(data []byte) map[string]string {
	records := make([]string, 0, 16)
	for offset := 0; offset < len(data); {
		length := int(data[offset])
		offset++
		if length > len(data)-offset {
			break
		}
		records = append(records, string(data[offset:offset+length]))
		offset += length
	}
	return parseTXT(records)
}

// PairWithCode pairs with a PIN shown on the receiver, or a legacy receiver's
// pairing password, and nothing else: unlike Pair, it never falls back to
// transient or raw pairing, whatever /info claims. It is what a receiver this
// machine has already paired with must go through to be paired with again --
// transient pairing authenticates nobody, and /info is written by whatever
// answers at the address. On success ReceiverIdentity holds the receiver's
// proven identity.
func (c *AirPlayClient) PairWithCode(ctx context.Context, code string) error {
	if code == "" {
		return fmt.Errorf("%w: pairing again needs the code shown on the receiver", ErrReceiverNotAuthenticated)
	}
	if err := c.pairWithPIN(ctx, code); err != nil {
		return err
	}
	if c.ReceiverIdentity() == nil {
		return fmt.Errorf("%w: pairing completed without the receiver proving its identity", ErrReceiverNotAuthenticated)
	}
	return nil
}

func (c *AirPlayClient) Pair(ctx context.Context, pin string) error {
	if pin != "" {
		c.SetPassword(pin)
		// Current receivers use a configured playback password for HTTP Digest,
		// not SRP. Keep the caller's single credential for Digest while probing
		// transient pairing with the empty HAP secret. Legacy receivers advertise
		// that their password belongs in full pair-setup instead.
		if c.info != nil && c.info.RequiresPassword() &&
			c.info.RequiredPairingCredential() == PairingCredentialNone {
			return c.pairTransient(ctx)
		}
		return c.pairWithPIN(ctx, pin)
	}
	return c.pairTransient(ctx)
}

func (c *AirPlayClient) SetupMirror(ctx context.Context, cfg StreamConfig) (*MirrorSession, error) {
	if cfg.VideoCodec == VideoCodecAuto {
		return nil, fmt.Errorf("automatic video codec requires SetupMirrorWithVideoCodecPreparation")
	}
	return c.setupMirrorSession(ctx, cfg, nil, false)
}

// SetupMirrorWithVideoPreparation is SetupMirror with a hook at the protocol
// boundary where session-time display information is available but media
// streams have not yet been configured. The hook should only launch an already
// authorized capture source; interactive portal work belongs before this call.
func (c *AirPlayClient) SetupMirrorWithVideoPreparation(ctx context.Context, cfg StreamConfig, prepare func(width, height int) error) (*MirrorSession, error) {
	if cfg.VideoCodec == VideoCodecAuto {
		return nil, fmt.Errorf("automatic video codec requires SetupMirrorWithVideoCodecPreparation")
	}
	if prepare == nil {
		return c.setupMirrorSession(ctx, cfg, nil, false)
	}
	return c.setupMirrorSession(ctx, cfg, func(width, height int, _ VideoCodec) (VideoPreparationResult, error) {
		return VideoPreparationResult{}, prepare(width, height)
	}, false)
}

// VideoPreparationResult reports information which is only knowable after the
// concrete receiver canvas and codec have launched the real capture pipeline.
// MinimumVideoLead is a lower bound; it never reduces an earlier preflight
// measurement or an explicit user-selected target.
type VideoPreparationResult struct {
	MinimumVideoLead time.Duration
}

// ErrAutomaticVideoCodecUnavailable tells automatic negotiation that the
// selected high-resolution capture path failed its production check. The
// session may retry the same preparation hook with its nominal H.264 path.
var ErrAutomaticVideoCodecUnavailable = errors.New("automatic video codec is unavailable for this capture source")

// SetupMirrorWithVideoCodecPreparation is the automatic-codec variant of
// SetupMirrorWithVideoPreparation. Its hook receives the concrete codec chosen
// from final session-time receiver information, so capture and wire framing use
// the same format.
func (c *AirPlayClient) SetupMirrorWithVideoCodecPreparation(ctx context.Context, cfg StreamConfig, prepare func(width, height int, codec VideoCodec) error) (*MirrorSession, error) {
	if prepare == nil {
		return c.setupMirrorSession(ctx, cfg, nil, false)
	}
	return c.setupMirrorSession(ctx, cfg, func(width, height int, codec VideoCodec) (VideoPreparationResult, error) {
		return VideoPreparationResult{}, prepare(width, height, codec)
	}, false)
}

// SetupMirrorWithCalibratedVideoPreparation is the result-bearing variant of
// SetupMirrorWithVideoCodecPreparation. The hook runs before audio and video
// SETUP commit their latency descriptors, allowing a timestamped production
// capture to report its measured minimum video lead without a clock mismatch.
func (c *AirPlayClient) SetupMirrorWithCalibratedVideoPreparation(ctx context.Context, cfg StreamConfig, prepare func(width, height int, codec VideoCodec) (VideoPreparationResult, error)) (*MirrorSession, error) {
	return c.setupMirrorSession(ctx, cfg, prepare, prepare != nil)
}

// httpRequest sends an RTSP/1.0 request over the AirPlay connection and returns the response body.
// Used for /info, /pair-setup, /pair-verify, /fp-setup etc. (RAOP connection type).
// Does NOT send X-Apple-Session-ID: legacy CSeq/RAOP handlers can reject or
// crash on the combination, while the TCP connection already identifies it.
func (c *AirPlayClient) httpRequest(method, path, contentType string, body []byte, extraHeaders ...map[string]string) ([]byte, error) {
	respBody, _, err := c.httpRequestWithHeaders(method, path, contentType, body, extraHeaders...)
	return respBody, err
}

func (c *AirPlayClient) httpRequestWithHeaders(method, path, contentType string, body []byte, extraHeaders ...map[string]string) ([]byte, map[string]string, error) {
	return c.httpRequestWithHeadersTimeout(method, path, contentType, body, 0, extraHeaders...)
}

func (c *AirPlayClient) httpRequestWithHeadersTimeout(method, path, contentType string, body []byte, timeout time.Duration, extraHeaders ...map[string]string) ([]byte, map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	return c.httpRequestLocked(method, path, contentType, body, deadline, extraHeaders...)
}

// The caller holds mu. A timed request has one deadline across the write,
// response and any Digest retry. Untimed requests retain the default read timeout.
func (c *AirPlayClient) httpRequestLocked(method, path, contentType string, body []byte, deadline time.Time, extraHeaders ...map[string]string) ([]byte, map[string]string, error) {
	headers := extraHeaders
	if authHdr, ok := c.preemptiveAuthHeader(method, path); ok {
		dbg("[HTTP] authenticating %s %s up front from the cached challenge", method, path)
		headers = append(append([]map[string]string{}, extraHeaders...), map[string]string{"Authorization": authHdr})
	}

	respBody, respHeaders, err := c.httpRequestOnce(method, path, contentType, body, deadline, headers...)
	authHdr, retry, err := c.digestRetryHeader(method, path, respHeaders, err)
	if retry {
		dbg("[HTTP] 401 digest challenge on %s %s, retrying with credentials", method, path)
		// Replace any cached challenge with the one the receiver just issued.
		headers = append(append([]map[string]string{}, extraHeaders...), map[string]string{"Authorization": authHdr})
		respBody, respHeaders, err = c.httpRequestOnce(method, path, contentType, body, deadline, headers...)
		c.logIfAuthRejected(method, path, err)
	}
	// One control connection owns one media session. Only an accepted SETUP
	// can issue or replace its token. Stream SETUP often omits the header.
	if err == nil {
		switch method {
		case "SETUP":
			c.rtspSession.update(respHeaders["session"])
		case "TEARDOWN":
			c.rtspSession = rtspSession{}
		}
	}
	return respBody, respHeaders, err
}

// APTransportKeepAliveControllerStandardCreate in 26C91 initializes the
// timer to 2017 ms for both legacy OPTIONS and modern feedback requests.
const standardKeepAliveInterval = 2017 * time.Millisecond

type rtspSession struct {
	id      string
	timeout time.Duration
}

// A stream SETUP may repeat just the token. Keep the root SETUP timeout
// unless the receiver supplies a new value or replaces the session.
func (s *rtspSession) update(header string) {
	id, params, _ := strings.Cut(header, ";")
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	if id != s.id {
		*s = rtspSession{id: id}
	}
	var timeout time.Duration
	for _, param := range strings.Split(params, ";") {
		key, value, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "timeout") {
			continue
		}
		seconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err == nil && seconds > 0 {
			d := time.Duration(seconds) * time.Second
			if timeout == 0 || d < timeout {
				timeout = d
			}
		}
	}
	if timeout > 0 {
		s.timeout = timeout
	}
}

// Reserve half of a short session lifetime for scheduling and network delays.
func (c *AirPlayClient) keepAliveInterval() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if timeout := c.rtspSession.timeout; timeout > 0 {
		return min(standardKeepAliveInterval, timeout/2)
	}
	return standardKeepAliveInterval
}

// Called with mu held, including during bounded failed-SETUP cleanup.
// The receiver token takes precedence over the mirror RECORD UUID fallback.
// X-Apple-Session-ID is a separate, application-level header.
func (c *AirPlayClient) writeSessionHeaders(buf *bytes.Buffer, extraHeaders ...map[string]string) {
	if c.rtspSession.id != "" {
		fmt.Fprintf(buf, "Session: %s\r\n", c.rtspSession.id)
	}
	for _, headers := range extraHeaders {
		for key, value := range headers {
			if c.rtspSession.id != "" && strings.EqualFold(key, "Session") {
				continue
			}
			fmt.Fprintf(buf, "%s: %s\r\n", key, value)
		}
	}
}

func (c *AirPlayClient) httpRequestOnce(method, path, contentType string, body []byte, deadline time.Time, extraHeaders ...map[string]string) ([]byte, map[string]string, error) {
	seq := c.cseq.Add(1)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s RTSP/1.0\r\n", method, path)
	fmt.Fprintf(&buf, "CSeq: %d\r\n", seq)
	fmt.Fprintf(&buf, "User-Agent: %s\r\n", airPlayUserAgent)
	c.writeSessionHeaders(&buf, extraHeaders...)
	if contentType != "" && len(body) > 0 {
		fmt.Fprintf(&buf, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("\r\n")
	buf.Write(body)

	data := buf.Bytes()

	dbg("[HTTP] -> %s %s (body=%d bytes, encrypted=%v, cseq=%d)", method, path, len(body), c.encrypted, seq)
	if c.encrypted {
		plainLen := len(data)
		data = c.encrypt(data)
		dbg("[HTTP] encrypted %d plaintext -> %d ciphertext bytes", plainLen, len(data))
	}

	if !deadline.IsZero() {
		if err := c.conn.SetWriteDeadline(deadline); err != nil {
			return nil, nil, markIncompleteResponse(fmt.Errorf("set request write deadline: %w", err))
		}
	}
	_, err := c.conn.Write(data)
	if !deadline.IsZero() {
		if clearErr := c.conn.SetWriteDeadline(time.Time{}); err == nil && clearErr != nil {
			return nil, nil, markIncompleteResponse(fmt.Errorf("clear request write deadline: %w", clearErr))
		}
	}
	if err != nil {
		return nil, nil, markIncompleteResponse(fmt.Errorf("write request: %w", err))
	}
	dbg("[HTTP] wrote %d bytes to socket, waiting for response...", len(data))

	if deadline.IsZero() {
		return c.readHTTPResponse()
	}
	return c.readHTTPResponseUntil(deadline)
}

// rawRequest sends a bare RTSP/1.0 request without X-Apple-Session-ID or HAP
// encryption. Used for the raw binary pair-verify protocol.
func (c *AirPlayClient) rawRequest(method, path, contentType string, body []byte, extraHeaders ...map[string]string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	seq := c.cseq.Add(1)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s RTSP/1.0\r\n", method, path)
	fmt.Fprintf(&buf, "Content-Type: %s\r\n", contentType)
	fmt.Fprintf(&buf, "User-Agent: %s\r\n", airPlayUserAgent)
	fmt.Fprintf(&buf, "X-Apple-ProtocolVersion: 1\r\n")
	for _, hdrs := range extraHeaders {
		for k, v := range hdrs {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&buf, "CSeq: %d\r\n", seq)
	buf.WriteString("\r\n")
	buf.Write(body)

	data := buf.Bytes()
	dbg("[RAW] -> %s %s (body=%d bytes, cseq=%d)", method, path, len(body), seq)

	if _, err := c.conn.Write(data); err != nil {
		return nil, markIncompleteResponse(fmt.Errorf("write request: %w", err))
	}

	resp, _, err := c.readHTTPResponse()
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// Use the same RTSP framing, session state and Digest retry path as
// time-bounded control requests.
func (c *AirPlayClient) rtspRequest(method, uri, contentType string, body []byte, extraHeaders map[string]string) ([]byte, map[string]string, error) {
	return c.httpRequestWithHeadersTimeout(method, uri, contentType, body, 0, extraHeaders)
}

func (c *AirPlayClient) readHTTPResponse() ([]byte, map[string]string, error) {
	return c.readHTTPResponseWithTimeout(0)
}

func (c *AirPlayClient) readHTTPResponseWithTimeout(timeout time.Duration) ([]byte, map[string]string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return c.readHTTPResponseUntil(time.Now().Add(timeout))
}

func (c *AirPlayClient) readHTTPResponseUntil(deadline time.Time) ([]byte, map[string]string, error) {
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		return nil, nil, markIncompleteResponse(fmt.Errorf("set response read deadline: %w", err))
	}
	defer c.conn.SetReadDeadline(time.Time{})

	if c.encrypted {
		dbg("[READ] reading encrypted response (readKey=%s, readNonce=%d)", hex.EncodeToString(c.encReadKey[:8]), c.encReadNonce)
		body, headers, err := c.readEncryptedHTTPResponse()
		return body, headers, markIncompleteResponse(err)
	}
	dbg("[READ] reading plaintext response")
	body, headers, err := c.readPlaintextHTTPResponse()
	return body, headers, markIncompleteResponse(err)
}

func (c *AirPlayClient) readPlaintextHTTPResponse() ([]byte, map[string]string, error) {
	// Read headers byte-by-byte until \r\n\r\n
	var headerBuf bytes.Buffer
	oneByte := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c.conn, oneByte); err != nil {
			return nil, nil, fmt.Errorf("read response header (got %d bytes so far: %q): %w", headerBuf.Len(), headerBuf.String(), err)
		}
		headerBuf.Write(oneByte)

		b := headerBuf.Bytes()
		if len(b) >= 4 && bytes.Equal(b[len(b)-4:], []byte("\r\n\r\n")) {
			break
		}
		if headerBuf.Len() > 16384 {
			return nil, nil, fmt.Errorf("response header too large")
		}
	}

	header := headerBuf.String()
	dbg("[READ] plaintext response header:\n%s", header)
	statusCode, contentLength, headers, err := parseHTTPHeader(header)
	if err != nil {
		return nil, headers, err
	}
	dbg("[READ] status=%d content-length=%d", statusCode, contentLength)
	if err := validateContentLength(contentLength); err != nil {
		return nil, headers, err
	}

	if statusCode < 200 || statusCode >= 300 {
		// Drain the complete body so the next request begins on an RTSP response
		// boundary. A partial error body is a transport failure, not a usable HTTP
		// status: returning HTTPStatusError would let callers continue on a poisoned
		// sequential connection.
		var errBody []byte
		if contentLength > 0 {
			errBody = make([]byte, contentLength)
			if _, err := io.ReadFull(c.conn, errBody); err != nil {
				return nil, headers, fmt.Errorf("read error response body (%d bytes): %w", contentLength, err)
			}
		}
		dbg("[READ] error response body (%d bytes): %s", len(errBody), hex.EncodeToString(errBody))
		return nil, headers, &HTTPStatusError{StatusCode: statusCode, Body: errBody}
	}

	if contentLength == 0 {
		return nil, headers, nil
	}

	body := make([]byte, contentLength)
	if _, err := io.ReadFull(c.conn, body); err != nil {
		return nil, headers, fmt.Errorf("read body (%d/%d bytes): %w", 0, contentLength, err)
	}

	dbg("[READ] plaintext body: %d bytes", len(body))
	return body, headers, nil
}

func (c *AirPlayClient) readEncryptedHTTPResponse() ([]byte, map[string]string, error) {
	// Read and decrypt frames, then parse the HTTP response from decrypted data.
	// We accumulate decrypted data until we have the full response.
	var decrypted []byte
	frameCount := 0

	// Read frames until we have the HTTP headers
	dbg("[ENC-READ] starting to read encrypted frames...")
	for {
		frame, err := c.readEncryptedFrame()
		if err != nil {
			dbg("[ENC-READ] frame %d read error (decrypted so far=%d bytes): %v", frameCount, len(decrypted), err)
			if len(decrypted) > 0 {
				dbg("[ENC-READ] partial decrypted data hex: %s", hex.EncodeToString(decrypted))
			}
			return nil, nil, fmt.Errorf("read encrypted response frame %d: %w", frameCount, err)
		}
		frameCount++
		dbg("[ENC-READ] frame %d: %d bytes decrypted", frameCount, len(frame))
		decrypted = append(decrypted, frame...)

		// Check if we have the full headers
		if idx := bytes.Index(decrypted, []byte("\r\n\r\n")); idx >= 0 {
			dbg("[ENC-READ] found header end after %d frames, %d total bytes", frameCount, len(decrypted))
			break
		}
		if len(decrypted) > 16384 {
			return nil, nil, fmt.Errorf("encrypted response header too large")
		}
	}

	headerEnd := bytes.Index(decrypted, []byte("\r\n\r\n"))
	header := string(decrypted[:headerEnd+4])
	remaining := decrypted[headerEnd+4:]

	dbg("[ENC-READ] decrypted response header:\n%s", header)
	statusCode, contentLength, headers, err := parseHTTPHeader(header)
	if err != nil {
		return nil, headers, err
	}
	dbg("[ENC-READ] status=%d content-length=%d remaining=%d", statusCode, contentLength, len(remaining))
	if err := validateContentLength(contentLength); err != nil {
		return nil, headers, err
	}

	if statusCode < 200 || statusCode >= 300 {
		// Consume the entire encrypted error response before returning a semantic
		// status. Otherwise a caller could mistake the remainder for the next
		// response frame on this nonce-ordered connection.
		for len(remaining) < contentLength && contentLength > 0 {
			frame, err := c.readEncryptedFrame()
			if err != nil {
				return nil, headers, fmt.Errorf("read encrypted error body (%d/%d bytes): %w", len(remaining), contentLength, err)
			}
			remaining = append(remaining, frame...)
		}
		if len(remaining) > contentLength && contentLength > 0 {
			remaining = remaining[:contentLength]
		}
		dbg("[ENC-READ] error response body (%d bytes): %s", len(remaining), hex.EncodeToString(remaining))
		return nil, headers, &HTTPStatusError{StatusCode: statusCode, Body: remaining}
	}

	if contentLength == 0 {
		return nil, headers, nil
	}

	// Read more frames if we don't have the full body yet
	for len(remaining) < contentLength {
		frame, err := c.readEncryptedFrame()
		if err != nil {
			dbg("[ENC-READ] body frame error (have %d/%d bytes): %v", len(remaining), contentLength, err)
			return nil, headers, fmt.Errorf("read encrypted body (%d/%d bytes): %w", len(remaining), contentLength, err)
		}
		remaining = append(remaining, frame...)
	}

	dbg("[ENC-READ] complete: %d body bytes in %d+ frames", contentLength, frameCount)
	return remaining[:contentLength], headers, nil
}

func parseHTTPHeader(header string) (statusCode, contentLength int, headers map[string]string, err error) {
	headers = make(map[string]string)
	fmt.Sscanf(header, "HTTP/1.1 %d", &statusCode)
	if statusCode == 0 {
		fmt.Sscanf(header, "RTSP/1.0 %d", &statusCode)
	}

	contentLengthSeen := false
	for _, line := range strings.Split(header, "\r\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		headers[key] = value
		if key == "content-length" {
			parsed, parseErr := parseContentLength(value)
			if parseErr != nil {
				return statusCode, 0, headers, parseErr
			}
			if contentLengthSeen && parsed != contentLength {
				return statusCode, 0, headers, fmt.Errorf("conflicting Content-Length values %d and %d", contentLength, parsed)
			}
			contentLength = parsed
			contentLengthSeen = true
		}
	}
	return
}

func parseContentLength(value string) (int, error) {
	if value == "" {
		return 0, fmt.Errorf("invalid Content-Length %q: value is empty", value)
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return 0, fmt.Errorf("invalid Content-Length %q: value must contain only decimal digits", value)
		}
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid Content-Length %q: %w", value, err)
	}
	return parsed, nil
}

func (c *AirPlayClient) encrypt(data []byte) []byte {
	if !c.encrypted || c.encCipher == nil {
		return data
	}

	// HAP encrypted frame format: split plaintext into max 1024-byte chunks.
	// Each chunk: [2-byte LE plaintext length][encrypted(plaintext) + 16-byte Poly1305 tag]
	// AAD for each chunk is the 2-byte length prefix.
	var result []byte
	chunkNum := 0
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 1024 {
			chunk = chunk[:1024]
		}
		data = data[len(chunk):]

		nonce := make([]byte, 12)
		binary.LittleEndian.PutUint64(nonce[4:], c.encWriteNonce)

		aad := make([]byte, 2)
		binary.LittleEndian.PutUint16(aad, uint16(len(chunk)))

		dbg("[ENC-WRITE] chunk %d: %d bytes, writeNonce=%d, aad=%s",
			chunkNum, len(chunk), c.encWriteNonce, hex.EncodeToString(aad))
		c.encWriteNonce++

		encrypted := c.encCipher.Seal(nil, nonce, chunk, aad)

		result = append(result, aad...)
		result = append(result, encrypted...)
		chunkNum++
	}
	dbg("[ENC-WRITE] total: %d chunks, %d bytes output", chunkNum, len(result))
	return result
}

// readEncryptedFrame reads and decrypts one HAP encrypted frame from the connection.
func (c *AirPlayClient) readEncryptedFrame() ([]byte, error) {
	// Read 2-byte LE length
	lengthBuf := make([]byte, 2)
	if _, err := io.ReadFull(c.conn, lengthBuf); err != nil {
		return nil, fmt.Errorf("read frame length: %w (timeout or connection closed)", err)
	}
	plaintextLen := int(binary.LittleEndian.Uint16(lengthBuf))
	dbg("[ENC-FRAME] length prefix: %s (plaintext len=%d, will read %d bytes)",
		hex.EncodeToString(lengthBuf), plaintextLen, plaintextLen+16)

	if plaintextLen == 0 || plaintextLen > 16384 {
		dbg("[ENC-FRAME] WARNING: suspicious frame length %d — raw bytes on wire may not be encrypted frames", plaintextLen)
		// Peek at a few more bytes for debugging
		peek := make([]byte, 32)
		n, _ := c.conn.Read(peek)
		dbg("[ENC-FRAME] next %d bytes on wire: %s", n, hex.EncodeToString(peek[:n]))
		return nil, fmt.Errorf("suspicious frame length %d (expected 1-1024)", plaintextLen)
	}

	// Read ciphertext (plaintext length + 16-byte Poly1305 tag)
	ciphertext := make([]byte, plaintextLen+16)
	if _, err := io.ReadFull(c.conn, ciphertext); err != nil {
		return nil, fmt.Errorf("read frame ciphertext (%d bytes): %w", plaintextLen+16, err)
	}

	// Decrypt
	readCipher, err := chacha20poly1305.New(c.encReadKey)
	if err != nil {
		return nil, fmt.Errorf("read cipher: %w", err)
	}

	nonce := make([]byte, 12)
	binary.LittleEndian.PutUint64(nonce[4:], c.encReadNonce)
	dbg("[ENC-FRAME] decrypting with nonce=%d key=%s... aad=%s",
		c.encReadNonce, hex.EncodeToString(c.encReadKey[:8]), hex.EncodeToString(lengthBuf))
	c.encReadNonce++

	plaintext, err := readCipher.Open(nil, nonce, ciphertext, lengthBuf)
	if err != nil {
		dbg("[ENC-FRAME] DECRYPT FAILED: nonce=%d ciphertext[:32]=%s",
			c.encReadNonce-1, hex.EncodeToString(ciphertext[:min(32, len(ciphertext))]))
		return nil, fmt.Errorf("decrypt frame (nonce=%d, len=%d): %w", c.encReadNonce-1, plaintextLen, err)
	}

	dbg("[ENC-FRAME] decrypted %d bytes OK", len(plaintext))
	return plaintext, nil
}

// readDecryptedBytes reads and decrypts enough bytes from the encrypted channel.
func (c *AirPlayClient) readDecryptedBytes(n int) ([]byte, error) {
	var buf []byte
	for len(buf) < n {
		frame, err := c.readEncryptedFrame()
		if err != nil {
			return nil, err
		}
		buf = append(buf, frame...)
	}
	return buf[:n], nil
}

// StreamConfig holds the configuration for a mirroring session.
type StreamConfig struct {
	FPS                    int
	TargetWidth            int // zero with TargetHeight selects the receiver's highest usable canvas
	TargetHeight           int
	Bitrate                int        // Video bitrate in kbps
	VideoCodec             VideoCodec // empty/h264, auto (highest usable), or explicitly requested hevc
	AutomaticHEVCAvailable bool       // local measured 4K HEVC path passed its production preflight
	// PreferredAudioCodec prefers a shared encoder when its format is offered.
	// Zero uses the ordinary receiver negotiation.
	PreferredAudioCodec AudioCodec
	// PlayoutLatency fixes both media leads for a shared sender timeline. Zero
	// retains the ordinary per-connection policy. Receivers which provide live
	// performance reports may then select lower latency within that profile.
	PlayoutLatency       time.Duration
	MeasuredVideoLatency time.Duration // measured minimum lead for the local HEVC capture path
	NoAudio              bool          // Disable audio streaming

	// PortMin/PortMax bound the local ports used for the audio UDP triple
	// (timing/control/data, 3 consecutive ports). The receiver's event channel
	// is an outbound TCP connection and does not consume this range. When both
	// are zero the OS chooses ephemeral ports.
	PortMin int
	PortMax int
}

// generateStreamKey creates a random AES-128 key for stream encryption.
func generateStreamKey() (key, iv []byte, err error) {
	key = make([]byte, 16)
	iv = make([]byte, 16)
	if _, err = rand.Read(key); err != nil {
		return nil, nil, err
	}
	if _, err = rand.Read(iv); err != nil {
		return nil, nil, err
	}
	return key, iv, nil
}

// newStreamCipher creates an AES-CTR cipher for stream encryption.
func newStreamCipher(key, iv []byte) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(block, iv), nil
}

// mirrorCipher implements the AirPlay mirroring AES-CTR encryption scheme
// matching the receiver's mirror_buffer_decrypt exactly.
//
// The receiver (mirror_buffer.c) processes each frame as follows:
//  1. XOR the first nextDecryptCount bytes using cached keystream (og buffer)
//     left over from the previous frame's trailing partial block.
//  2. Call aes_ctr_start_fresh_block — advance CTR to next 16-byte boundary.
//  3. Decrypt floor((len - nextDecryptCount) / 16) * 16 bytes (full blocks).
//  4. If trailing partial block: pad to 16, decrypt full block, use needed
//     bytes, cache remaining keystream in og for step 1 of next frame.
//
// The sender must produce ciphertext that decrypts correctly under this scheme.
type mirrorCipher struct {
	stream         cipher.Stream
	blockOffset    int      // bytes consumed in current 16-byte CTR block
	og             [16]byte // cached keystream from previous frame's trailing partial block
	nextCryptCount int      // how many og bytes are available for the next frame's prefix
}

func newMirrorCipher(key, iv []byte) (*mirrorCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &mirrorCipher{
		stream: cipher.NewCTR(block, iv),
	}, nil
}

// EncryptFrame encrypts a single video frame payload, matching the
// receiver's mirror_buffer_decrypt block-alignment scheme.
func (mc *mirrorCipher) EncryptFrame(payload []byte) []byte {
	inputLen := len(payload)
	out := make([]byte, inputLen)
	pos := 0

	// Step 1: XOR prefix bytes using cached keystream from previous frame's
	// trailing partial block (matches receiver's og buffer usage).
	if mc.nextCryptCount > 0 {
		available := mc.nextCryptCount
		n := available
		if n > inputLen {
			n = inputLen
		}
		ogStart := 16 - available
		for i := 0; i < n; i++ {
			out[i] = payload[i] ^ mc.og[ogStart+i]
		}
		pos = n
		if n < available {
			// A small frame may consume only part of the cached block. Preserve
			// its unused suffix for the next frame instead of advancing CTR early.
			remaining := available - n
			copy(mc.og[16-remaining:], mc.og[ogStart+n:])
			mc.nextCryptCount = remaining
			return out
		}
		mc.nextCryptCount = 0
	}

	// Step 2: Advance CTR to next 16-byte boundary (aes_ctr_start_fresh_block).
	if mc.blockOffset > 0 {
		waste := make([]byte, 16-mc.blockOffset)
		mc.stream.XORKeyStream(waste, waste)
		mc.blockOffset = 0
	}

	remaining := inputLen - pos

	// Step 3: Encrypt full 16-byte blocks.
	fullBlocks := (remaining / 16) * 16
	if fullBlocks > 0 {
		mc.stream.XORKeyStream(out[pos:pos+fullBlocks], payload[pos:pos+fullBlocks])
		mc.blockOffset = 0 // still aligned after full blocks
		pos += fullBlocks
	}

	// Step 4: Handle trailing partial block.
	restLen := remaining % 16
	if restLen > 0 {
		// Pad input to 16 bytes, encrypt full block, use first restLen bytes.
		var padded [16]byte
		copy(padded[:restLen], payload[pos:pos+restLen])
		mc.stream.XORKeyStream(padded[:], padded[:])
		copy(out[pos:], padded[:restLen])
		// Cache the full decrypted block for next frame's step 1.
		mc.og = padded
		mc.nextCryptCount = 16 - restLen
		mc.blockOffset = 0 // we encrypted a full 16-byte block
	}

	return out
}

// maxResponseBody bounds what a receiver can make the sender allocate from a
// Content-Length header. Control-channel bodies here are small plists; this is
// far above anything legitimate and far below anything that would exhaust
// memory.
const maxResponseBody = 8 << 20

// validateContentLength rejects a Content-Length the sender cannot safely act
// on. A negative value is the important one: it reaches make([]byte, n) and
// panics with "makeslice: len out of range", so a receiver answering
// "Content-Length: -1" crashes the sender outright.
func validateContentLength(n int) error {
	if n < 0 {
		return fmt.Errorf("invalid negative Content-Length %d", n)
	}
	if n > maxResponseBody {
		return fmt.Errorf("Content-Length %d exceeds the %d byte limit", n, maxResponseBody)
	}
	return nil
}

// ReceiverIdentity returns the paired receiver's identity proven during
// pair-setup, for saving alongside this machine's own keys. It is nil when the
// session paired transiently, which establishes no long-term identity.
func (c *AirPlayClient) ReceiverIdentity() *ReceiverIdentity {
	return c.receiver.clone()
}
