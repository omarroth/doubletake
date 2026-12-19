package airplay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"howett.net/plist"
)

// ReceiverProfile selects a receiver protocol personality. Each profile is a
// named combination of otherwise independent protocol axes: pairing family,
// SETUP order, timing protocol, audio descriptor layout, and FairPlay use.
type ReceiverProfile string

const (
	ReceiverProfileModern    ReceiverProfile = "modern"
	ReceiverProfileRAOP      ReceiverProfile = "raop"
	ReceiverProfileRoku      ReceiverProfile = "roku"
	ReceiverProfileLG        ReceiverProfile = "lg"
	ReceiverProfileAppleTV3  ReceiverProfile = "appletv3"
	ReceiverProfileUxPlay    ReceiverProfile = "uxplay"
	ReceiverProfileAirServer ReceiverProfile = "airserver"
)

// ReceiverAuthMode controls which stages require the single configured Code.
// PIN advertises an on-screen code; password modes advertise a configured
// password instead. Combined requires that password for pair-setup and Digest.
type ReceiverAuthMode string

const (
	ReceiverAuthNone     ReceiverAuthMode = "none"
	ReceiverAuthPIN      ReceiverAuthMode = "pin"
	ReceiverAuthPassword ReceiverAuthMode = "password"
	ReceiverAuthDigest   ReceiverAuthMode = "digest"
	ReceiverAuthCombined ReceiverAuthMode = "combined"
)

// ReceiverConfig configures the in-repository AirPlay receiver. It is intended
// for protocol and end-to-end testing. DecodeMedia adds codec validation and
// timed headless presentation without opening display or audio outputs.
type ReceiverConfig struct {
	ListenAddress string
	Profile       ReceiverProfile
	Auth          ReceiverAuthMode
	Code          string
	// DecodeMedia enables independent headless audio/video decoding and timed
	// presentation. Loss injection is local to the diagnostic receiver.
	DecodeMedia    bool
	AudioDropEvery int
	AudioJitter    time.Duration
	VideoProbe     func(timestampMillis uint32, presentedAt time.Time)
	// AudioProbe observes simulated playout. The callback must not block.
	AudioProbe func(pcmHash uint64, deadline, presentedAt time.Time)
	// RAOPAuthSetup requires the classic preliminary auth-setup request.
	RAOPAuthSetup bool
	// RAOPSenderTiming waits for timing requests from the classic sender.
	RAOPSenderTiming bool
	// RealtimeAudio exercises the AirPlay 2 media pairing and stream layout.
	RealtimeAudio    bool
	realtimePTPStart func(uint64) error
	realtimePTPNow   func() time.Duration
	// senderPTPPeers accepts SETPEERS in a PTP mirroring session, as receivers
	// that follow the sender's grandmaster do. It receives the peer addresses.
	senderPTPPeers func([]string) error
	// teardownDelay postpones each TEARDOWN response, like a receiver whose
	// RTSP handler is busy releasing a half-configured session.
	teardownDelay time.Duration
	// ForceNTP exercises CoreUtils media independently of PTP advertisement.
	ForceNTP bool
	// HidePasswordStatus keeps configured password/Digest authentication active
	// while omitting the password-required bit from /info. Some legacy receivers
	// reveal that requirement only by challenging the first session request.
	HidePasswordStatus bool
	// OmitCombinedInfo accepts combinedGetInfoWithControlSetup but omits the
	// optional nested info dictionary. It exercises the sender's post-session
	// GET /info compatibility fallback.
	OmitCombinedInfo bool
	// AcceptEarlyRecord prepares a control-first session before stream SETUP
	// instead of returning 455. Readiness still requires both media descriptors.
	AcceptEarlyRecord bool
	// OmitPTPClockIdentity accepts a PTP session without returning
	// timingPeerInfo.ClockID. AcceptNTPFallback additionally accepts an NTP
	// session on a fresh, authenticated connection after TEARDOWN. These options
	// exercise sender recovery from receivers with incomplete PTP negotiation.
	OmitPTPClockIdentity bool
	AcceptNTPFallback    bool
	Name                 string
	Model                string
	Manufacturer         string
	DeviceID             string
	// DisplayWidth and DisplayHeight override the selected validation profile's
	// advertised pixel size. They must be supplied together.
	DisplayWidth  int
	DisplayHeight int
	Logger        *log.Logger
	Debug         bool
}

// AirPlayDevice returns the fixture's AirPlay discovery data for loopback tests.
func (s *ReceiverServer) AirPlayDevice() AirPlayDevice {
	address := s.Addr().(*net.TCPAddr)
	return AirPlayDevice{
		Name: s.cfg.Name, Model: s.cfg.Model, DeviceID: s.cfg.DeviceID,
		IP: address.IP.String(), Port: address.Port, Features: s.profile.features,
	}
}

// ReceiverStats is a race-free snapshot of protocol and media activity.
type ReceiverStats struct {
	Connections         uint64
	InfoRequests        uint64
	PINStarts           uint64
	PairSetup           uint64
	PairVerify          uint64
	FairPlayRequests    uint64
	DigestChallenges    uint64
	SetupRequests       uint64
	RecordRequests      uint64
	EarlyRecordRequests uint64
	ParameterRequests   uint64
	FeedbackRequests    uint64
	TeardownRequests    uint64
	EventConnections    uint64
	VideoConnections    uint64
	VideoPackets        uint64
	VideoBytes          uint64
	VideoDecrypted      uint64
	VideoCryptoErrors   uint64
	// VideoWidth and VideoHeight are the largest codec-header canvas observed.
	VideoWidth    uint64
	VideoHeight   uint64
	AudioPackets  uint64
	AudioBytes    uint64
	TimingProbes  uint64
	TimingReplies uint64
	Playback      ReceiverPlaybackStats
}

type receiverAtomicStats struct {
	connections         atomic.Uint64
	infoRequests        atomic.Uint64
	pinStarts           atomic.Uint64
	pairSetup           atomic.Uint64
	pairVerify          atomic.Uint64
	fairPlayRequests    atomic.Uint64
	digestChallenges    atomic.Uint64
	setupRequests       atomic.Uint64
	audioControlPort    atomic.Uint64
	audioConnections    atomic.Uint64
	recordRequests      atomic.Uint64
	earlyRecordRequests atomic.Uint64
	parameterRequests   atomic.Uint64
	feedbackRequests    atomic.Uint64
	teardownRequests    atomic.Uint64
}

type receiverProfileSpec struct {
	name                     string
	manufacturer             string
	model                    string
	sourceVersion            string
	features                 uint64
	pairing                  receiverPairingProfile
	setupOrder               receiverSetupOrder
	timingProtocol           string
	ntpInitiator             receiverNTPInitiator
	advertisePTPInfo         bool
	providePTPClockIdentity  bool
	providePTPClockHeaders   bool
	audioConnectionsWithHAP  bool
	audioResponseConnections bool
	audioCodec               AudioCodec
	supportedScreenFormats   uint64
	omitSupportedFormats     bool
	audioSHKWithHAP          bool
	fairPlayRootKeys         bool
	legacyVideoKey           receiverLegacyVideoKeyMode
	omitEventPort            bool
	displayWidth             int
	displayHeight            int
	displayMaxWidth          int
	displayMaxHeight         int
	displayRequiresSession   bool
}

type receiverPairingProfile uint8

const (
	receiverPairingLegacy receiverPairingProfile = iota
	receiverPairingModern
	receiverPairingLegacyHAP
	receiverPairingRawOnly
)

type receiverSetupOrder uint8

const (
	receiverSetupMediaFirst receiverSetupOrder = iota
	receiverSetupSessionFirst
)

type receiverNTPInitiator uint8

const (
	receiverNTPNone receiverNTPInitiator = iota
	receiverNTPReceiver
	receiverNTPSender
)

type receiverLegacyVideoKeyMode uint8

const (
	receiverLegacyVideoNone receiverLegacyVideoKeyMode = iota
	receiverLegacyVideoRaw
	receiverLegacyVideoMixed
)

// ReceiverServer implements enough of an AirPlay mirroring receiver to run the
// real doubletake sender end to end without hardware. Pairing and encrypted
// control are protocol-faithful; media can be independently decoded and
// presented on a headless clock.
type ReceiverServer struct {
	cfg         ReceiverConfig
	profile     receiverProfileSpec
	listener    net.Listener
	publicKey   ed25519.PublicKey
	privateKey  ed25519.PrivateKey
	identifier  string
	controllers *receiverControllerStore
	digest      *receiverDigestAuth
	startedAt   time.Time

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup
	stats     receiverAtomicStats
	controlMu sync.Mutex
	controls  map[net.Conn]struct{}
	serveMu   sync.Mutex
	serving   bool
	serveDone chan struct{}

	mediaMu     sync.Mutex
	activeMedia map[*receiverMediaSession]struct{}
	mediaTotals receiverMediaStats
}

// NewReceiverServer opens the configured control listener. Call Serve to
// accept clients, and Close (or cancel Serve's context) to stop it.
func NewReceiverServer(cfg ReceiverConfig) (*ReceiverServer, error) {
	if cfg.DecodeMedia && !receiverDecoderAvailable() {
		return nil, fmt.Errorf("headless playback requires make doubletake-test-receiver")
	}
	if cfg.AudioDropEvery < 0 || cfg.AudioDropEvery == 1 || cfg.AudioJitter < 0 || cfg.AudioJitter > time.Second {
		return nil, fmt.Errorf("audio drop interval must be 0 or at least 2; jitter must be between 0 and 1s")
	}
	if cfg.AudioDropEvery > 0 && !cfg.DecodeMedia {
		return nil, fmt.Errorf("audio loss injection requires headless decoding")
	}
	if cfg.ListenAddress == "" {
		cfg.ListenAddress = "127.0.0.1:7000"
	}
	if cfg.Profile == "" {
		cfg.Profile = ReceiverProfileRoku
	}
	if cfg.Auth == "" {
		cfg.Auth = ReceiverAuthNone
	}
	profile, err := receiverProfile(cfg.Profile)
	if err != nil {
		return nil, err
	}
	if cfg.RealtimeAudio {
		profile.features = 1<<featureUnifiedMedia | FeatureTransientPairing
		profile.pairing = receiverPairingModern
		profile.setupOrder = receiverSetupSessionFirst
		profile.timingProtocol = timingProtocolNTP
		profile.ntpInitiator = receiverNTPReceiver
		profile.audioConnectionsWithHAP = false
		profile.audioResponseConnections = false
		profile.audioCodec = AudioCodecALAC
		profile.audioSHKWithHAP = true
		profile.displayWidth, profile.displayHeight = 0, 0
		cfg.AcceptEarlyRecord = true
		if cfg.realtimePTPStart != nil {
			profile.features |= 1 << featurePTP
			profile.sourceVersion = airPlaySourceVersion
			profile.timingProtocol = timingProtocolPTP
			profile.ntpInitiator = 0
		}
	}
	if cfg.ForceNTP {
		profile.features &^= uint64(1) << featurePTP
		profile.timingProtocol = timingProtocolNTP
		profile.ntpInitiator = receiverNTPReceiver
		profile.advertisePTPInfo = false
		profile.providePTPClockHeaders = false
	}
	if cfg.OmitPTPClockIdentity {
		profile.providePTPClockIdentity = false
	}
	if (cfg.DisplayWidth == 0) != (cfg.DisplayHeight == 0) || cfg.DisplayWidth < 0 || cfg.DisplayHeight < 0 {
		return nil, fmt.Errorf("receiver display dimensions must be two positive values or both zero")
	}
	if cfg.DisplayWidth > 0 {
		profile.displayWidth = cfg.DisplayWidth
		profile.displayHeight = cfg.DisplayHeight
	}
	if cfg.Profile == ReceiverProfileRAOP && cfg.Auth != ReceiverAuthNone && cfg.Auth != ReceiverAuthDigest {
		return nil, fmt.Errorf("classic RAOP test receiver supports none or digest authentication")
	}
	switch cfg.Auth {
	case ReceiverAuthNone:
		if cfg.Code != "" {
			return nil, fmt.Errorf("receiver code requires an auth mode")
		}
	case ReceiverAuthPIN, ReceiverAuthPassword, ReceiverAuthDigest, ReceiverAuthCombined:
		if cfg.Code == "" {
			return nil, fmt.Errorf("receiver auth mode %q requires a non-empty code", cfg.Auth)
		}
	default:
		return nil, fmt.Errorf("unknown receiver auth mode %q", cfg.Auth)
	}
	if cfg.Name == "" {
		cfg.Name = profile.name
	}
	if cfg.Model == "" {
		cfg.Model = profile.model
	}
	if cfg.Manufacturer == "" {
		cfg.Manufacturer = profile.manufacturer
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID, err = randomReceiverDeviceID()
		if err != nil {
			return nil, err
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate receiver identity: %w", err)
	}
	digestPassword := ""
	if cfg.Auth == ReceiverAuthDigest || cfg.Auth == ReceiverAuthCombined {
		digestPassword = cfg.Code
	}
	digest, err := newReceiverDigestAuth(digestPassword)
	if err != nil {
		return nil, fmt.Errorf("configure receiver digest auth: %w", err)
	}
	listener, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", cfg.ListenAddress, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &ReceiverServer{
		cfg:         cfg,
		profile:     profile,
		listener:    listener,
		publicKey:   publicKey,
		privateKey:  privateKey,
		identifier:  generateUUID(),
		controllers: newReceiverControllerStore(),
		digest:      digest,
		startedAt:   time.Now(),
		ctx:         ctx,
		cancel:      cancel,
		activeMedia: make(map[*receiverMediaSession]struct{}),
		controls:    make(map[net.Conn]struct{}),
		serveDone:   make(chan struct{}),
	}
	return server, nil
}

func receiverProfile(profile ReceiverProfile) (receiverProfileSpec, error) {
	switch profile {
	case ReceiverProfileRAOP:
		return receiverProfileSpec{
			name: "doubletake RAOP test receiver", model: "RAOP", manufacturer: "doubletake",
			timingProtocol: timingProtocolNTP, ntpInitiator: receiverNTPReceiver, audioCodec: AudioCodecALAC,
		}, nil
	case ReceiverProfileModern:
		return receiverProfileSpec{
			name:                     "doubletake modern Apple test receiver",
			manufacturer:             "Apple Inc.",
			model:                    "AppleTV14,1",
			sourceVersion:            airPlaySourceVersion,
			features:                 uint64(0x3c177fde4a7fdfd5),
			pairing:                  receiverPairingModern,
			setupOrder:               receiverSetupSessionFirst,
			timingProtocol:           timingProtocolPTP,
			providePTPClockIdentity:  true,
			providePTPClockHeaders:   true,
			audioConnectionsWithHAP:  true,
			audioResponseConnections: true,
			audioCodec:               AudioCodecAACELD,
			supportedScreenFormats:   0x1440800,
			audioSHKWithHAP:          true,
			displayWidth:             1920,
			displayHeight:            1080,
			displayMaxWidth:          3840,
			displayMaxHeight:         2160,
			displayRequiresSession:   true,
		}, nil
	case ReceiverProfileRoku:
		return receiverProfileSpec{
			name:         "doubletake Roku test receiver",
			manufacturer: "Roku",
			model:        "3820R2",
			// Roku's current implementation advertises PTP capability but retains
			// its established NTP behavior. Keep the real implementation version
			// here so the sender's narrowly versioned interoperability rule is
			// exercised instead of hiding it behind an obsolete sender version.
			sourceVersion:            "377.40.00",
			features:                 uint64(0x038bcf46007f8ad0),
			pairing:                  receiverPairingLegacy,
			setupOrder:               receiverSetupMediaFirst,
			timingProtocol:           timingProtocolNTP,
			ntpInitiator:             receiverNTPReceiver,
			advertisePTPInfo:         true,
			audioConnectionsWithHAP:  true,
			audioResponseConnections: true,
			audioCodec:               AudioCodecAACELD,
			supportedScreenFormats:   0x1440800,
			omitSupportedFormats:     true,
			audioSHKWithHAP:          true,
			displayWidth:             1920,
			displayHeight:            1080,
		}, nil
	case ReceiverProfileLG:
		return receiverProfileSpec{
			name:                    "doubletake LG test receiver",
			manufacturer:            "LG Electronics",
			model:                   "75UP75009LC",
			sourceVersion:           "377.25.06",
			features:                uint64(0x038bcb46007f8ad0),
			pairing:                 receiverPairingLegacyHAP,
			setupOrder:              receiverSetupMediaFirst,
			timingProtocol:          timingProtocolPTP,
			advertisePTPInfo:        true,
			providePTPClockIdentity: true,
			audioCodec:              AudioCodecALAC,
			supportedScreenFormats:  0x40000,
			audioSHKWithHAP:         true,
			displayWidth:            1920,
			displayHeight:           1080,
		}, nil
	case ReceiverProfileAppleTV3:
		return receiverProfileSpec{
			name:                   "doubletake legacy Apple TV test receiver",
			manufacturer:           "Apple Inc.",
			model:                  "AppleTV3,2",
			sourceVersion:          "220.68",
			features:               uint64(0x1e5a7ffff7),
			pairing:                receiverPairingLegacyHAP,
			setupOrder:             receiverSetupMediaFirst,
			timingProtocol:         timingProtocolNTP,
			ntpInitiator:           receiverNTPReceiver,
			audioCodec:             AudioCodecAACELD,
			supportedScreenFormats: 0x1440800,
			omitSupportedFormats:   true,
			fairPlayRootKeys:       true,
			legacyVideoKey:         receiverLegacyVideoRaw,
		}, nil
	case ReceiverProfileUxPlay:
		return receiverProfileSpec{
			name:                   "doubletake UxPlay-compatible test receiver",
			manufacturer:           "UxPlay",
			model:                  "AppleTV3,2",
			sourceVersion:          "220.68",
			features:               uint64(0x527ffee6),
			pairing:                receiverPairingLegacy,
			setupOrder:             receiverSetupSessionFirst,
			timingProtocol:         timingProtocolNTP,
			ntpInitiator:           receiverNTPReceiver,
			audioCodec:             AudioCodecALAC,
			supportedScreenFormats: 0x40000,
			fairPlayRootKeys:       true,
			legacyVideoKey:         receiverLegacyVideoMixed,
			omitEventPort:          true,
			displayWidth:           1920,
			displayHeight:          1080,
		}, nil
	case ReceiverProfileAirServer:
		return receiverProfileSpec{
			name:                    "doubletake AirServer/Airtame test receiver",
			manufacturer:            "AirServer",
			model:                   "AppleTV5,3",
			sourceVersion:           "375.3",
			features:                uint64(0x3c177fde4a7fdfd5),
			pairing:                 receiverPairingLegacy,
			setupOrder:              receiverSetupSessionFirst,
			timingProtocol:          timingProtocolNTP,
			ntpInitiator:            receiverNTPSender,
			audioConnectionsWithHAP: true,
			audioCodec:              AudioCodecAACELD,
			supportedScreenFormats:  0x1000000,
			audioSHKWithHAP:         true,
			fairPlayRootKeys:        true,
			legacyVideoKey:          receiverLegacyVideoMixed,
		}, nil
	default:
		return receiverProfileSpec{}, fmt.Errorf("unknown receiver profile %q", profile)
	}
}

func randomReceiverDeviceID() (string, error) {
	var address [6]byte
	if _, err := io.ReadFull(rand.Reader, address[:]); err != nil {
		return "", fmt.Errorf("generate receiver device ID: %w", err)
	}
	address[0] = address[0]&0xfe | 0x02
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		address[0], address[1], address[2], address[3], address[4], address[5]), nil
}

// Addr returns the actual bound control address, including an ephemeral port.
func (s *ReceiverServer) Addr() net.Addr { return s.listener.Addr() }

// Serve accepts control connections until ctx is cancelled or Close is called.
func (s *ReceiverServer) Serve(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("receiver Serve context is nil")
	}
	s.serveMu.Lock()
	if s.serving {
		s.serveMu.Unlock()
		return fmt.Errorf("receiver Serve is already running")
	}
	s.serving = true
	s.serveMu.Unlock()
	defer close(s.serveDone)

	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	s.logf("listening on %s (profile=%s auth=%s)", s.listener.Addr(), s.cfg.Profile, s.cfg.Auth)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept receiver control connection: %w", err)
		}
		s.stats.connections.Add(1)
		s.controlMu.Lock()
		s.controls[conn] = struct{}{}
		s.controlMu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.controlMu.Lock()
				delete(s.controls, conn)
				s.controlMu.Unlock()
			}()
			if err := s.serveControlConnection(conn); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logf("control connection %s failed: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// Close stops accepting and closes all active media endpoints.
func (s *ReceiverServer) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.closeErr = s.listener.Close()
		s.serveMu.Lock()
		serving := s.serving
		serveDone := s.serveDone
		s.serveMu.Unlock()
		if serving {
			<-serveDone
		}
		s.controlMu.Lock()
		controls := make([]net.Conn, 0, len(s.controls))
		for conn := range s.controls {
			controls = append(controls, conn)
		}
		s.controlMu.Unlock()
		for _, conn := range controls {
			_ = conn.Close()
		}
		s.mediaMu.Lock()
		media := make([]*receiverMediaSession, 0, len(s.activeMedia))
		for session := range s.activeMedia {
			media = append(media, session)
		}
		s.mediaMu.Unlock()
		for _, session := range media {
			_ = session.Close()
		}
	})
	s.wg.Wait()
	if errors.Is(s.closeErr, net.ErrClosed) {
		return nil
	}
	return s.closeErr
}

func (s *ReceiverServer) logf(format string, args ...any) {
	if s.cfg.Debug {
		s.cfg.Logger.Printf("[RECEIVER] "+format, args...)
	}
}

type receiverConnection struct {
	server            *ReceiverServer
	conn              net.Conn
	reader            *bufio.Reader
	pairing           *receiverPairingState
	fairplay          *receiverFPSAPState
	hap               *receiverHAPStream
	media             *receiverMediaSession
	timingProbed      bool
	timingProtocol    string
	legacyFairPlayKey [16]byte
	legacyFairPlayIV  []byte
	legacyFairPlaySet bool
	sessionState      receiverSessionState
	raopAnnounced     bool
	mediaClockID      uint64
	mediaPeersSet     bool
	raopAuthSetup     bool
	raopVolume        float64
	recorded          bool
}

type receiverSessionState uint8

const (
	receiverSessionInitial receiverSessionState = iota
	receiverSessionControlPrepared
	receiverSessionAudioPrepared
	receiverSessionVideoPrepared
	receiverSessionReady
	receiverSessionTornDown
)

type receiverSetupKind uint8

const (
	receiverSetupControl receiverSetupKind = iota
	receiverSetupAudio
	receiverSetupVideo
)

func (s *ReceiverServer) serveControlConnection(conn net.Conn) error {
	defer conn.Close()
	pairingCode := ""
	if s.cfg.Auth == ReceiverAuthPIN || s.cfg.Auth == ReceiverAuthPassword || s.cfg.Auth == ReceiverAuthCombined {
		pairingCode = s.cfg.Code
	}
	pairing, err := newReceiverPairingState(receiverPairingConfig{
		identifier:  s.identifier,
		privateKey:  s.privateKey,
		pin:         pairingCode,
		controllers: s.controllers,
	})
	if err != nil {
		return err
	}
	var fairplay *receiverFPSAPState
	if s.profile.features&FeatureFPSAP25 != 0 {
		fairplay, err = newReceiverFPSAPState(rand.Reader)
		if err != nil {
			return fmt.Errorf("initialize receiver FPSAP: %w", err)
		}
	}
	pairing.mediaTransient = s.cfg.RealtimeAudio
	state := &receiverConnection{
		server:   s,
		conn:     conn,
		reader:   bufio.NewReaderSize(conn, receiverHeaderLimit),
		pairing:  pairing,
		fairplay: fairplay,
	}
	defer state.closeMedia()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			return err
		}
		request, err := readReceiverRequest(state.reader)
		if err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Time{})
		s.logf("<- %s %s (body=%d encrypted=%t)", request.method, request.uri, len(request.body), state.hap != nil)
		response, enableKeys := state.dispatch(request)
		if err := state.writeResponse(request, response); err != nil {
			return err
		}
		if enableKeys != nil {
			if err := state.enableEncryption(*enableKeys); err != nil {
				return err
			}
		}
	}
}

type receiverRequest struct {
	method  string
	uri     string
	headers map[string]string
	body    []byte
}

const (
	receiverHeaderLimit = 32 * 1024
	receiverBodyLimit   = 8 * 1024 * 1024
)

func readReceiverRequest(reader *bufio.Reader) (receiverRequest, error) {
	line, used, err := readReceiverLine(reader, receiverHeaderLimit)
	if err != nil {
		return receiverRequest{}, err
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[2] != "RTSP/1.0" {
		return receiverRequest{}, fmt.Errorf("invalid RTSP request line %q", line)
	}
	request := receiverRequest{method: parts[0], uri: parts[1], headers: make(map[string]string)}
	contentLength := 0
	for {
		line, size, err := readReceiverLine(reader, receiverHeaderLimit-used)
		if err != nil {
			return receiverRequest{}, err
		}
		used += size
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return receiverRequest{}, fmt.Errorf("invalid RTSP header %q", line)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if name == "" {
			return receiverRequest{}, fmt.Errorf("empty RTSP header name")
		}
		if _, duplicate := request.headers[name]; duplicate {
			return receiverRequest{}, fmt.Errorf("duplicate RTSP header %q", name)
		}
		request.headers[name] = value
		if name == "content-length" {
			contentLength, err = strconv.Atoi(value)
			if err != nil || contentLength < 0 || contentLength > receiverBodyLimit {
				return receiverRequest{}, fmt.Errorf("invalid Content-Length %q", value)
			}
		}
	}
	if contentLength > 0 {
		request.body = make([]byte, contentLength)
		if _, err := io.ReadFull(reader, request.body); err != nil {
			return receiverRequest{}, fmt.Errorf("read RTSP body: %w", err)
		}
	}
	return request, nil
}

func readReceiverLine(reader *bufio.Reader, limit int) (string, int, error) {
	if limit <= 0 {
		return "", 0, fmt.Errorf("RTSP headers exceed %d bytes", receiverHeaderLimit)
	}
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > limit {
			return "", 0, fmt.Errorf("RTSP headers exceed %d bytes", receiverHeaderLimit)
		}
		line = append(line, fragment...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", 0, err
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", 0, fmt.Errorf("RTSP line is not CRLF terminated")
	}
	return string(line[:len(line)-2]), len(line), nil
}

type receiverResponse struct {
	status      int
	contentType string
	headers     map[string]string
	body        []byte
}

func receiverOK(body []byte, contentType string) receiverResponse {
	return receiverResponse{status: 200, body: body, contentType: contentType}
}

func (c *receiverConnection) dispatch(request receiverRequest) (receiverResponse, *receiverPairingSessionKeys) {
	s := c.server
	if s.cfg.Profile == ReceiverProfileRAOP {
		return c.dispatchClassicAudio(request), nil
	}
	path := requestPath(request.uri)
	switch {
	case request.method == "GET" && path == "/info":
		s.stats.infoRequests.Add(1)
		body, err := s.infoPlist(c.sessionState != receiverSessionInitial)
		if err != nil {
			return receiverError(500, err), nil
		}
		return receiverOK(body, "application/x-apple-binary-plist"), nil

	case request.method == "POST" && path == "/pair-pin-start":
		s.stats.pinStarts.Add(1)
		if s.cfg.Auth != ReceiverAuthPIN {
			return receiverResponse{status: 453}, nil
		}
		s.cfg.Logger.Printf("[RECEIVER] pairing code: %s", s.cfg.Code)
		return receiverOK(nil, ""), nil

	case request.method == "POST" && path == "/pair-setup":
		s.stats.pairSetup.Add(1)
		if err := c.validatePairSetupRequest(request); err != nil {
			s.logf("pair-setup protocol rejected: %v", err)
			return receiverError(415, err), nil
		}
		body, err := c.pairing.pairSetup(request.body)
		if err != nil {
			s.logf("pair-setup rejected: %v", err)
			return receiverError(400, err), nil
		}
		response := receiverOK(body, "application/octet-stream")
		if keys, verified := c.pairing.sessionKeys(); verified && keys.encrypted && c.hap == nil {
			return response, &keys
		}
		return response, nil

	case request.method == "POST" && path == "/pair-verify":
		s.stats.pairVerify.Add(1)
		body, err := c.pairing.pairVerify(request.body)
		if err != nil {
			s.logf("pair-verify rejected: %v", err)
			return receiverError(400, err), nil
		}
		response := receiverOK(body, "application/octet-stream")
		keys, verified := c.pairing.sessionKeys()
		if verified && keys.encrypted && c.hap == nil {
			return response, &keys
		}
		return response, nil
	}

	if receiverIsSessionRequest(request, path) || request.method == "POST" && path == "/fp-setup" {
		if _, verified := c.pairing.sessionKeys(); !verified {
			return receiverError(455, fmt.Errorf("pair-verify must complete before %s", request.method)), nil
		}
	}

	if !c.authorize(request) {
		s.stats.digestChallenges.Add(1)
		return receiverResponse{
			status:  401,
			headers: map[string]string{"WWW-Authenticate": s.digest.challengeHeader()},
		}, nil
	}

	switch {
	case request.method == "POST" && path == "/fp-setup":
		s.stats.fairPlayRequests.Add(1)
		if c.fairplay == nil {
			return receiverResponse{status: 404}, nil
		}
		if request.headers["x-apple-et"] != "32" {
			return receiverError(400, fmt.Errorf("fp-setup requires X-Apple-ET: 32")), nil
		}
		body, err := c.fairplay.exchange(request.body)
		if err != nil {
			s.logf("fp-setup rejected: %v", err)
			return receiverError(400, err), nil
		}
		return receiverOK(body, "application/octet-stream"), nil
	case request.method == "SETUP":
		s.stats.setupRequests.Add(1)
		if c.fairplay != nil && !c.fairplay.complete() {
			return receiverError(455, fmt.Errorf("FairPlay SAP must complete before SETUP")), nil
		}
		return c.handleSetup(request), nil
	case request.method == "RECORD":
		s.stats.recordRequests.Add(1)
		return c.handleRecord(), nil
	case request.method == "SETPEERS" && s.cfg.realtimePTPStart != nil:
		if c.hap == nil || c.sessionState != receiverSessionReady || c.mediaClockID == 0 || c.mediaPeersSet {
			return c.invalidSessionState(request.method), nil
		}
		var addresses []string
		if _, err := plist.Unmarshal(request.body, &addresses); err != nil || len(addresses) != 2 ||
			addresses[0] != controlLocalIP(c.conn) || addresses[1] != c.conn.RemoteAddr().(*net.TCPAddr).IP.String() {
			return receiverError(400, errors.New("invalid realtime PTP peers")), nil
		}
		if err := s.cfg.realtimePTPStart(c.mediaClockID); err != nil {
			return receiverError(500, err), nil
		}
		c.mediaPeersSet = true
		return receiverOK(nil, ""), nil
	case request.method == "SETPEERS" && s.cfg.senderPTPPeers != nil:
		if c.hap == nil || c.timingProtocol != timingProtocolPTP ||
			c.sessionState == receiverSessionInitial || c.sessionState == receiverSessionTornDown {
			return c.invalidSessionState(request.method), nil
		}
		var addresses []string
		if _, err := plist.Unmarshal(request.body, &addresses); err != nil || len(addresses) != 2 {
			return receiverError(400, errors.New("invalid PTP peers")), nil
		}
		if err := s.cfg.senderPTPPeers(addresses); err != nil {
			return receiverError(500, err), nil
		}
		return receiverOK(nil, ""), nil
	case request.method == "GET_PARAMETER", request.method == "SET_PARAMETER":
		s.stats.parameterRequests.Add(1)
		if c.sessionState != receiverSessionReady {
			return c.invalidSessionState(request.method), nil
		}
		if request.method == "GET_PARAMETER" {
			return receiverOK(audioVolumeBody(c.raopVolume), "text/parameters"), nil
		}
		if volume, err := parseReceiverVolume(request.body); err == nil {
			c.raopVolume = volume
		}
		return receiverOK(nil, ""), nil
	case request.method == "POST" && path == "/feedback":
		s.stats.feedbackRequests.Add(1)
		if c.sessionState != receiverSessionReady {
			return c.invalidSessionState("feedback"), nil
		}
		body, err := plist.Marshal(map[string]any{
			"streams": []any{map[string]any{"type": int64(96), "sr": int64(44100)}},
		}, plist.BinaryFormat)
		if err != nil {
			return receiverError(500, err), nil
		}
		return receiverResponse{status: 200, contentType: "application/x-apple-binary-plist", body: body, headers: s.profileClockHeaders()}, nil
	case request.method == "TEARDOWN":
		s.stats.teardownRequests.Add(1)
		time.Sleep(s.cfg.teardownDelay)
		if c.sessionState == receiverSessionInitial || c.sessionState == receiverSessionTornDown {
			return c.invalidSessionState(request.method), nil
		}
		c.closeMedia()
		c.sessionState = receiverSessionTornDown
		return receiverOK(nil, ""), nil
	default:
		return receiverResponse{status: 404}, nil
	}
}

func (c *receiverConnection) validatePairSetupRequest(request receiverRequest) error {
	raw := len(request.body) == ed25519.PublicKeySize
	hkp := pairingTypeLegacy
	if value := request.headers["x-apple-hkp"]; value != "" {
		var err error
		hkp, err = strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("pair-setup has invalid X-Apple-HKP %q", value)
		}
	}
	switch c.server.profile.pairing {
	case receiverPairingModern:
		if raw || hkp == pairingTypeLegacy {
			return fmt.Errorf("modern profile requires CoreUtils/HAP pairing")
		}
	case receiverPairingLegacy, receiverPairingRawOnly:
		if hkp != pairingTypeLegacy {
			return fmt.Errorf("legacy profile requires X-Apple-HKP %d", pairingTypeLegacy)
		}
		if c.server.profile.pairing == receiverPairingRawOnly && !raw {
			return fmt.Errorf("raw-only profile requires binary pair-setup")
		}
	case receiverPairingLegacyHAP:
		if raw || hkp != pairingTypeLegacy {
			return fmt.Errorf("third-party profile requires encrypted legacy HAP pairing")
		}
	default:
		return fmt.Errorf("receiver has invalid pairing profile %d", c.server.profile.pairing)
	}
	return nil
}

func receiverIsSessionRequest(request receiverRequest, path string) bool {
	return request.method == "SETUP" ||
		request.method == "RECORD" ||
		request.method == "SET_PARAMETER" ||
		request.method == "TEARDOWN" ||
		request.method == "POST" && path == "/feedback"
}

func requestPath(uri string) string {
	if strings.HasPrefix(uri, "rtsp://") {
		if slash := strings.Index(uri[len("rtsp://"):], "/"); slash >= 0 {
			return uri[len("rtsp://")+slash:]
		}
	}
	return uri
}

func (c *receiverConnection) authorize(request receiverRequest) bool {
	if c.server.digest == nil || !c.server.digest.enabled() {
		return true
	}
	return c.server.digest.authorize(request.method, request.uri, request.headers["authorization"])
}

func receiverError(status int, err error) receiverResponse {
	body := []byte(err.Error())
	return receiverResponse{status: status, contentType: "text/plain", body: body}
}

func (s *ReceiverServer) infoPlist(sessionPrepared bool) ([]byte, error) {
	return plist.Marshal(s.info(sessionPrepared), plist.BinaryFormat)
}

func (s *ReceiverServer) info(sessionPrepared bool) map[string]any {
	statusFlags := uint64(4)
	if s.cfg.Auth == ReceiverAuthPIN {
		statusFlags |= statusFlagPINRequiredForPairing
	}
	if !s.cfg.HidePasswordStatus &&
		(s.cfg.Auth == ReceiverAuthPassword || s.cfg.Auth == ReceiverAuthDigest || s.cfg.Auth == ReceiverAuthCombined) {
		statusFlags |= statusFlagPasswordRequired
	}
	info := map[string]any{
		"name":                     s.cfg.Name,
		"model":                    s.cfg.Model,
		"manufacturer":             s.cfg.Manufacturer,
		"deviceID":                 s.cfg.DeviceID,
		"macAddress":               s.cfg.DeviceID,
		"protocolVersion":          "1.1",
		"sourceVersion":            s.profile.sourceVersion,
		"features":                 s.profile.features,
		"statusFlags":              statusFlags,
		"pk":                       []byte(s.publicKey),
		"initialVolume":            float64(0),
		"volumeControlType":        int64(0),
		"keepAliveSendStatsAsBody": true,
		"audioLatencies": []any{map[string]any{
			"type": int64(100), "ch": int64(2),
			"inputLatencyMicros": int64(0), "outputLatencyMicros": int64(0),
		}},
	}
	if !s.profile.omitSupportedFormats {
		info["supportedFormats"] = map[string]any{"screenStream": s.profile.supportedScreenFormats}
	}
	if s.profile.displayWidth > 0 && s.profile.displayHeight > 0 &&
		(sessionPrepared || !s.profile.displayRequiresSession) {
		maxWidth, maxHeight := s.profile.displayMaxWidth, s.profile.displayMaxHeight
		if maxWidth <= 0 || maxHeight <= 0 {
			maxWidth, maxHeight = s.profile.displayWidth, s.profile.displayHeight
		}
		info["displays"] = []any{map[string]any{
			"width": int64(s.profile.displayWidth), "height": int64(s.profile.displayHeight),
			"widthPixels": int64(s.profile.displayWidth), "heightPixels": int64(s.profile.displayHeight),
			"widthPixelsMax": int64(maxWidth), "heightPixelsMax": int64(maxHeight),
			"widthPhysical": int64(0), "heightPhysical": int64(0),
			"overscanned": false, "rotation": false, "receiverSupports444": true,
			"maxFPS": int64(60), "uuid": generateUUID(),
		}}
	}
	if s.profile.advertisePTPInfo {
		info["PTPInfo"] = map[string]any{"SupportsClockPortMatchingOverride": true}
	}
	return info
}

func (c *receiverConnection) handleSetup(request receiverRequest) receiverResponse {
	var setup map[string]any
	if _, err := plist.Unmarshal(request.body, &setup); err != nil {
		return receiverError(400, fmt.Errorf("decode SETUP plist: %w", err))
	}
	streams, err := receiverSetupStreams(setup)
	if err != nil {
		return receiverError(400, err)
	}
	kind, err := receiverSetupKindForStreams(streams)
	if err != nil {
		return receiverError(400, err)
	}
	nextState, err := c.nextSetupState(kind)
	if err != nil {
		return receiverError(455, err)
	}
	if err := c.validateSetup(setup, streams, kind); err != nil {
		return receiverError(400, err)
	}
	if err := c.ensureMedia(); err != nil {
		return receiverError(500, err)
	}
	if c.timingProtocol == timingProtocolNTP &&
		(c.server.profile.ntpInitiator == receiverNTPReceiver || c.server.cfg.AcceptNTPFallback) && !c.timingProbed &&
		plistInt(setup["timingPort"]) > 0 {
		c.probeLegacyTiming(setup)
	}
	if kind == receiverSetupVideo {
		if err := c.configureVideoCrypto(streams[0]); err != nil {
			return receiverError(400, err)
		}
	}
	if kind == receiverSetupAudio && c.media.playback != nil {
		if err := c.configureAudioPlayback(streams[0]); err != nil {
			return receiverError(500, err)
		}
	}
	endpoints := c.media.Endpoints()
	response := receiverSetupResponse(c.server.profile, endpoints)
	if kind == receiverSetupControl {
		if combined, _ := setup["combinedGetInfoWithControlSetup"].(bool); combined && !c.server.cfg.OmitCombinedInfo {
			response["info"] = c.server.info(true)
		}
	}
	setupTimingProtocol, _ := setup["timingProtocol"].(string)
	if setupTimingProtocol == timingProtocolPTP && c.server.profile.providePTPClockIdentity {
		response["timingPeerInfo"] = map[string]any{
			"ClockID":                           int64(0x4454424c54414b45),
			"ID":                                c.server.identifier,
			"DeviceType":                        int64(1),
			"Addresses":                         []any{controlLocalIP(c.conn)},
			"SupportsClockPortMatchingOverride": true,
		}
	}
	if c.server.profile.timingProtocol == timingProtocolNTP && c.server.profile.ntpInitiator == receiverNTPSender {
		response["timingPort"] = int64(endpoints.TimingPort)
	}

	if len(streams) == 0 {
		result := c.setupPlistResponse(response)
		if result.status == 200 {
			c.sessionState = nextState
		}
		return result
	}
	streamResponses := make([]any, 0, len(streams))
	for _, stream := range streams {
		switch plistInt(stream["type"]) {
		case 96:
			audio := map[string]any{
				"type":                     int64(96),
				"arrivalToRenderLatencyMs": int64(0),
			}
			if c.server.profile.audioResponseConnections {
				audio["streamConnections"] = map[string]any{
					"streamConnectionTypeRTP":  map[string]any{"streamConnectionKeyPort": int64(endpoints.AudioRTPPort)},
					"streamConnectionTypeRTCP": map[string]any{"streamConnectionKeyPort": int64(endpoints.AudioRTCPPort)},
				}
			} else {
				audio["dataPort"] = int64(endpoints.AudioRTPPort)
				audio["controlPort"] = int64(endpoints.AudioRTCPPort)
			}
			streamResponses = append(streamResponses, audio)
		case 110:
			streamResponses = append(streamResponses, map[string]any{
				"type": int64(110), "dataPort": int64(endpoints.VideoPort),
			})
		default:
			return receiverError(400, fmt.Errorf("unsupported SETUP stream type %d", plistInt(stream["type"])))
		}
	}
	response["streams"] = streamResponses
	result := c.setupPlistResponse(response)
	if result.status == 200 {
		c.sessionState = nextState
		if c.recorded && (kind == receiverSetupVideo || c.server.cfg.RealtimeAudio && kind == receiverSetupAudio) {
			c.sessionState = receiverSessionReady
		}
	}
	return result
}

func receiverSetupResponse(profile receiverProfileSpec, endpoints receiverMediaEndpoints) map[string]any {
	response := map[string]any{"skipRecord": false}
	if !profile.omitEventPort {
		response["eventPort"] = int64(endpoints.EventPort)
	}
	return response
}

func (c *receiverConnection) validateSetup(setup map[string]any, streams []map[string]any, kind receiverSetupKind) error {
	profile := c.server.profile
	synthetic := len(setup) == 0
	if len(streams) == 1 && len(streams[0]) == 1 {
		_, synthetic = streams[0]["type"]
	}
	_, hasSession := setup["isScreenMirroringSession"]
	if !hasSession {
		_, hasSession = setup["timingProtocol"]
	}

	if profile.setupOrder == receiverSetupSessionFirst {
		if kind == receiverSetupControl && !hasSession && !synthetic {
			return fmt.Errorf("control SETUP omitted the session descriptor")
		}
		if kind != receiverSetupControl && hasSession {
			return fmt.Errorf("session-first media SETUP repeated the session descriptor")
		}
	} else if kind == receiverSetupControl {
		return fmt.Errorf("media-first receiver does not accept a control-only SETUP")
	} else if c.sessionState == receiverSessionInitial {
		if !hasSession && !synthetic {
			return fmt.Errorf("media-first SETUP omitted the session descriptor")
		}
	} else if hasSession {
		return fmt.Errorf("media-first stream SETUP repeated the session descriptor")
	}

	if hasSession {
		protocol, _ := setup["timingProtocol"].(string)
		acceptFallback := c.server.cfg.AcceptNTPFallback &&
			profile.timingProtocol == timingProtocolPTP && protocol == timingProtocolNTP
		if protocol != profile.timingProtocol && !acceptFallback {
			return fmt.Errorf("timingProtocol is %q, want %q", protocol, profile.timingProtocol)
		}
		c.timingProtocol = protocol
		switch protocol {
		case timingProtocolNTP:
			if plistInt(setup["timingPort"]) <= 0 {
				return fmt.Errorf("NTP SETUP omitted timingPort")
			}
		case timingProtocolPTP:
			if _, ok := setup["timingPeerInfo"].(map[string]any); !ok {
				return fmt.Errorf("PTP SETUP omitted timingPeerInfo")
			}
			if peers, ok := setup["timingPeerList"].([]any); !ok || len(peers) == 0 {
				return fmt.Errorf("PTP SETUP omitted timingPeerList")
			}
			if c.server.cfg.realtimePTPStart != nil {
				peer := setup["timingPeerInfo"].(map[string]any)
				c.mediaClockID = plistUint64(peer["ClockID"])
				groupID, _ := setup["groupUUID"].(string)
				if c.mediaClockID == 0 || groupID == "" || setup["timingPort"] != nil {
					return errors.New("realtime PTP session omitted its clock or group identity")
				}
			}
		default:
			return fmt.Errorf("receiver has invalid timing protocol %q", profile.timingProtocol)
		}
	}

	if profile.fairPlayRootKeys && c.fairplay != nil && c.fairplay.complete() && hasSession {
		if len(plistBytes(setup["ekey"])) == 0 || len(plistBytes(setup["eiv"])) == 0 {
			return fmt.Errorf("SETUP omitted root FairPlay ekey/eiv")
		}
		if plistInt(setup["et"]) != 32 {
			return fmt.Errorf("SETUP omitted FairPlay et=32")
		}
		rawKey, err := c.fairplay.unwrapKey(plistBytes(setup["ekey"]))
		if err != nil {
			return fmt.Errorf("authenticate session FairPlay ekey: %w", err)
		}
		rootIV := plistBytes(setup["eiv"])
		if len(rootIV) != 16 {
			return fmt.Errorf("session FairPlay eiv length is %d, want 16", len(rootIV))
		}
		c.legacyFairPlayKey = rawKey
		c.legacyFairPlayIV = append(c.legacyFairPlayIV[:0], rootIV...)
		c.legacyFairPlaySet = true
	} else if profile.fairPlayRootKeys && !hasSession &&
		(setup["ekey"] != nil || setup["eiv"] != nil || setup["et"] != nil) {
		return fmt.Errorf("stream SETUP repeated session FairPlay root fields")
	}

	if kind != receiverSetupAudio || len(streams) != 1 {
		return nil
	}
	stream := streams[0]
	if synthetic {
		return nil
	}
	codec := AudioCodec(plistInt(stream["ct"]))
	ct, spf, format, _, _, _ := codec.Info()
	if (codec != AudioCodecALAC && codec != AudioCodecAACELD) ||
		plistInt(stream["spf"]) != int(spf) || plistInt(stream["audioFormat"]) != int(format) ||
		profile.supportedScreenFormats&uint64(format) == 0 {
		return fmt.Errorf("audio descriptor ct=%d spf=%d format=0x%x is invalid for advertised screen mask 0x%x (codec metadata ct=%d spf=%d format=0x%x)",
			plistInt(stream["ct"]), plistInt(stream["spf"]), plistInt(stream["audioFormat"]),
			profile.supportedScreenFormats, ct, spf, format)
	}
	_, hasConnections := stream["streamConnections"].(map[string]any)
	hasControlPort := plistInt(stream["controlPort"]) > 0
	// Count both accepted and rejected descriptor shapes. This lets the fixture
	// verify that capability-based selection is attempted first and that the
	// sender performs at most one bounded alternate-layout probe after a 400.
	if hasConnections {
		c.server.stats.audioConnections.Add(1)
	}
	if hasControlPort {
		c.server.stats.audioControlPort.Add(1)
	}
	wantConnections := profile.audioConnectionsWithHAP && c.hap != nil
	if wantConnections {
		if !hasConnections || hasControlPort {
			return fmt.Errorf("audio descriptor must use streamConnections without controlPort")
		}
	} else if !hasControlPort || hasConnections {
		return fmt.Errorf("audio descriptor must use controlPort without streamConnections")
	}
	if profile.audioSHKWithHAP && c.hap != nil && len(plistBytes(stream["shk"])) != chacha20poly1305.KeySize {
		return fmt.Errorf("encrypted audio descriptor omitted 32-byte shk")
	}
	if c.server.cfg.RealtimeAudio {
		if media, _ := stream["isMedia"].(bool); !media || !c.recorded {
			return fmt.Errorf("realtime media audio requires isMedia and prior RECORD")
		}
		return nil
	}
	if got := plistInt(stream["redundantAudio"]); got != audioRedundancyCount {
		return fmt.Errorf("screen audio redundantAudio is %d, want %d", got, audioRedundancyCount)
	}
	return nil
}

func plistBytes(value any) []byte {
	switch value := value.(type) {
	case []byte:
		return value
	case plistData:
		return []byte(value)
	default:
		return nil
	}
}

func receiverSetupKindForStreams(streams []map[string]any) (receiverSetupKind, error) {
	if len(streams) == 0 {
		return receiverSetupControl, nil
	}
	if len(streams) != 1 {
		return 0, fmt.Errorf("SETUP must contain exactly one media stream")
	}
	switch streamType := plistInt(streams[0]["type"]); streamType {
	case 96:
		return receiverSetupAudio, nil
	case 110:
		return receiverSetupVideo, nil
	default:
		return 0, fmt.Errorf("unsupported SETUP stream type %d", streamType)
	}
}

func (c *receiverConnection) nextSetupState(kind receiverSetupKind) (receiverSessionState, error) {
	if c.server.profile.setupOrder == receiverSetupSessionFirst {
		switch {
		case c.sessionState == receiverSessionInitial && kind == receiverSetupControl:
			return receiverSessionControlPrepared, nil
		case c.sessionState == receiverSessionControlPrepared && kind == receiverSetupAudio:
			return receiverSessionAudioPrepared, nil
		case c.sessionState == receiverSessionAudioPrepared && kind == receiverSetupVideo:
			return receiverSessionVideoPrepared, nil
		}
	} else {
		switch {
		case c.sessionState == receiverSessionInitial && kind == receiverSetupAudio:
			return receiverSessionAudioPrepared, nil
		case c.sessionState == receiverSessionAudioPrepared && kind == receiverSetupVideo:
			return receiverSessionVideoPrepared, nil
		}
	}
	return 0, fmt.Errorf("SETUP is not valid in receiver session state %d", c.sessionState)
}

func (c *receiverConnection) handleRecord() receiverResponse {
	switch c.sessionState {
	case receiverSessionVideoPrepared:
		c.sessionState = receiverSessionReady
	case receiverSessionControlPrepared, receiverSessionAudioPrepared:
		c.server.stats.earlyRecordRequests.Add(1)
		if !c.server.cfg.AcceptEarlyRecord {
			return c.invalidSessionState("RECORD")
		}
	default:
		return c.invalidSessionState("RECORD")
	}
	c.recorded = true
	return receiverResponse{status: 200, headers: map[string]string{"Audio-Latency": "22050"}}
}

func (c *receiverConnection) invalidSessionState(operation string) receiverResponse {
	return receiverError(455, fmt.Errorf("%s is not valid in receiver session state %d", operation, c.sessionState))
}

func receiverSetupStreams(setup map[string]any) ([]map[string]any, error) {
	raw, ok := setup["streams"]
	if !ok {
		return nil, nil
	}
	values, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("SETUP streams is not an array")
	}
	streams := make([]map[string]any, 0, len(values))
	for _, value := range values {
		stream, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("SETUP stream is not a dictionary")
		}
		streams = append(streams, stream)
	}
	return streams, nil
}

func (c *receiverConnection) setupPlistResponse(value map[string]any) receiverResponse {
	body, err := plist.Marshal(value, plist.BinaryFormat)
	if err != nil {
		return receiverError(500, err)
	}
	return receiverResponse{
		status: 200, contentType: "application/x-apple-binary-plist", body: body,
		headers: c.server.profileClockHeaders(),
	}
}

func (c *receiverConnection) ensureMedia() error {
	if c.media != nil {
		return nil
	}
	keys, _ := c.pairing.sessionKeys()
	var playback *receiverPlaybackConfig
	if c.server.cfg.DecodeMedia {
		now := bootRelativeNow
		if c.timingProtocol == timingProtocolPTP {
			now = func() time.Duration { return time.Since(c.server.startedAt) }
		}
		playback = &receiverPlaybackConfig{NetworkNow: now, Timing: c.timingProtocol, Timeline: 0x4454424c54414b45,
			AudioDropEvery: c.server.cfg.AudioDropEvery, AudioJitter: c.server.cfg.AudioJitter,
			VideoProbe: c.server.cfg.VideoProbe, AudioProbe: c.server.cfg.AudioProbe}
		if c.timingProtocol == timingProtocolPTP && c.server.cfg.realtimePTPNow != nil {
			playback.NetworkNow = c.server.cfg.realtimePTPNow
			playback.Timeline = c.mediaClockID
		}
	}
	media, err := newReceiverMediaSession(c.server.ctx, receiverMediaConfig{
		BindIP:            controlLocalIP(c.conn),
		EventEncrypted:    c.hap != nil,
		EventSharedSecret: keys.sharedSecret,
		TimingResponder:   c.server.profile.ntpInitiator == receiverNTPSender || c.server.cfg.RAOPSenderTiming,
		MaxVideoPayload:   32 * 1024 * 1024,
		Playback:          playback,
	})
	if err != nil {
		return fmt.Errorf("start receiver media endpoints: %w", err)
	}
	c.media = media
	c.server.mediaMu.Lock()
	c.server.activeMedia[media] = struct{}{}
	c.server.mediaMu.Unlock()
	return nil
}

func (c *receiverConnection) configureVideoCrypto(stream map[string]any) error {
	mode := c.server.profile.legacyVideoKey
	if mode == receiverLegacyVideoNone {
		if c.hap != nil {
			pairKeys, verified := c.pairing.sessionKeys()
			if !verified {
				return fmt.Errorf("modern video requires pair-verify keys")
			}
			streamID := plistInt(stream["streamConnectionID"])
			if streamID <= 0 {
				return fmt.Errorf("modern video omitted streamConnectionID")
			}
			key, err := receiverDataStreamKey(pairKeys.sharedSecret, uint64(streamID))
			if err != nil {
				return err
			}
			return c.media.configureChaChaVideo(key)
		}
		if c.media.playback != nil {
			key := plistBytes(stream["shk"])
			id := plistInt(stream["streamConnectionID"])
			if len(key) != 16 || len(plistBytes(stream["shiv"])) != 16 || id <= 0 {
				return fmt.Errorf("raw video omitted its AES key, IV or stream ID")
			}
			suffix := strconv.FormatUint(uint64(id), 10)
			k := sha512.Sum512(append([]byte("AirPlayStreamKey"+suffix), key...))
			iv := sha512.Sum512(append([]byte("AirPlayStreamIV"+suffix), key...))
			return c.media.configureLegacyVideo(k[:16], iv[:16])
		}
		return nil
	}
	// Keep the independently configured receiver behavior. In particular, an
	// old receiver may accept X-Apple-PD without implementing the transformation.
	// Following the sender's request here would hide a real key mismatch.
	if c.fairplay == nil {
		return fmt.Errorf("legacy AES video requires FairPlay SAP")
	}
	if !c.legacyFairPlaySet || len(c.legacyFairPlayIV) != 16 {
		return fmt.Errorf("legacy video requires session FairPlay root material")
	}
	pairKeys, verified := c.pairing.sessionKeys()
	if !verified {
		return fmt.Errorf("legacy AES video requires pair-verify keys")
	}
	masterKey, err := receiverLegacyVideoMasterKey(mode, c.legacyFairPlayKey[:], pairKeys.sharedSecret)
	if err != nil {
		return err
	}

	if c.hap == nil {
		if _, present := stream["shk"]; present {
			return fmt.Errorf("legacy video sent its stream key over plaintext control")
		}
	} else if !bytes.Equal(plistBytes(stream["shk"]), masterKey) {
		return fmt.Errorf("legacy video shk does not match the authenticated FairPlay session key")
	}
	streamIV := plistBytes(stream["shiv"])
	if len(streamIV) != 16 || !bytes.Equal(c.legacyFairPlayIV, streamIV) {
		return fmt.Errorf("legacy video requires stream shiv matching the session FairPlay eiv")
	}
	streamConnectionID := plistInt(stream["streamConnectionID"])
	if streamConnectionID <= 0 {
		return fmt.Errorf("legacy video omitted streamConnectionID")
	}
	// Derive from the receiver's authenticated root, independently of the
	// sender's key helper and the descriptor's (untrusted) shorthand key.
	connectionID := strconv.FormatUint(uint64(streamConnectionID), 10)
	keyHash := sha512.Sum512(append([]byte("AirPlayStreamKey"+connectionID), masterKey...))
	ivHash := sha512.Sum512(append([]byte("AirPlayStreamIV"+connectionID), masterKey...))
	if err := c.media.configureLegacyVideo(keyHash[:16], ivHash[:16]); err != nil {
		return fmt.Errorf("configure legacy video decryptor: %w", err)
	}
	return nil
}

func (c *receiverConnection) configureAudioPlayback(stream map[string]any) error {
	var key, iv, chacha []byte
	if c.hap != nil && c.server.profile.audioSHKWithHAP {
		chacha = plistBytes(stream["shk"])
		if len(chacha) != 32 {
			return fmt.Errorf("modern audio omitted its 32-byte stream key")
		}
	} else if c.legacyFairPlaySet {
		keys, _ := c.pairing.sessionKeys()
		var err error
		key, err = receiverLegacyVideoMasterKey(c.server.profile.legacyVideoKey, c.legacyFairPlayKey[:], keys.sharedSecret)
		if err != nil {
			return err
		}
		iv = c.legacyFairPlayIV
	}
	port := plistInt(stream["controlPort"])
	if connections, ok := stream["streamConnections"].(map[string]any); ok {
		if control, ok := connections["streamConnectionTypeRTCP"].(map[string]any); ok {
			port = plistInt(control["streamConnectionKeyPort"])
		}
	}
	return c.media.playback.configureAudio(AudioCodec(plistInt(stream["ct"])), key, iv, chacha, c.audioResend(port))
}

func (c *receiverConnection) audioResend(port int) func(uint16, uint16) error {
	var resend func(uint16, uint16) error
	if peer, ok := c.conn.RemoteAddr().(*net.TCPAddr); ok && port > 0 {
		conn := c.media.audioRTCPConn
		addr := &net.UDPAddr{IP: peer.IP, Port: port}
		var requestSequence uint16
		resend = func(first, count uint16) error {
			requestSequence++
			packet := [8]byte{0x80, 0xd5}
			binary.BigEndian.PutUint16(packet[2:4], requestSequence)
			binary.BigEndian.PutUint16(packet[4:6], first)
			binary.BigEndian.PutUint16(packet[6:8], count)
			_, err := conn.WriteToUDP(packet[:], addr)
			return err
		}
	}
	return resend
}

func receiverDataStreamKey(secret []byte, streamID uint64) ([]byte, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("modern video requires a 32-byte pair-verify secret")
	}
	salt := []byte("DataStream-Salt" + strconv.FormatUint(streamID, 10))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha512.New, secret, salt, []byte("DataStream-Output-Encryption-Key")), key); err != nil {
		return nil, fmt.Errorf("derive receiver data-stream key: %w", err)
	}
	return key, nil
}

// receiverLegacyVideoMasterKey deliberately models both negotiated legacy-key
// modes independently of the sender's selection logic: the key authenticated
// by ekey can remain raw or be mixed with the pair-verify X25519 secret.
func receiverLegacyVideoMasterKey(mode receiverLegacyVideoKeyMode, rawKey, pairSecret []byte) ([]byte, error) {
	if len(rawKey) != 16 {
		return nil, fmt.Errorf("legacy video raw FairPlay key is %d bytes, want 16", len(rawKey))
	}
	switch mode {
	case receiverLegacyVideoRaw:
		return append([]byte(nil), rawKey...), nil
	case receiverLegacyVideoMixed:
		if len(pairSecret) == 0 {
			return nil, fmt.Errorf("mixed legacy video requires the raw pair-verify shared secret")
		}
		digest := sha512.New()
		_, _ = digest.Write(rawKey)
		_, _ = digest.Write(pairSecret)
		return digest.Sum(nil)[:16], nil
	default:
		return nil, fmt.Errorf("invalid legacy video key mode %d", mode)
	}
}

func controlLocalIP(conn net.Conn) string {
	if address, ok := conn.LocalAddr().(*net.TCPAddr); ok && address.IP != nil {
		return address.IP.String()
	}
	return "127.0.0.1"
}

func (c *receiverConnection) probeLegacyTiming(setup map[string]any) {
	c.timingProbed = true
	port := plistInt(setup["timingPort"])
	remote, ok := c.conn.RemoteAddr().(*net.TCPAddr)
	if port <= 0 || !ok {
		c.server.logf("legacy SETUP omitted a usable sender timing port")
		return
	}
	ctx, cancel := context.WithTimeout(c.server.ctx, 2*time.Second)
	defer cancel()
	if err := c.media.ProbeLegacyTiming(ctx, &net.UDPAddr{IP: remote.IP, Port: port}, 3); err != nil {
		c.server.logf("legacy timing probe failed: %v", err)
	}
}

func (c *receiverConnection) closeMedia() {
	c.timingProbed = false
	c.recorded = false
	if c.media == nil {
		return
	}
	media := c.media
	c.media = nil
	_ = media.Close()
	snapshot := media.Snapshot()
	c.server.mediaMu.Lock()
	if _, active := c.server.activeMedia[media]; active {
		delete(c.server.activeMedia, media)
		c.server.mediaTotals.add(snapshot)
	}
	c.server.mediaMu.Unlock()
}

func (s *ReceiverServer) clockHeaders() map[string]string {
	millis := time.Since(s.startedAt).Milliseconds()
	if millis < 1 {
		millis = 1
	}
	return map[string]string{
		"X-Apple-RequestReceivedTimestamp": strconv.FormatInt(millis, 10),
		"X-Apple-ProcessingTime":           "1",
	}
}

func (s *ReceiverServer) profileClockHeaders() map[string]string {
	if s.profile.timingProtocol == timingProtocolPTP && !s.profile.providePTPClockHeaders {
		return nil
	}
	return s.clockHeaders()
}

func (c *receiverConnection) writeResponse(request receiverRequest, response receiverResponse) error {
	if response.status == 0 {
		response.status = 200
	}
	var out strings.Builder
	fmt.Fprintf(&out, "RTSP/1.0 %d %s\r\n", response.status, receiverStatusText(response.status))
	if cseq := request.headers["cseq"]; cseq != "" {
		fmt.Fprintf(&out, "CSeq: %s\r\n", cseq)
	}
	out.WriteString("Server: doubletake-test-receiver/1\r\n")
	for name, value := range response.headers {
		fmt.Fprintf(&out, "%s: %s\r\n", name, value)
	}
	if response.contentType != "" && len(response.body) > 0 {
		fmt.Fprintf(&out, "Content-Type: %s\r\n", response.contentType)
	}
	fmt.Fprintf(&out, "Content-Length: %d\r\n\r\n", len(response.body))
	data := append([]byte(out.String()), response.body...)
	var writer io.Writer = c.conn
	if c.hap != nil {
		writer = c.hap
	}
	if err := writeAll(writer, data); err != nil {
		return fmt.Errorf("write receiver response: %w", err)
	}
	c.server.logf("-> %d for %s %s (body=%d encrypted=%t)", response.status, request.method, request.uri, len(response.body), c.hap != nil)
	return nil
}

func receiverStatusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 404:
		return "Not Found"
	case 415:
		return "Unsupported Media Type"
	case 453:
		return "Not Enough Bandwidth"
	case 455:
		return "Method Not Valid in This State"
	case 500:
		return "Internal Server Error"
	default:
		return "Error"
	}
}

func (c *receiverConnection) enableEncryption(keys receiverPairingSessionKeys) error {
	hap, err := newReceiverHAPStream(c.conn, keys.readKey, keys.writeKey)
	if err != nil {
		return err
	}
	c.hap = hap
	c.reader = bufio.NewReaderSize(hap, receiverHeaderLimit)
	c.server.logf("control encryption enabled for %s", c.conn.RemoteAddr())
	return nil
}

type receiverHAPStream struct {
	conn        net.Conn
	readCipher  cipher.AEAD
	writeCipher cipher.AEAD
	readNonce   uint64
	writeNonce  uint64
	readBuf     []byte
	writeMu     sync.Mutex
}

func newReceiverHAPStream(conn net.Conn, readKey, writeKey []byte) (*receiverHAPStream, error) {
	if len(readKey) != chacha20poly1305.KeySize || len(writeKey) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("invalid receiver HAP control keys")
	}
	readCipher, err := chacha20poly1305.New(readKey)
	if err != nil {
		return nil, err
	}
	writeCipher, err := chacha20poly1305.New(writeKey)
	if err != nil {
		return nil, err
	}
	return &receiverHAPStream{conn: conn, readCipher: readCipher, writeCipher: writeCipher}, nil
}

func (s *receiverHAPStream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(s.readBuf) == 0 {
		var sizeBytes [2]byte
		if _, err := io.ReadFull(s.conn, sizeBytes[:]); err != nil {
			return 0, err
		}
		size := int(binary.LittleEndian.Uint16(sizeBytes[:]))
		if size < 1 || size > 1024 {
			return 0, fmt.Errorf("invalid HAP control frame size %d", size)
		}
		sealed := make([]byte, size+s.readCipher.Overhead())
		if _, err := io.ReadFull(s.conn, sealed); err != nil {
			return 0, err
		}
		plain, err := s.readCipher.Open(nil, nonceBytes(s.readNonce), sealed, sizeBytes[:])
		if err != nil {
			return 0, fmt.Errorf("decrypt HAP control frame %d: %w", s.readNonce, err)
		}
		s.readNonce++
		s.readBuf = plain
	}
	n := copy(dst, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

func (s *receiverHAPStream) Write(plain []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	total := len(plain)
	for len(plain) > 0 {
		chunk := plain
		if len(chunk) > 1024 {
			chunk = chunk[:1024]
		}
		var sizeBytes [2]byte
		binary.LittleEndian.PutUint16(sizeBytes[:], uint16(len(chunk)))
		frame := append([]byte(nil), sizeBytes[:]...)
		frame = s.writeCipher.Seal(frame, nonceBytes(s.writeNonce), chunk, sizeBytes[:])
		if err := writeAll(s.conn, frame); err != nil {
			return total - len(plain), err
		}
		s.writeNonce++
		plain = plain[len(chunk):]
	}
	return total, nil
}

// Stats returns totals including currently active media sessions.
func (s *ReceiverServer) Stats() ReceiverStats {
	stats := ReceiverStats{
		Connections:         s.stats.connections.Load(),
		InfoRequests:        s.stats.infoRequests.Load(),
		PINStarts:           s.stats.pinStarts.Load(),
		PairSetup:           s.stats.pairSetup.Load(),
		PairVerify:          s.stats.pairVerify.Load(),
		FairPlayRequests:    s.stats.fairPlayRequests.Load(),
		DigestChallenges:    s.stats.digestChallenges.Load(),
		SetupRequests:       s.stats.setupRequests.Load(),
		RecordRequests:      s.stats.recordRequests.Load(),
		EarlyRecordRequests: s.stats.earlyRecordRequests.Load(),
		ParameterRequests:   s.stats.parameterRequests.Load(),
		FeedbackRequests:    s.stats.feedbackRequests.Load(),
		TeardownRequests:    s.stats.teardownRequests.Load(),
	}
	s.mediaMu.Lock()
	media := s.mediaTotals
	for session := range s.activeMedia {
		media.add(session.Snapshot())
	}
	s.mediaMu.Unlock()
	stats.EventConnections = media.EventConnections
	stats.VideoConnections = media.VideoConnections
	stats.VideoPackets = media.VideoPackets
	stats.VideoBytes = media.VideoBytes
	stats.VideoDecrypted = media.VideoDecrypted
	stats.VideoCryptoErrors = media.VideoCryptoErrors
	stats.VideoWidth = media.VideoWidth
	stats.VideoHeight = media.VideoHeight
	stats.AudioPackets = media.AudioPackets
	stats.AudioBytes = media.AudioBytes
	stats.TimingProbes = media.TimingProbes
	stats.TimingReplies = media.TimingReplies
	stats.Playback = media.Playback
	return stats
}
