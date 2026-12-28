package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"doubletake/internal/airplay"
	"doubletake/internal/daemon"
	"doubletake/internal/daemon/daemoncli"
	"doubletake/internal/version"
)

func parseXID(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, 0, 64) // accepts decimal or 0xhex
}

// parsePortRange parses a "min-max" string into inclusive port bounds.
// An empty string returns (0, 0, nil) meaning "let the OS pick".
func parsePortRange(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, nil
	}
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("expected MIN-MAX, got %q", s)
	}
	lo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("min: %w", err)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, fmt.Errorf("max: %w", err)
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("range %d-%d out of bounds (1-65535, min<=max)", lo, hi)
	}
	if hi-lo+1 < 3 {
		return 0, 0, fmt.Errorf("range %d-%d too small; need 3 consecutive UDP ports", lo, hi)
	}
	return lo, hi, nil
}

type videoTarget struct {
	width, height int
	refreshRate   int
}

// parseVideoTarget accepts the same compact size shape used by UxPlay's
// receiver advertisement. For a sender, the optional refresh rate selects the
// capture FPS; "max" leaves the canvas at the receiver's highest usable mode.
func parseVideoTarget(value string) (videoTarget, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return videoTarget{}, fmt.Errorf("expected max or WIDTHxHEIGHT[@REFRESH]")
	}
	parts := strings.Split(value, "@")
	if len(parts) > 2 {
		return videoTarget{}, fmt.Errorf("expected max or WIDTHxHEIGHT[@REFRESH], got %q", value)
	}
	target := videoTarget{}
	if len(parts) == 2 {
		refresh, err := strconv.Atoi(parts[1])
		if err != nil || refresh < 1 || refresh > 255 {
			return videoTarget{}, fmt.Errorf("refresh rate %q must be from 1 to 255", parts[1])
		}
		target.refreshRate = refresh
	}
	size := strings.ToLower(parts[0])
	if size == "max" {
		return target, nil
	}
	dimensions := strings.Split(size, "x")
	if len(dimensions) != 2 {
		return videoTarget{}, fmt.Errorf("expected max or WIDTHxHEIGHT[@REFRESH], got %q", value)
	}
	width, widthErr := strconv.Atoi(dimensions[0])
	height, heightErr := strconv.Atoi(dimensions[1])
	if widthErr != nil || heightErr != nil || width < 2 || height < 2 || width > 9999 || height > 9999 {
		return videoTarget{}, fmt.Errorf("width and height in %q must each be from 2 to 9999", value)
	}
	target.width, target.height = width, height
	return target, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		os.Exit(daemoncli.Run("doubletake ctl", os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "remote" {
		os.Exit(runRemote(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "tray" {
		os.Exit(runTray(os.Args[2:]))
	}
	flag.Usage = func() {
		usage := "Usage: doubletake [flags], doubletake ctl [flags] COMMAND, or doubletake remote [flags] [COMMAND]"
		if supportsTray {
			usage += "\n       doubletake tray [flags]"
		}
		fmt.Fprintln(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	if handled, err := airplay.RunAudioOutputGuard(os.Args[1:]); handled {
		if err != nil {
			log.Printf("[AUDIO] output guard: %v", err)
			os.Exit(1)
		}
		return
	}
	showVersion := flag.Bool("version", false, "Show version and exit")
	target := flag.String("target", "", "AirPlay receiver IP address or hostname")
	port := flag.Int("port", 7000, "AirPlay port")
	code := flag.String("code", "", "Pairing code shown on the receiver; prefer $DOUBLETAKE_CODE")
	credFile := flag.String("creds", airplay.DefaultCredentialsPath(), "Path to saved pairing credentials")
	credBackend := flag.String("cred-backend", "file", "Credential storage backend: file or keyring (system keyring via Secret Service)")
	forcePair := flag.Bool("pair", false, "Force new pairing even if credentials exist")
	fairPlayVersion := flag.Int("fairplay-version", airplay.FairPlayAuto, "Mirroring FairPlay SAP version: 0 (auto), 2, or 3")
	expectedDeviceID := flag.String("device-id", "", "Device ID of the receiver meant, e.g. from discovery. Its saved pairing applies even if the device at -target names itself differently, and such a device is refused")
	fps := flag.Int("fps", 30, "Frames per second")
	resolution := "max"
	flag.StringVar(&resolution, "resolution", "max", "Target video canvas: max or WIDTHxHEIGHT[@REFRESH] (highest usable receiver mode by default)")
	flag.StringVar(&resolution, "s", "max", "Alias for -resolution")
	bitrate := flag.Int("bitrate", 0, "Video bitrate in kbps (0 = automatic adaptive budget)")
	targetLatencyMs := flag.Int("target-latency-ms", 0, "Joint audio/video playout latency in milliseconds (0 = automatic, 300 ms for video files, 250 ms for daemon mirrors, 2 s for direct audio)")
	hwaccel := flag.String("hwaccel", "auto", "Encoder: auto, nvenc, vaapi, v4l2, openh264, none (x264/x265)")
	videoCodec := flag.String("video-codec", "auto", "Screen codec: auto, h264, or hevc (auto selects the highest usable receiver mode)")
	testMode := flag.Bool("test", false, "Use synthetic video instead of screen capture for debugging")
	videoSource := flag.String("video-source", "", "Share an extended desktop (virtual), or play media from a file, HTTP(S) URL, or - for stdin")
	playURL := flag.String("play-url", "", "Play an HTTP(S) URL directly on the AirPlay receiver")
	var playOptions airplay.URLPlaybackOptions
	flag.DurationVar(&playOptions.Start, "play-start", 0, "Start -play-url at this offset (e.g. 1m30s or 12.5s)")
	flag.Float64Var(&playOptions.Rate, "play-rate", 1, "Playback speed multiplier for -play-url")
	audioSource := flag.String("audio-source", string(airplay.DefaultAudioSource), "Desktop audio source: monitor (copy default output) or output (selectable doubletake output)")
	noAudio := flag.Bool("no-audio", false, "Disable audio streaming")
	noVideo := flag.Bool("no-video", false, "Stream audio only to a receiver with a supported audio endpoint")
	portRange := flag.String("port-range", "", "Local UDP port range for receiver timing/audio (e.g. \"60000-60010\"); empty = OS ephemeral. Needs at least 3 ports.")
	debug := flag.Bool("debug", false, "Enable verbose debug logging")
	daemonize := flag.Bool("daemonize", false, "Run as background daemon with Unix socket control interface")
	socketPath := flag.String("socket", daemon.DefaultSocketPath(), "Unix socket path for daemon control interface")
	x11WindowID := flag.String("x11-window-id", "", "X11 window id to capture, decimal or 0xhex")
	x11WindowName := flag.String("x11-window-name", "", "X11 window name to capture; prefer -x11-window-id")
	noCursor := flag.Bool("no-cursor", false, "Don't show the mouse cursor in the captured video")
	flag.Parse()
	if *showVersion {
		fmt.Printf("doubletake %s\n", version.String())
		return
	}
	if *noVideo && *noAudio {
		log.Fatal("-no-video and -no-audio cannot be used together")
	}
	virtualDisplay := *videoSource == airplay.VirtualVideoSource
	switch *fairPlayVersion {
	case airplay.FairPlayAuto, airplay.FairPlayV2, airplay.FairPlayV3:
	default:
		log.Fatal("invalid -fairplay-version: use 0, 2, or 3")
	}
	if err := playOptions.Validate(); err != nil {
		log.Fatal(err)
	}
	if *playURL == "" && (playOptions.Start != 0 || playOptions.Rate != 1) {
		log.Fatal("-play-start and -play-rate require -play-url")
	}
	if *playURL != "" {
		if _, err := airplay.ParsePlaybackURL(*playURL); err != nil {
			log.Fatal(err)
		}
		if *daemonize || *videoSource != "" || *testMode || *noAudio || *noVideo ||
			*x11WindowID != "" || *x11WindowName != "" {
			log.Fatal("-play-url requires a direct playback session and cannot be combined with capture options")
		}
	}
	if virtualDisplay {
		if *testMode || *noVideo || *x11WindowID != "" || *x11WindowName != "" {
			log.Fatal("-video-source virtual requires desktop video capture")
		}
		if err := airplay.ValidateVirtualDisplay(); err != nil {
			log.Fatal(err)
		}
		*videoSource = "" // A virtual desktop uses the live audio and video paths.
	} else if *videoSource != "" {
		if !airplay.HasInProcessGStreamer() {
			log.Fatal(airplay.ErrMediaPlaybackRequiresGStreamer)
		}
		if *daemonize {
			log.Fatal("use doubletake ctl play SOURCE [target] with daemon mode")
		}
		if *testMode || *x11WindowID != "" || *x11WindowName != "" {
			log.Fatal("-video-source cannot be combined with -test or an X11 window selector")
		}
		if *videoSource == "-" {
			if *target == "" {
				log.Fatal("-video-source - requires -target because stdin carries the media")
			}
		} else {
			path, err := airplay.ResolveMediaSource(*videoSource)
			if err != nil {
				log.Fatal(err)
			}
			*videoSource = path
		}
	}
	if err := airplay.ValidateHWAccel(*hwaccel); err != nil {
		log.Fatalf("invalid -hwaccel: %v", err)
	}
	if err := airplay.ValidateVideoCodec(*videoCodec); err != nil {
		log.Fatalf("invalid -video-codec: %v", err)
	}
	if err := airplay.ValidateAudioSource(*audioSource); err != nil {
		log.Fatalf("invalid -audio-source: %v", err)
	}
	targetVideo, err := parseVideoTarget(resolution)
	if err != nil {
		log.Fatalf("invalid -resolution: %v", err)
	}
	if targetVideo.refreshRate > 0 {
		*fps = targetVideo.refreshRate
	}
	if *fps <= 0 {
		log.Fatalf("invalid -fps: must be positive")
	}
	portMin, portMax, err := parsePortRange(*portRange)
	if err != nil {
		log.Fatalf("invalid -port-range: %v", err)
	}
	// The environment wins over the flag: it keeps the code out of shell history
	// and out of `ps`, where a command line is readable by other users.
	credential := *code
	if env := os.Getenv("DOUBLETAKE_CODE"); env != "" {
		credential = env
	}
	requirePromptInput := func() {
		if *videoSource == "-" {
			log.Fatal("stdin carries video; pair with the receiver first or supply DOUBLETAKE_CODE")
		}
	}
	readPairingCredential := func(prompt string) string {
		requirePromptInput()
		return readCredential(promptInput, prompt)
	}

	airplay.SetTargetLatency(time.Duration(*targetLatencyMs) * time.Millisecond)

	airplay.SetDebugMode(*debug)

	if *daemonize {
		runDaemon(daemon.Config{
			SocketPath:     *socketPath,
			CredFile:       *credFile,
			CredBackend:    *credBackend,
			FPS:            *fps,
			TargetWidth:    targetVideo.width,
			TargetHeight:   targetVideo.height,
			Bitrate:        *bitrate,
			PortMin:        portMin,
			PortMax:        portMax,
			HWAccel:        *hwaccel,
			VideoCodec:     airplay.VideoCodec(*videoCodec),
			FPVersion:      *fairPlayVersion,
			Debug:          *debug,
			TestMode:       *testMode,
			NoAudio:        *noAudio,
			NoVideo:        *noVideo,
			AudioSource:    airplay.AudioSource(*audioSource),
			ShowCursor:     !*noCursor,
			VirtualDisplay: virtualDisplay,
			Code:           credential,
		})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	xid, err := parseXID(*x11WindowID)
	if err != nil {
		log.Fatalf("invalid -x11-window-id: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("shutting down...")
		cancel()
		// Give goroutines a moment to clean up, then force exit
		go func() {
			time.Sleep(3 * time.Second)
			log.Println("forced exit (timeout)")
			os.Exit(1)
		}()
		// Also force exit on second signal
		<-sigCh
		log.Println("forced exit")
		os.Exit(1)
	}()

	var addr string
	var advertisement *airplay.AirPlayDevice
	if *target != "" {
		addr = *target
		if *noVideo && *videoSource == "" {
			var requestedPort int
			flag.Visit(func(f *flag.Flag) {
				if f.Name == "port" {
					requestedPort = *port
				}
			})
			advertisement, err = discoverAudioTarget(ctx, addr, requestedPort)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Fatal(err)
			}
		}
	} else {
		device, err := selectDevice(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			log.Fatalf("discovery failed: %v", err)
		}
		addr = device.IP
		*port = device.Port
		advertisement = device
	}

	runAudioOnly := func(device airplay.AirPlayDevice) {
		if virtualDisplay {
			log.Fatal("-video-source virtual requires a video receiver")
		}
		if device.AudioOnlyPort() == 0 {
			log.Fatalf("%s does not advertise a supported audio-only endpoint", device.Name)
		}
		if *noAudio || *forcePair {
			log.Fatal("direct audio requires audio enabled and does not support forced pairing")
		}
		host := device.IP
		if !device.SupportsAirPlay2Audio() {
			host = device.RAOP.IP
		}
		fmt.Printf("selected: %s (%s)\n", device.Name, net.JoinHostPort(host, strconv.Itoa(device.AudioOnlyPort())))
		store, err := newCredentialStore(*credBackend, *credFile)
		if err != nil {
			log.Fatalf("failed to load credentials: %v", err)
		}
		config := airplay.AudioOnlyConfig{Password: credential, PortMin: portMin, PortMax: portMax, Buffered: *videoSource != ""}
		if err := streamAudioOnly(ctx, device, config, *videoSource, *testMode, airplay.AudioSource(*audioSource), store, *expectedDeviceID); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	}
	if *playURL != "" && advertisement != nil && advertisement.RAOPOnly {
		log.Fatal("the selected receiver only advertises classic RAOP audio")
	}
	if advertisement != nil && (*noVideo || (*playURL == "" && advertisement.UsesAudioOnly())) {
		runAudioOnly(*advertisement)
		return
	}

	if advertisement != nil {
		fmt.Printf("selected: %s (%s)\n", advertisement.Name, net.JoinHostPort(advertisement.IP, strconv.Itoa(advertisement.Port)))
	}
	newClient := func() *airplay.AirPlayClient {
		var next *airplay.AirPlayClient
		if advertisement != nil {
			device := *advertisement
			device.IP = addr
			device.Port = *port
			next = airplay.NewAirPlayClientForDevice(device)
		} else {
			next = airplay.NewAirPlayClient(addr, *port)
		}
		next.SetFairPlayVersion(*fairPlayVersion)
		return next
	}
	client := newClient()
	client.SetPassword(credential)
	if err := client.Connect(ctx); err != nil {
		log.Fatalf("connect failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	info, err := client.GetInfo()
	if err != nil {
		log.Fatalf("get info failed: %v", err)
	}
	if *playURL != "" && !info.SupportsURLPlayback() {
		log.Fatalf("%s does not advertise AirPlay URL playback", info.Name)
	}
	if device, audioOnly := client.AudioOnlyEndpoint(); (audioOnly || *noVideo) && *playURL == "" {
		if advertisement != nil && advertisement.DeviceID != "" {
			device.DeviceID = advertisement.DeviceID
		}
		_ = client.Close()
		runAudioOnly(device)
		return
	}
	if info.InitialVolumeKnown {
		log.Printf("connected to: %s (model: %s, initialVolume: %.1f dB, volumeControlType: %d)", info.Name, info.Model, info.InitialVolume, info.VolumeControlType)
	} else {
		log.Printf("connected to: %s (model: %s, initialVolume: unavailable, volumeControlType: %d)", info.Name, info.Model, info.VolumeControlType)
	}
	if credential == "" && info.RequiresPassword() {
		credential = readPairingCredential("Enter the receiver's configured password: ")
		if credential == "" {
			log.Fatal("password cannot be empty")
		}
		client.SetPassword(credential)
	}

	// Pairing flow:
	// 1. If --pair is forced, do full pair-setup and save credentials.
	// 2. If saved credentials exist, load them and do pair-verify only.
	// 3. Pair directly when a legacy receiver requires its configured password,
	//    or when the receiver advertises one-time PIN pairing.
	// 4. Otherwise, try transient pairing and use a fresh connection for fallback.
	//
	// -code alone does not force pairing. A receiver with "Require Password"
	// needs the code on every session, so treating its presence as "pair again"
	// would re-pair on every run and throw away working credentials. When a
	// pairing PIN is what is actually wanted, -pair asks for one.
	needFullPair := *forcePair

	credStore, err := newCredentialStore(*credBackend, *credFile)
	if err != nil {
		log.Fatalf("failed to load credentials: %v", err)
	}

	// Looked up even for -pair: a receiver this machine has paired with is
	// paired with again only with a code, never transiently.
	// The receiver meant: as given, or as discovery advertised it when it was
	// picked. Without either, the device at -target is taken at its word.
	expectedID := *expectedDeviceID
	if expectedID == "" && advertisement != nil {
		expectedID = advertisement.DeviceID
	}
	if expectedID == "" {
		log.Printf("warning: no -device-id; a device at %s naming itself as a new receiver would be paired with from scratch", addr)
	}
	savedCreds, err := credStore.LookupReceiver(expectedID, info.DeviceID)
	if err != nil {
		log.Fatalf("%v; refusing to cast", err)
	}
	pairedWithCode := savedCreds.HasPairingCredentials() && !savedCreds.UsesRawPairing()

	reconnect := func() {
		_ = client.Close()
		client = newClient()
		client.SetPassword(credential)
		if err := client.Connect(ctx); err != nil {
			log.Fatalf("reconnect failed: %v", err)
		}
		var err error
		previousID := info.DeviceID
		info, err = client.GetInfo()
		if err != nil {
			log.Fatalf("get info after reconnect failed: %v", err)
		}
		// Whatever is paired with next is saved under this ID, so the device
		// may not change it between connections.
		if !strings.EqualFold(info.DeviceID, previousID) {
			log.Fatalf("the receiver named itself %q, then %q after reconnecting; refusing to cast",
				previousID, info.DeviceID)
		}
	}

	var pairWithCredential func(value string, expectPIN bool)
	savePairingCredentials := func() {
		// Only a pairing that proved the receiver's identity is worth saving:
		// without that identity a later pair-verify has nothing to check the
		// receiver against.
		receiver := client.ReceiverIdentity()
		if client.PairKeys == nil || receiver == nil {
			return
		}
		if err := credStore.SavePairing(info.DeviceID, client.PairingID,
			client.PairKeys.Ed25519Public, client.PairKeys.Ed25519Private,
			client.PairingProtocol(), receiver); err != nil {
			log.Printf("warning: failed to save credentials: %v", err)
		} else {
			log.Printf("credentials saved (%s)", *credBackend)
		}
	}
	pairFresh := func() {
		if passwordRequiresPairing(info) {
			pairWithCredential("", false)
		} else if info.RequiredPairingCredential() == airplay.PairingCredentialPIN {
			pairWithCredential("", true)
		} else if err := client.Pair(ctx, ""); err != nil {
			if info.RequiresPassword() {
				log.Fatalf("transient pairing failed for password-protected receiver: %v", err)
			}
			log.Printf("transient pairing failed: %v, requesting pairing credentials", err)
			reconnect()
			pairWithCredential("", false)
		}
	}
	pairWithCredential = func(value string, expectPIN bool) {
		if value == "" {
			if credential == "" {
				requirePromptInput()
			}
			value = credentialOrPrompt(credential, client, expectPIN)
		}
		// AirPlay uses the same user-entered value for pair-setup and, on
		// password-protected receivers, the later HTTP Digest challenge.
		// Keep it for reconnects as well as the current connection.
		credential = value
		if err := client.Pair(ctx, value); err != nil {
			log.Fatalf("pairing failed: %v", err)
		}
		savePairingCredentials()
	}
	// pairAgainWithCode pairs again with a receiver this machine has paired
	// with before. It goes through PairWithCode, which never falls back to
	// transient pairing whatever /info claims: only the real receiver can show
	// its PIN on its own screen.
	pairAgainWithCode := func() {
		var code string
		if passwordRequiresPairing(info) {
			// A legacy receiver's configured pairing password.
			code = credential
			if code == "" {
				code = readPairingCredential("Enter the receiver's pairing password: ")
			}
			credential = code
			client.SetPassword(code)
		} else {
			// A PIN is shown afresh each time, so a preset -code cannot be it:
			// show one and ask for it.
			requirePromptInput()
			code = credentialOrPrompt("", client, true)
		}
		if err := client.PairWithCode(ctx, code); err != nil {
			log.Fatalf("pairing failed: %v", err)
		}
		savePairingCredentials()
	}
	if needFullPair && pairedWithCode {
		pairAgainWithCode()
	} else if needFullPair {
		if forcePairUsesTransient(info) {
			// A modern receiver's fixed playback password belongs only to HTTP
			// Digest. Passing it to full SRP pair-setup is rejected as a bad PIN,
			// even when -pair was requested. Keep the one entered value for Digest
			// and establish this session with transient HAP pairing.
			if err := client.Pair(ctx, ""); err != nil {
				log.Fatalf("transient pairing failed for password-protected receiver: %v", err)
			}
		} else {
			// Full pair-setup with a supplied PIN/password, or request an onscreen PIN.
			pairWithCredential(credential, !info.RequiresPassword())
		}
	} else if savedCreds.HasPairingCredentials() {
		// Once this machine has paired with a receiver, nothing falls back to
		// transient pairing for it; airplay.AfterSavedPairing says why.
		log.Printf("using saved credentials (%s)", *credBackend)
		var verifyErr error
		step := airplay.AfterSavedPairing(savedCreds, func() error {
			verifyErr = restoreSavedPairing(client, savedCreds)
			if verifyErr == nil {
				verifyErr = client.PairVerify(ctx)
			}
			return verifyErr
		})
		if step == airplay.SavedPairingRefuse {
			if errors.Is(verifyErr, airplay.ErrReceiverNotAuthenticated) {
				log.Fatalf("%v; refusing to cast. The device answering as %q is not the receiver "+
					"this machine paired with, or will not prove it. If you reset or replaced that "+
					"receiver, run again with -pair and enter the code it shows; a receiver that "+
					"shows no code is not the one you paired with.", verifyErr, info.Name)
			}
			log.Fatalf("pair-verify with saved creds failed: %v; refusing to replace the saved "+
				"pairing with an unauthenticated one. If you reset or replaced that receiver, "+
				"remove its entry from %s and connect again.", verifyErr, *credFile)
		}
		if step != airplay.SavedPairingVerified {
			if verifyErr != nil {
				log.Printf("pair-verify with saved creds failed: %v", verifyErr)
				reconnect()
			} else {
				log.Printf("saved credentials predate receiver authentication; pairing again")
			}
			if step == airplay.SavedPairingPairAsNew {
				pairFresh()
			} else {
				pairAgainWithCode()
			}
		}
	} else {
		pairFresh()
	}
	log.Println("pairing complete")
	if *playURL != "" {
		if err := playReceiverURL(ctx, client, *playURL, portMin, portMax, playOptions); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
		return
	}

	// FairPlay setup — establishes fp-setup state and ekey/eiv used for the
	// final encrypted mirror stream. Pair-verify and FairPlay are both needed
	// for compatibility with the normal modern flow.
	if client.FpEkey == nil {
		if err := client.FairPlaySetup(ctx); err != nil {
			if *fairPlayVersion != airplay.FairPlayAuto || !errors.Is(err, airplay.ErrFairPlayUnsupported) {
				log.Fatalf("FairPlay setup failed: %v", err)
			}
			log.Printf("FairPlay SAP unsupported (%v); continuing with pair-verify DataStream setup", err)
		} else {
			log.Println("FairPlay setup complete")
		}
	}

	streamCfg := airplay.StreamConfig{
		FPS:          *fps,
		TargetWidth:  targetVideo.width,
		TargetHeight: targetVideo.height,
		Bitrate:      *bitrate,
		VideoCodec:   airplay.VideoCodec(*videoCodec),
		NoAudio:      *noAudio,
		PortMin:      portMin,
		PortMax:      portMax,
	}
	if *videoSource != "" {
		streamCfg.PlayoutLatency = airplay.MediaPlayoutLatency()
	}
	// Complete the potentially interactive Wayland portal request before SETUP,
	// but delay encoder startup until control SETUP returns session-time display
	// information. Some current receivers omit displays before that session
	// exists; committing the pipeline earlier silently selects the 720p fallback.
	captureCfg := airplay.CaptureConfig{
		FPS:            *fps,
		Bitrate:        *bitrate,
		HWAccel:        *hwaccel,
		VideoCodec:     airplay.VideoCodec(*videoCodec),
		MediaSource:    *videoSource,
		X11WindowID:    xid,
		X11WindowName:  *x11WindowName,
		VirtualDisplay: virtualDisplay,
		ShowCursor:     !*noCursor,
	}
	if *testMode {
		if *noAudio {
			log.Println("using synthetic video for debugging")
		} else {
			log.Println("using synthetic video and audio test tone for debugging")
		}
	}
	prepareCapture := func(cfg airplay.CaptureConfig) (*airplay.CapturePreparation, error) {
		if cfg.MediaSource != "" {
			return airplay.PrepareCapture(ctx, cfg)
		}
		if *testMode {
			return airplay.PrepareTestCapture(ctx, cfg)
		}
		restoreToken := ""
		if creds := credStore.Lookup(info.DeviceID); creds != nil {
			restoreToken = creds.RestoreToken
		}
		cfg.RestoreToken = restoreToken
		cfg.SaveRestoreToken = func(token string) error {
			return credStore.SaveRestoreToken(info.DeviceID, token)
		}
		return airplay.PrepareCapture(ctx, cfg)
	}
	capturePreparation, err := prepareCapture(captureCfg)
	if err != nil {
		log.Fatalf("prepare video capture: %v", err)
	}
	streamCfg.AutomaticHEVCAvailable = capturePreparation.AutomaticHEVCAvailable()
	streamCfg.MeasuredVideoLatency = capturePreparation.MeasuredVideoLatency()

	var capture *airplay.ScreenCapture
	var broadcast *airplay.BroadcastCapture
	var broadcastDone chan error
	startedWidth, startedHeight := -1, -1
	startedCodec := airplay.VideoCodec("")
	var liveVideoLead time.Duration
	prepareH264Fallback := func(cause error) error {
		fallbackCfg := captureCfg
		fallbackCfg.VideoCodec = airplay.VideoCodecH264
		replacement, fallbackErr := prepareCapture(fallbackCfg)
		if fallbackErr != nil {
			return fmt.Errorf("%v; prepare H.264 fallback: %w", cause, fallbackErr)
		}
		capturePreparation.Close()
		capturePreparation = replacement
		liveVideoLead = 0
		return fmt.Errorf("%w: %v", airplay.ErrAutomaticVideoCodecUnavailable, cause)
	}
	prepareVideo := func(width, height int, codec airplay.VideoCodec) (airplay.VideoPreparationResult, error) {
		if *videoSource != "" {
			startedWidth, startedHeight, startedCodec = width, height, codec
			return airplay.VideoPreparationResult{}, nil
		}
		if capture != nil {
			if codec == startedCodec {
				if width != startedWidth || height != startedHeight {
					log.Printf("receiver updated the %s canvas to %dx%d after capture started; keeping %dx%d for this session", codec, width, height, startedWidth, startedHeight)
				}
				return airplay.VideoPreparationResult{MinimumVideoLead: liveVideoLead}, nil
			}
			return airplay.VideoPreparationResult{}, fmt.Errorf("receiver changed video from %s %dx%d to %s %dx%d during setup", startedCodec, startedWidth, startedHeight, codec, width, height)
		}
		startedCapture, startErr := capturePreparation.StartWithCodec(width, height, codec)
		if startErr != nil {
			if captureCfg.VideoCodec == airplay.VideoCodecAuto && codec == airplay.VideoCodecHEVC {
				return airplay.VideoPreparationResult{}, prepareH264Fallback(startErr)
			}
			return airplay.VideoPreparationResult{}, startErr
		}
		if codec == airplay.VideoCodecHEVC && !airplay.HasExplicitTargetLatency() {
			liveVideoLead, startErr = airplay.MeasureVideoCaptureLatency(ctx, startedCapture, *fps)
			if startErr != nil {
				startedCapture.Stop()
				measurementErr := fmt.Errorf("measure production HEVC timing: %w", startErr)
				if captureCfg.VideoCodec == airplay.VideoCodecAuto {
					return airplay.VideoPreparationResult{}, prepareH264Fallback(measurementErr)
				}
				return airplay.VideoPreparationResult{}, measurementErr
			}
			log.Printf("[CAPTURE] production HEVC timing requires at least %v video lead", liveVideoLead)
		}
		activeBroadcast := airplay.NewBroadcastCaptureWithFrameRate(startedCapture, *fps)
		done := make(chan error, 1)
		capture = startedCapture
		broadcast = activeBroadcast
		broadcastDone = done
		startedWidth, startedHeight = width, height
		startedCodec = codec
		go func(active *airplay.BroadcastCapture, result chan<- error) {
			result <- active.Run()
		}(activeBroadcast, done)
		log.Printf("screen capture started at %dx%d using %s", width, height, codec)
		return airplay.VideoPreparationResult{MinimumVideoLead: liveVideoLead}, nil
	}
	defer func() {
		capturePreparation.Close()
		if capture != nil {
			capture.Stop()
			if broadcastDone != nil {
				<-broadcastDone
			}
		}
	}()

	session, err := client.SetupMirrorWithCalibratedVideoPreparation(ctx, streamCfg, prepareVideo)
	if errors.Is(err, airplay.ErrCredentialsRequired) {
		// Some legacy receivers do not advertise their configured password in
		// /info. They reveal it only by challenging the first media SETUP. Keep
		// the completed pairing/FairPlay state and running capture, configure the
		// cached Digest challenge, and retry this setup exactly once.
		credential = readPairingCredential("Enter the code shown on the receiver, or its configured password: ")
		if credential == "" {
			log.Fatal("receiver code/password cannot be empty")
		}
		client.SetPassword(credential)
		if startedCodec != "" {
			// A late Digest challenge may expose richer authenticated display
			// metadata on the retry. The running encoder is single-use, so pin
			// the already safe concrete codec for the remainder of this session.
			streamCfg.VideoCodec = startedCodec
		}
		session, err = client.SetupMirrorWithCalibratedVideoPreparation(ctx, streamCfg, prepareVideo)
	}
	if err != nil {
		log.Fatalf("mirror setup failed: %v", err)
	}
	if *videoSource != "" {
		defer session.Close()
		capture, err = session.StartMediaCapture(capturePreparation, startedWidth, startedHeight, startedCodec)
		if err == nil {
			err = session.StreamMedia(ctx, capture)
		}
		if err != nil && ctx.Err() == nil {
			// log.Fatal skips defers.
			capture.Stop()
			_ = session.Close()
			log.Fatalf("play video: %v", err)
		}
		return
	}
	if capture == nil || broadcast == nil {
		log.Fatal("mirror setup completed without preparing video capture")
	}
	defer session.Close()
	log.Printf("mirror session ready (data port: %d)", session.DataPort)

	go func() {
		<-ctx.Done()
		capture.Stop()
		session.Close()
	}()

	// Start audio capture and streaming unless disabled.
	if !*noAudio && session.HasAudio() {
		audioCapture, err := airplay.StartAudioCaptureWithSource(ctx, *testMode, session.AudioCodec(), airplay.AudioSource(*audioSource))
		if err != nil {
			log.Printf("warning: audio capture failed: %v (continuing without audio)", err)
		} else {
			defer audioCapture.Stop()
			go func() {
				defer audioCapture.Stop()
				if err := session.StreamAudio(ctx, audioCapture, session.AudioStream()); err != nil && ctx.Err() == nil {
					log.Printf("audio streaming error: %v", err)
				}
			}()
			log.Println("audio capture started")
		}
	} else if !*noAudio {
		log.Println("audio disabled (receiver did not provide audio ports)")
	}

	// Keep the capture pipeline draining until the receiver is ready to consume
	// video. Holding its first access unit during setup can exhaust the portal
	// buffer pool. StreamFrames waits for the next parameter sets and keyframe.
	videoSink, err := broadcast.AddBackpressuredSink()
	if err != nil {
		log.Fatalf("attach video stream: %v", err)
	}
	defer videoSink.Close()
	if err := session.StreamFrames(ctx, videoSink.AsCapture(), 0*time.Second); err != nil && ctx.Err() == nil {
		log.Printf("streaming error: %v", err)
		return
	}
	log.Println("stream ended")
}

// discoverAudioTarget looks up the advertised audio port and formats even
// when the user supplies a direct address instead of opening the picker.
func discoverAudioTarget(ctx context.Context, target string, port int) (*airplay.AirPlayDevice, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hosts, err := net.DefaultResolver.LookupHost(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("resolve audio target: %w", err)
	}
	devices, err := airplay.DiscoverAirPlayDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, device := range devices {
		audioPort := device.AudioOnlyPort()
		if audioPort == 0 || port != 0 && port != audioPort {
			continue
		}
		for _, host := range hosts {
			if sameTargetIP(host, device.IP) || device.RAOP != nil && sameTargetIP(host, device.RAOP.IP) {
				return &device, nil
			}
		}
	}
	return nil, fmt.Errorf("no supported audio-only endpoint discovered for %s", target)
}

func streamAudioOnly(ctx context.Context, device airplay.AirPlayDevice, config airplay.AudioOnlyConfig, source string, testMode bool, route airplay.AudioSource, store *airplay.CredentialStore, expectedID string) error {
	session, err := airplay.OpenAudioOnly(ctx, device, config, store, expectedID)
	if errors.Is(err, airplay.ErrCredentialsRequired) && config.Password == "" && ctx.Err() == nil {
		if source == "-" {
			return fmt.Errorf("set DOUBLETAKE_CODE before streaming media from stdin: %w", err)
		}
		config.Password = readCredential(promptInput, "Enter the receiver's configured password: ")
		if config.Password == "" {
			return errors.New("password cannot be empty")
		}
		session, err = airplay.OpenAudioOnly(ctx, device, config, store, expectedID)
	}
	if err != nil {
		return err
	}
	defer session.Close()
	if config.Buffered {
		log.Printf("streaming buffered audio to %s (%s)", device.Name, device.IP)
		if source == "-" {
			return session.StreamBufferedSource(ctx, source)
		}
		return withTerminalPlaybackControls(ctx, false, func(ctx context.Context, controls <-chan airplay.PlaybackControl) error {
			return session.StreamBufferedSourceWithControls(ctx, source, controls)
		})
	}
	var shared airplay.SharedAudioCapture
	capture, err := shared.Acquire(ctx, testMode, session.AudioCodec(), route)
	if err != nil {
		return fmt.Errorf("audio-only capture: %w", err)
	}
	defer capture.Stop()
	log.Printf("streaming audio to %s (%s)", device.Name, device.IP)
	return session.Stream(ctx, capture)
}

// credentialOrPrompt returns a supplied credential or makes one pairing-display
// request and prompts once. expectPIN is true only when the receiver advertised
// an on-screen PIN (or the user explicitly requested fresh pairing). A successful
// /pair-pin-start response alone cannot distinguish a PIN from a fixed password,
// so an unadvertised fallback keeps its prompt deliberately generic.
func credentialOrPrompt(value string, client *airplay.AirPlayClient, expectPIN bool) string {
	if value != "" {
		return value
	}

	displayErr := client.StartPINDisplay()
	prompt, err := pairingCredentialPrompt(expectPIN, displayErr)
	if err != nil {
		log.Fatalf("start PIN display: %v", err)
	}
	if displayErr != nil {
		log.Printf("warning: failed to trigger PIN display: %v", displayErr)
	}
	credential := readCredential(promptInput, prompt)
	if credential == "" {
		log.Fatal("pairing credential cannot be empty")
	}
	return credential
}

func pairingCredentialPrompt(expectPIN bool, displayErr error) (string, error) {
	// A receiver can reject PIN display and still accept a configured password.
	// Without a complete response we cannot reuse the connection for pairing.
	var status *airplay.HTTPStatusError
	if displayErr != nil && !errors.As(displayErr, &status) {
		return "", displayErr
	}
	if expectPIN && displayErr == nil {
		return "Enter the PIN shown on the receiver: ", nil
	}
	return "Enter the receiver's configured password or pairing PIN: ", nil
}

func passwordRequiresPairing(info *airplay.ReceiverInfo) bool {
	// A failed transient exchange can put a legacy password pairer into an error
	// state, so receivers advertising that pairing generation start with SRP.
	// Modern receivers retain the password only for Digest, even when their
	// status flags also advertise on-screen PIN pairing.
	return info.RequiredPairingCredential() == airplay.PairingCredentialPassword
}

func restoreSavedPairing(client *airplay.AirPlayClient, saved *airplay.SavedCredentials) error {
	return client.RestorePairingCredentials(saved)
}

func forcePairUsesTransient(info *airplay.ReceiverInfo) bool {
	return info != nil && info.RequiresPassword() &&
		info.RequiredPairingCredential() == airplay.PairingCredentialNone
}

func readCredential(reader *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	// Read the whole line rather than using fmt.Scanln, which stops at the
	// first space and would silently truncate a password containing one.
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		log.Fatalf("failed to read credential: %v", err)
	}
	line = strings.TrimRight(line, "\r\n")
	return line
}

func selectDevice(ctx context.Context) (*airplay.AirPlayDevice, error) {
	if canUseDynamicDeviceSearch() {
		return selectDeviceDynamically(ctx)
	}

	fmt.Println("searching for AirPlay receivers...")

	devices, err := discoverDevicesUntilFound(ctx, 5*time.Second, time.Second, airplay.DiscoverAirPlayDevices)
	if err != nil {
		return nil, err
	}

	sort.Slice(devices, func(i, j int) bool {
		return compareIPs(devices[i].IP, devices[j].IP) < 0
	})

	return promptForDeviceSelection(devices)
}

func promptForDeviceSelection(devices []airplay.AirPlayDevice) (*airplay.AirPlayDevice, error) {
	fmt.Println("available devices:")
	for i, d := range devices {
		printDiscoveredDevice(os.Stdout, i, d)
	}
	return readDeviceSelection(promptInput, devices)
}

func readDeviceSelection(reader *bufio.Reader, devices []airplay.AirPlayDevice) (*airplay.AirPlayDevice, error) {
	fmt.Print("\nselect receiver [1]: ")
	input, err := readSelectionLine(reader)
	if errors.Is(err, io.EOF) {
		return nil, context.Canceled
	}
	if err != nil {
		return nil, fmt.Errorf("read device selection: %w", err)
	}
	index, err := deviceSelectionIndex(input, len(devices))
	if err != nil {
		return nil, err
	}
	return &devices[index], nil
}

func deviceSelectionIndex(input string, deviceCount int) (int, error) {
	input = strings.TrimSpace(input)
	if input == "" && deviceCount > 0 {
		return 0, nil
	}

	selection, err := strconv.Atoi(input)
	if err != nil || selection < 1 || selection > deviceCount {
		return 0, fmt.Errorf("invalid receiver selection")
	}
	return selection - 1, nil
}

type deviceDiscovery func(context.Context) ([]airplay.AirPlayDevice, error)

func discoverDevicesUntilFound(ctx context.Context, scanWindow, minimumRetryInterval time.Duration, discover deviceDiscovery) ([]airplay.AirPlayDevice, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		started := time.Now()
		discoverCtx, cancel := context.WithTimeout(ctx, scanWindow)
		devices, err := discover(discoverCtx)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if len(devices) != 0 {
			return devices, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Discovery normally occupies the whole scan window. If it returns
		// immediately (for example, while no multicast-capable interface is
		// available), avoid a tight retry loop while continuing to show feedback.
		if remaining := minimumRetryInterval - time.Since(started); remaining > 0 {
			timer := time.NewTimer(remaining)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
}

func sameTargetIP(target, advertised string) bool {
	a, errA := netip.ParseAddr(target)
	b, errB := netip.ParseAddr(advertised)
	return errA == nil && errB == nil && a.Unmap() == b.Unmap()
}

// compareIPs compares IPs numerically and uses the scope to break ties.
func compareIPs(a, b string) int {
	ipA, _ := netip.ParseAddr(a)
	ipB, _ := netip.ParseAddr(b)
	if !ipA.IsValid() && !ipB.IsValid() {
		return strings.Compare(a, b)
	}
	if !ipA.IsValid() {
		return 1
	}
	if !ipB.IsValid() {
		return -1
	}
	return ipA.Compare(ipB)
}

func runDaemon(cfg daemon.Config) {
	d, err := daemon.New(cfg)
	if err != nil {
		log.Fatalf("[daemon] %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("[daemon] shutting down...")
		cancel()
		d.Shutdown()
		<-sigCh
		log.Println("[daemon] forced exit")
		os.Exit(1)
	}()

	if err := d.Run(ctx); err != nil {
		log.Fatalf("[daemon] %v", err)
	}
}

func newCredentialStore(backend, filePath string) (*airplay.CredentialStore, error) {
	switch backend {
	case "keyring":
		kb, err := airplay.NewKeyringBackend()
		if err != nil {
			return nil, err
		}
		return airplay.NewCredentialStoreWithBackend(kb), nil
	case "file":
		return airplay.NewCredentialStore(filePath)
	default:
		return nil, fmt.Errorf("unknown credential backend %q (use \"file\" or \"keyring\")", backend)
	}
}
