package airplay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"howett.net/plist"
)

const (
	featureUnifiedMedia     uint = 38
	featureSetPeersExtended uint = 52
)

var errAudioPTPUnavailable = errors.New("AirPlay 2 media PTP clock unavailable")

// OpenAirPlay2Audio opens the realtime or buffered AirPlay 2 audio transport.
func OpenAirPlay2Audio(ctx context.Context, device AirPlayDevice, cfg AudioOnlyConfig, store *CredentialStore, expectedID string) (*AudioOnlySession, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := NewAirPlayClientForDevice(device)
	client.SetPassword(cfg.Password)
	if err := client.Connect(ctx); err != nil {
		return nil, err
	}
	stopSetup := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopSetup()
	ready := false
	defer func() {
		if !ready {
			_ = client.Close()
		}
	}()

	info, err := client.GetInfo()
	if err != nil {
		return nil, fmt.Errorf("AirPlay 2 audio /info: %w", err)
	}
	if cfg.Buffered && !info.supportsPTP() {
		return nil, errors.New("buffered AirPlay 2 audio requires a receiver that supports PTP")
	}
	if expectedID == "" {
		expectedID = device.DeviceID
	}
	var saved *SavedCredentials
	if store != nil {
		saved, err = store.LookupReceiver(expectedID, info.DeviceID)
		if err != nil {
			return nil, err
		}
	}
	if saved.HasPairingCredentials() {
		if err := client.RestorePairingCredentials(saved); err != nil {
			return nil, err
		}
		if client.PairingProtocol() != PairingProtocolHAP {
			return nil, errors.New("AirPlay 2 audio requires HAP pairing credentials")
		}
		client.pairType = pairingTypeLegacy
		err = client.PairVerify(ctx)
	} else {
		// A configured playback password can be a Digest credential. Only
		// requirements for persistent pair-setup rule out this transient path.
		if !info.SupportsTransientPairing() || info.RequiredPairingCredential() != PairingCredentialNone {
			return nil, errors.New("AirPlay 2 audio receiver requires persistent media pairing")
		}
		err = client.pairAudioTransient(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("AirPlay 2 audio pairing: %w", err)
	}
	if !client.encrypted {
		return nil, errors.New("AirPlay 2 audio requires encrypted control")
	}

	local := client.conn.LocalAddr().(*net.TCPAddr)
	peer := client.conn.RemoteAddr().(*net.TCPAddr)
	timingProtocol, clockAt := timingProtocolNTP, wallAudioClock
	var clock *sharedPTPClock
	var releaseClock func()
	var ptpBindErr error
	if info.preferredTiming(clockPlayback, client.encrypted) == timingProtocolPTP {
		pool := cfg.ptpPool
		if pool == nil {
			pool = &directAudioPTP
		}
		clock, releaseClock, err = pool.acquire(peer.AddrPort().Addr().Unmap())
		switch {
		case errors.Is(err, errAudioPTPUnavailable):
			if cfg.Buffered {
				return nil, fmt.Errorf("buffered AirPlay 2 audio requires PTP: %w", err)
			}
			// No timing has been negotiated yet, so use the authenticated session for NTP.
			ptpBindErr = err
			log.Printf("[AUDIO] %v, trying AirPlay 2 with NTP", err)
		case err != nil:
			return nil, fmt.Errorf("initialize AirPlay 2 PTP clock: %w", err)
		default:
			defer func() {
				if !ready {
					releaseClock()
				}
			}()
			timingProtocol, clockAt = timingProtocolPTP, clock.mediaTimeAt
		}
	}

	portCount := 3
	if cfg.Buffered {
		portCount = 1 // The buffered sender opens TCP to the receiver for media.
	}
	ports, err := allocateConsecutiveUDPPortsInRange(portCount, cfg.PortMin, cfg.PortMax)
	if err != nil {
		return nil, err
	}
	control := ports[0]
	var timing, data net.PacketConn
	if !cfg.Buffered {
		timing, control, data = ports[0], ports[1], ports[2]
	}
	timingCtx, stopTiming := context.WithCancel(context.Background())
	timingDone := make(chan struct{})
	var event net.Conn
	nowNTP := func() uint64 { return wallNTPTimestamp(time.Now()) }
	if clock == nil {
		go func() {
			defer close(timingDone)
			respondToNTPTiming(timingCtx, timing, nowNTP, peer.IP)
		}()
	} else {
		if timing != nil {
			_ = timing.Close()
		}
		close(timingDone)
	}
	defer func() {
		if !ready {
			stopTiming()
			for _, port := range ports {
				_ = port.Close()
			}
			<-timingDone
			if event != nil {
				_ = event.Close()
			}
		}
	}()

	var entropy [42]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, err
	}
	sessionID := binary.BigEndian.Uint32(entropy[:4]) | 1
	initialRTP := binary.BigEndian.Uint32(entropy[4:8])
	initialSeq := binary.BigEndian.Uint16(entropy[8:10])
	streamKey := entropy[10:]
	sessionUUID := generateUUID()
	uri := fmt.Sprintf("rtsp://%s/%d", net.JoinHostPort(local.IP.String(), fmt.Sprint(local.Port)), sessionID)
	request := sessionFields(uuidToMAC(client.PairingID), sessionUUID, pairingClientName(), timingProtocol)
	request["combinedGetInfoWithControlSetup"] = true
	request["updateSessionRequest"] = false
	var localPeers []map[string]any
	if clock == nil {
		request["timingPort"] = timing.LocalAddr().(*net.UDPAddr).Port
	} else {
		senderID := uuidToMAC(clock.groupID)
		timingPeer := map[string]any{
			"ID": clock.groupID, "DeviceType": 0, "ClockID": clock.clockID,
			"Addresses": []string{local.IP.String()}, "SupportsClockPortMatchingOverride": false,
		}
		request["deviceID"], request["macAddress"] = senderID, senderID
		request["groupUUID"] = clock.groupID
		request["groupContainsGroupLeader"] = false
		request["timingPeerInfo"] = timingPeer
		localPeers = []map[string]any{timingPeer}
		request["timingPeerList"] = localPeers
		request["asyncPTPClockConfig"] = true
	}
	session, err := client.setupDirectAudio(uri, request, ptpBindErr)
	if err != nil {
		return nil, fmt.Errorf("AirPlay 2 audio session SETUP: %w", err)
	}
	defer func() {
		if !ready && ctx.Err() == nil {
			timer := time.AfterFunc(time.Second, func() { _ = client.Close() })
			defer timer.Stop()
			_, _, _ = client.rtspRequest("TEARDOWN", uri, "", nil, nil)
		}
	}()
	// Resolve media formats after authenticated control SETUP. A qualified
	// response may replace a provisional offer without changing session timing.
	if update, ok := session["info"].(map[string]any); ok {
		if updated, updateErr := client.applyReceiverInfoUpdate(update, ""); updateErr == nil {
			info = updated
		} else {
			dbg("[AUDIO] invalid combined receiver info: %v", updateErr)
		}
	}
	var format bufferedAudioFormat
	var codec AudioCodec
	if cfg.Buffered {
		format, err = selectBufferedAudioFormat(info)
	} else {
		codec, err = realtimeAudioCodec(info, aacELDEncoderAvailable)
	}
	if err != nil {
		return nil, err
	}
	if timingPort := plistInt(session["timingPort"]); clock == nil && timingPort > 0 && timingPort <= 65535 {
		go sendNTPTimingProbesWithClock(timingCtx, timing, client.sessionPeerHost(), timingPort, nowNTP)
	}
	volumeEvents := &receiverVolumeEvents{}
	failures := make(chan error, 1)
	var bufferedControls chan PlaybackControl
	addr := peer.AddrPort().Addr().Unmap()
	timingPeer := newAudioTimingPeer(session, cfg.Buffered, addr)
	if eventPort := plistInt(session["eventPort"]); eventPort > 0 && eventPort <= 65535 {
		if cfg.Buffered {
			bufferedControls = make(chan PlaybackControl, 8)
		}
		var remote playbackRemote
		failPlayback := func(failure error) {
			select {
			case failures <- failure:
			default:
			}
		}
		event, err = client.connectEventRequests(timingCtx, eventPort, func(request eventRequest, _ time.Time) error {
			command, err := decodePlaybackEvent(request)
			if err != nil {
				return err
			}
			if handled, err := handleMediaSessionEvent(command, failPlayback); handled {
				return err
			}
			switch command["type"] {
			case "sendMediaRemoteCommand":
				if err := volumeEvents.receive(command); err != nil {
					return err
				}
				if bufferedControls != nil {
					remote.receive(command, bufferedControls, false)
				}
			case "updateTimingPeerInfo":
				if clock != nil {
					return timingPeer.update(command["value"])
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if skip, _ := session["skipRecord"].(bool); !skip {
		if _, _, err := client.rtspRequest("RECORD", uri, "", nil, nil); err != nil {
			return nil, fmt.Errorf("AirPlay 2 audio RECORD: %w", err)
		}
	}

	lead := cfg.PlayoutLatency
	if lead == 0 && HasExplicitTargetLatency() {
		lead = SharedPlayoutLatency()
	}
	if lead <= 0 {
		lead = DefaultRAOPPlayoutLatency
	}
	var stream *AudioStream
	var buffered *bufferedAudioStream
	if cfg.Buffered {
		buffered, err = client.setupBufferedAudio(ctx, uri, clock, format, lead, control, streamKey, sessionID, initialRTP, initialSeq)
		if err == nil {
			defer func() {
				if !ready {
					buffered.close()
				}
			}()
		}
	} else {
		stream, err = client.setupRealtimeAudio(uri, codec, lead, control, data, streamKey, sessionID, clock != nil, ptpBindErr)
	}
	if err != nil {
		return nil, err
	}
	if clock != nil {
		if err := client.setAudioPeers(uri, info, localPeers, peer.IP, local.IP, timingPeer); err != nil {
			return nil, err
		}
	}
	audio := &AudioOnlySession{
		client: client, stream: stream, buffered: buffered, timing: timing, event: event, uri: uri, airPlay2: true, releaseClock: releaseClock,
		stopTiming: stopTiming, timingDone: timingDone, rtspTimeout: 2 * time.Second, canMatchVolume: !cfg.Buffered,
		bufferedControls: bufferedControls, failure: failures, volumeEvents: volumeEvents,
		playback: audioPlayback{
			now: time.Now, timingProtocol: timingProtocol, clockAt: clockAt,
			initialRTP: initialRTP, initialSeq: initialSeq, singleSend: true,
		},
	}
	audio.startKeepAlive(timingCtx)
	defer func() {
		if !ready {
			stopTiming()
			<-audio.keepAliveDone
		}
	}()
	if clock != nil {
		timeout := 6 * time.Second
		if cfg.Buffered {
			timeout = 10 * time.Second
		}
		lockCtx, cancelLock := context.WithTimeout(ctx, timeout)
		defer cancelLock()
		dbg("[AUDIO] PTP grandmaster %016x", clock.clockID)
		if err := clock.waitPeerReady(lockCtx, addr, timingPeer, failures); err != nil {
			if !errors.Is(err, context.DeadlineExceeded) || !timingPeer.canListenPassively() {
				return nil, err
			}
			if probeErr := clock.checkPassiveAudioPeer(ctx, addr, func() error {
				_, _, err := client.rtspRequest("OPTIONS", "*", "", nil, nil)
				return err
			}); probeErr != nil {
				return nil, fmt.Errorf("%w: %w", err, probeErr)
			}
			if !timingPeer.canListenPassively() {
				return nil, err
			}
			log.Printf("[AUDIO] PTP peer %s sent no delay requests, continuing realtime audio with unconfirmed clock synchronization", addr)
		}
	}
	select {
	case failure := <-failures:
		return nil, failure
	default:
	}
	if !stopSetup() {
		return nil, ctx.Err()
	}
	ready = true
	sessionType := "realtime"
	if cfg.Buffered {
		sessionType = "buffered"
	}
	dbg("[AUDIO] AirPlay 2 %s media negotiated with %s timing", sessionType, timingProtocol)
	return audio, nil
}

// SETPEERSX carries the sender's serialized timing peer descriptors. The
// legacy address list is still needed for receivers without feature 52.
func (client *AirPlayClient) setAudioPeers(uri string, info *ReceiverInfo, peers []map[string]any, remote, local net.IP, timing *audioTimingPeer) error {
	method := "SETPEERS"
	if info.HasFeature(featureSetPeersExtended) {
		method = "SETPEERSX"
	}
	for {
		var payload any = peers
		if method == "SETPEERS" {
			payload = []string{remote.String(), local.String()}
		}
		body, err := plist.Marshal(payload, plist.BinaryFormat)
		if err != nil {
			return fmt.Errorf("encode %s: %w", method, err)
		}
		reply, _, err := client.rtspRequest(method, uri, "application/x-apple-binary-plist", body, nil)
		if err != nil {
			var status *HTTPStatusError
			if method == "SETPEERSX" && errors.As(err, &status) && (status.StatusCode == 405 || status.StatusCode == 501) {
				method = "SETPEERS"
				continue
			}
			return fmt.Errorf("AirPlay 2 audio %s: %w", method, err)
		}
		if len(reply) > 0 {
			var response map[string]any
			if _, err := plist.Unmarshal(reply, &response); err != nil {
				dbg("[PTP] decode %s reply: %v", method, err)
			} else if len(response) > 0 {
				// Apple's reply is a peer dictionary. Also accept receivers
				// that reuse the SETUP response envelope.
				value, wrapped := response["timingPeerInfo"]
				if !wrapped {
					value = response
				}
				if err := timing.update(value); err != nil {
					dbg("[PTP] %s: %v", method, err)
				}
			}
		}
		return nil
	}
}

// A realtime receiver can follow the sender's grandmaster without supplying
// its own clock or requesting delay measurements. Buffered playback needs
// confirmed timing before the sender can schedule a playback anchor.
// A shared grandmaster can have several sessions. Keep the negotiated
// peer state per session, separate from observed UDP timing exchanges.
type audioTimingPeer struct {
	remote           netip.Addr
	mu               sync.RWMutex
	pending, passive bool
	clockID          uint64
}

func newAudioTimingPeer(session map[string]any, buffered bool, remote netip.Addr) *audioTimingPeer {
	async, present := session["asyncPTPClockConfig"]
	p := &audioTimingPeer{remote: remote.Unmap(), pending: async == true}
	if err := p.update(session["timingPeerInfo"]); err == nil {
		p.passive = !buffered && (!present || async == false) && p.clockID == 0
	}
	return p
}

// AirPlaySupport's serialized peer dictionary can identify a peer by
// Addresses alone. Only the connected receiver can satisfy this session's
// pending configuration. The address list does not change UDP destinations.
func (p *audioTimingPeer) matchesAddress(value any) bool {
	addresses, _ := value.([]any) // binary plist array
	for _, raw := range addresses {
		address, _ := raw.(string)
		if addr, err := netip.ParseAddr(address); err == nil && addr.Unmap() == p.remote {
			return true
		}
	}
	return false
}

func (p *audioTimingPeer) update(value any) error {
	info, _ := value.(map[string]any)
	id := plistUint64(info["ClockID"])
	if _, present := info["ClockID"]; present && id == 0 {
		return errors.New("invalid timing peer ClockID")
	}
	name, _ := info["ID"].(string)
	if id == 0 && name == "" && !p.matchesAddress(info["Addresses"]) {
		return errors.New("missing timing peer identity")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pending = false
	if id != 0 {
		p.clockID = id
		p.passive = false
	}
	return nil
}

func (p *audioTimingPeer) canListenPassively() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.passive
}

func (p *audioTimingPeer) acceptsExchange(id uint64) bool {
	if p == nil {
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return !p.pending && (p.clockID == 0 || p.clockID == id)
}

// Only consider a silent, registered peer after the normal readiness wait.
// OPTIONS checks that the authenticated control connection is still alive.
// Recheck after the round trip so a late exchange cannot be mistaken for
// a passive listener. This never marks the shared clock as synchronized.
func (clock *sharedPTPClock) checkPassiveAudioPeer(ctx context.Context, peer netip.Addr, probe func() error) error {
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := clock.ctx.Err(); err != nil {
			return err
		}
		clock.mu.RLock()
		defer clock.mu.RUnlock()
		if _, active := clock.exchanges[peer]; active || clock.peers[peer] == 0 {
			return errors.New("PTP peer is not a registered passive listener")
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if err := probe(); err != nil {
		return fmt.Errorf("PTP listener did not answer OPTIONS: %w", err)
	}
	return check()
}

// Prefer lossless stereo when both codecs are available. Older speakers
// omit audioStream entirely, in which case retain the ALAC default.
func realtimeAudioCodec(info *ReceiverInfo, allowELD bool) (AudioCodec, error) {
	mask, extended := info.streamFormatMask("audioStream", info.effectiveSupportedFormats().AudioStream)
	switch {
	case mask&screenAudioFormatALAC != 0 || mask == 0 && !extended:
		return AudioCodecALAC, nil
	case mask&screenAudioFormatAACELD44100Stereo != 0:
		if !allowELD {
			return 0, fmt.Errorf("%w: receiver requires AAC-ELD for realtime audio", ErrAACELDUnavailable)
		}
		return AudioCodecAACELD, nil
	default:
		return 0, fmt.Errorf("receiver offers no supported 44.1 kHz stereo realtime audio format (mask %#x)", mask)
	}
}

func (client *AirPlayClient) setupRealtimeAudio(uri string, codec AudioCodec, lead time.Duration, control, data net.PacketConn, streamKey []byte, sessionID uint32, ptp bool, ptpBindErr error) (*AudioStream, error) {
	samples := durationToAudioSamples(lead)
	if samples <= 0 || samples > 1<<31-1 {
		return nil, fmt.Errorf("invalid realtime audio lead %v", lead)
	}
	ct, spf, format, _, _, _ := codec.Info()
	descriptor := map[string]any{
		"type": 96, "ct": ct, "spf": spf, "sr": audioSampleRate, "audioFormat": format,
		"audioMode": "default", "isMedia": true, "shk": streamKey, "streamConnectionID": sessionID,
		"controlPort": control.LocalAddr().(*net.UDPAddr).Port, "dataPort": data.LocalAddr().(*net.UDPAddr).Port,
		"latencyMin": min(int(samples), audioSampleRate/4), "latencyMax": samples,
		"supportsDynamicStreamID": false,
	}
	replies, err := client.setupDirectAudio(uri, map[string]any{"streams": []any{descriptor}}, ptpBindErr)
	if err != nil {
		return nil, fmt.Errorf("AirPlay 2 audio stream SETUP: %w", err)
	}
	result, err := realtimeAudioReply(replies, ptpBindErr)
	if err != nil {
		return nil, err
	}
	dataPort, controlPort := plistStreamPorts(result)
	if dataPort <= 0 || dataPort > 65535 || controlPort <= 0 || controlPort > 65535 {
		return nil, errors.New("AirPlay 2 audio SETUP returned invalid UDP ports")
	}
	minimum, maximum := plistInt(result["latencyMin"]), plistInt(result["latencyMax"])
	if minimum < 0 || maximum < 0 || int64(minimum) > samples || maximum != 0 && int64(maximum) < samples {
		return nil, fmt.Errorf("AirPlay 2 audio cannot use a %v lead (receiver window %d..%d samples)", lead, minimum, maximum)
	}
	stream, err := client.setupAudioStream(dataPort, controlPort, nil, nil, streamKey, mediaSecurityChaCha,
		byte(ct), uint32(samples), false, nil, control, data)
	if err != nil {
		return nil, err
	}
	stream.ssrc = sessionID
	stream.announceFlags = 7
	stream.markFirstPacket = true
	if ptp {
		stream.ssrc = 0
		stream.announceFlags = 6
	}
	return stream, nil
}

func realtimeAudioReply(reply map[string]any, ptpBindErr error) (map[string]any, error) {
	streams, ok := reply["streams"].([]any)
	// Some receivers acknowledge NTP SETUP with a success status and
	// return no streams. Only treat this as transport rejection after a
	// local PTP bind failure. Malformed replies must still fail closed.
	empty := reply != nil && (len(reply) == 0 || (len(reply) == 1 && ok && len(streams) == 0))
	if ptpBindErr != nil && empty {
		return nil, fmt.Errorf("receiver accepted NTP SETUP but omitted the realtime stream after %w", ptpBindErr)
	}
	if len(streams) != 1 {
		return nil, errors.New("AirPlay 2 audio SETUP expected one realtime stream")
	}
	result, _ := streams[0].(map[string]any)
	if plistInt(result["type"]) != 96 {
		return nil, errors.New("AirPlay 2 audio SETUP returned an unexpected stream type")
	}
	return result, nil
}

func (c *AirPlayClient) setupDirectAudio(uri string, request map[string]any, ptpBindErr error) (map[string]any, error) {
	body, err := plist.Marshal(request, plist.BinaryFormat)
	if err != nil {
		return nil, err
	}
	body, _, err = c.rtspRequest("SETUP", uri, "application/x-apple-binary-plist", body, nil)
	if err != nil {
		var status *HTTPStatusError
		if ptpBindErr != nil && errors.As(err, &status) {
			switch status.StatusCode {
			case 400, 461, 551: // Bad Request, Unsupported Transport, Option Not Supported.
				return nil, fmt.Errorf("NTP rejected after %w: %w", ptpBindErr, err)
			}
		}
		return nil, err
	}
	var response map[string]any
	_, err = plist.Unmarshal(body, &response)
	return response, err
}

func wallAudioClock(t time.Time) (uint64, uint64) {
	if t.IsZero() {
		t = time.Now()
	}
	return wallNTPTimestamp(t), 0
}

// SupportsAirPlay2Audio identifies an advertised AirPlay media endpoint
// with HomeKit or CoreUtils pairing support.
func (d AirPlayDevice) SupportsAirPlay2Audio() bool {
	return !d.RAOPOnly && d.HasFeature(featureUnifiedMedia) && (d.HasFeature(46) || d.HasFeature(48))
}

func (d AirPlayDevice) AudioOnlyPort() int {
	if d.SupportsAirPlay2Audio() {
		return d.Port
	}
	if d.RAOP != nil {
		return d.RAOP.Port
	}
	return 0
}

func (d AirPlayDevice) UsesAudioOnly() bool {
	return d.SupportsAirPlay2Audio() && !d.SupportsScreen() || d.UsesClassicRAOP()
}

// AudioOnlyEndpoint identifies a realtime AirPlay 2 speaker from a connected
// receiver's /info response, including when it was addressed without discovery.
func (c *AirPlayClient) AudioOnlyEndpoint() (AirPlayDevice, bool) {
	if c.info == nil {
		return AirPlayDevice{}, false
	}
	device := AirPlayDevice{
		IP:            c.sessionPeerHost(),
		Port:          c.port,
		Name:          c.info.Name,
		DeviceID:      c.info.DeviceID,
		Features:      c.info.Features,
		FeaturesEx:    c.info.FeaturesEx,
		Flags:         c.info.StatusFlags,
		SourceVersion: c.info.SourceVersion,
	}
	return device, device.SupportsAirPlay2Audio() && !device.SupportsScreen()
}

// A direct address resolved through /info doesn't carry an mDNS audio
// advertisement. Look it up only if the authenticated NTP attempt failed.
// Never infer a classic port or select a service by display name.
func discoverClassicAudio(ctx context.Context, device AirPlayDevice) *RAOPAdvertisement {
	addr, err := netip.ParseAddr(device.IP)
	if err != nil || addr.IsLoopback() || device.DeviceID == "" {
		return nil
	}
	browse, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var found *RAOPAdvertisement
	err = BrowseAirPlayDevices(browse, func(candidate AirPlayDevice) {
		if matchesClassicAudio(addr, device.DeviceID, candidate.RAOP) {
			found = candidate.RAOP
			cancel()
		}
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		dbg("[AUDIO] classic audio discovery: %v", err)
	}
	return found
}

func matchesClassicAudio(addr netip.Addr, deviceID string, service *RAOPAdvertisement) bool {
	if service == nil || service.Port < 1 || service.Port > 65535 {
		return false
	}
	if id := discoveryDeviceID(deviceID); id == "" || id != discoveryDeviceID(service.DeviceID) {
		return false
	}
	peer, err := netip.ParseAddr(service.IP)
	return err == nil && peer.Unmap() == addr.Unmap()
}

func OpenAudioOnly(ctx context.Context, device AirPlayDevice, cfg AudioOnlyConfig, store *CredentialStore, expectedID string) (*AudioOnlySession, error) {
	if cfg.Buffered {
		if !device.SupportsAirPlay2Audio() {
			return nil, errors.New("receiver does not advertise AirPlay 2 audio for buffered playback")
		}
		return OpenAirPlay2Audio(ctx, device, cfg, store, expectedID)
	}
	if device.SupportsAirPlay2Audio() {
		session, err := OpenAirPlay2Audio(ctx, device, cfg, store, expectedID)
		if !errors.Is(err, errAudioPTPUnavailable) || ctx.Err() != nil {
			return session, err
		}
		if device.RAOP == nil && store != nil {
			device.RAOP = discoverClassicAudio(ctx, device)
		}
		if device.RAOP == nil {
			return session, err
		}
		// The receiver rejected NTP SETUP after a local PTP bind failure.
		log.Printf("[AUDIO] %v, trying advertised classic RAOP endpoint", err)
	}
	if device.RAOP == nil {
		return nil, errors.New("receiver does not advertise a supported audio-only endpoint")
	}
	if store == nil {
		return nil, errors.New("classic RAOP requires a credential store to check saved identities")
	}
	if err := store.CheckRAOPReceiver(expectedID, device.DeviceID, device.RAOP.DeviceID); err != nil {
		return nil, err
	}
	return OpenRAOP(ctx, device, cfg)
}
