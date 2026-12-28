package airplay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

func TestBufferedAudioNegotiatesAdvertisedALAC(t *testing.T) {
	info := &ReceiverInfo{SupportedFormats: StreamFormats{BufferStream: FormatMask(1 << 18)}}
	format, err := selectBufferedAudioFormat(info)
	if err != nil || format != (bufferedAudioFormat{18, 44100, 16}) {
		t.Fatalf("legacy format = %+v, %v", format, err)
	}
	info.SupportedAudioFormatsExtended = map[string][]uint64{"bufferStream": {72, 21, 19, 23}}
	format, err = selectBufferedAudioFormat(info)
	if err != nil || format != (bufferedAudioFormat{21, 48000, 24}) {
		t.Fatalf("extended format = %+v, %v", format, err)
	}
	info.SupportedAudioFormatsExtended["bufferStream"] = []uint64{23, 72}
	if _, err := selectBufferedAudioFormat(info); err == nil {
		t.Fatal("accepted legacy ALAC after the extended table omitted it")
	}
}

type bufferedBlockedWriter struct {
	net.Conn
	writing chan struct{}
}

func (w bufferedBlockedWriter) Write(data []byte) (int, error) {
	close(w.writing)
	return w.Conn.Write(data)
}

func TestBufferedAudioCancellationInterruptsThrottledTCP(t *testing.T) {
	sender, receiver := net.Pipe()
	defer sender.Close()
	defer receiver.Close()
	aead, err := newAudioChaCha64AEAD(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	writing := make(chan struct{})
	stream := bufferedAudioStream{
		data: bufferedBlockedWriter{Conn: sender, writing: writing}, cipher: aead,
		format: bufferedAudioFormat{21, 48000, 24},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		source := bytes.NewReader(make([]byte, 352*6))
		done <- stream.play(ctx, source, newBufferedTimeline(48000, 0), func(int, uint32, time.Time) (bufferedRateReply, error) {
			return bufferedRateReply{}, errors.New("anchor should not be sent while the initial write is blocked")
		})
	}()
	select {
	case <-writing:
	case <-ctx.Done():
		t.Fatal("buffered sender never attempted to write")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("throttled stream ended with %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceling did not interrupt the throttled TCP connection")
	}
}

func TestBufferedAudioLosslessPlayback(t *testing.T) {
	if !HasInProcessGStreamer() {
		t.Skip("requires the GStreamer media source backend")
	}
	ffmpeg, err := exec.LookPath("ffmpeg")
	if err != nil {
		t.Skip("ffmpeg is unavailable for independent ALAC decode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	server, err := NewReceiverServer(ReceiverConfig{ListenAddress: "127.0.0.1:0", RealtimeAudio: true})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.profile.features |= 1<<featurePTP | 1<<featureSetPeersExtended
	server.profile.sourceVersion = "1005.13.2"
	pool := &ptpClockPool{bind: func() (*net.UDPConn, *net.UDPConn, error) {
		event, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, nil, err
		}
		general, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			_ = event.Close()
		}
		return event, general, err
	}}
	media := remoteTestListener(t)
	events := remoteTestListener(t)
	resume := make(chan struct{})
	result := make(chan bufferedFixtureResult, 1)
	go func() {
		conn, err := server.listener.Accept()
		if err != nil {
			result <- bufferedFixtureResult{err: err}
			return
		}
		defer conn.Close()
		frames, err := serveBufferedAudioFixture(ctx, server, conn, media, events, pool, resume)
		result <- bufferedFixtureResult{frames, err}
	}()
	device := server.AirPlayDevice()
	session, err := OpenAudioOnly(ctx, device, AudioOnlyConfig{
		Buffered: true, PlayoutLatency: 500 * time.Millisecond, ptpPool: pool,
	}, nil, device.DeviceID)
	if err != nil {
		select {
		case reply := <-result:
			t.Fatalf("open buffered audio: %v (receiver: %v)", err, reply.err)
		default:
			t.Fatal(err)
		}
	}
	defer session.Close()
	if got := session.client.keepAliveInterval(); got != 500*time.Millisecond {
		t.Fatalf("short buffered session interval = %v", got)
	}
	if transport, clock := session.PlayoutTransport(); transport != "airplay2-buffered-audio" || clock != "PTP" {
		t.Fatalf("buffered playback negotiated %s with %s", transport, clock)
	}
	// Include a short tail. The final RTP packet should retain those samples
	// and pad only the unused part of the negotiated packet duration.
	pcm := make([]byte, (2*alacScreenFrameSamples+61)*audioChannels*3)
	for i := 0; i < len(pcm)/3; i++ {
		sample := uint32(int32(i*7919 - 83000))
		pcm[3*i], pcm[3*i+1], pcm[3*i+2] = byte(sample), byte(sample>>8), byte(sample>>16)
	}
	source := filepath.Join(t.TempDir(), "tone.wav")
	writeBufferedAudioWAV(t, source, pcm)
	controls := make(chan PlaybackControl)
	streamDone := make(chan error, 1)
	go func() { streamDone <- session.StreamBufferedSourceWithControls(ctx, source, controls) }()
	command := func(action PlaybackAction) PlaybackState {
		answer := make(chan PlaybackState, 1)
		controlErr := make(chan error, 1)
		control := PlaybackControl{Action: action, Report: func(state PlaybackState, err error) {
			answer <- state
			controlErr <- err
		}}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case err := <-streamDone:
			t.Fatalf("buffered media stopped before command %d: %v", action, err)
		case controls <- control:
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case err := <-controlErr:
			if err != nil {
				t.Fatalf("buffered command %d: %v", action, err)
			}
		}
		return <-answer
	}
	for !command(PlaybackStatus).HasRate {
		time.Sleep(10 * time.Millisecond)
	}
	command(PlaybackToggle)
	pausedPosition := (32 * time.Second / 48000).Seconds()
	if state := command(PlaybackStatus); state.Rate != 0 || !state.HasPosition || state.Position != pausedPosition {
		t.Fatalf("paused status = %+v, want position %v", state, pausedPosition)
	}
	// The initial 500 ms anchor would have drained this short clip by now.
	time.Sleep(550 * time.Millisecond)
	if state := command(PlaybackStatus); !state.HasPosition || state.Rate != 0 || state.Position != pausedPosition {
		t.Fatalf("paused playback advanced while waiting: %+v", state)
	}
	close(resume)
	if err := <-streamDone; err != nil {
		select {
		case reply := <-result:
			t.Fatalf("stream buffered audio: %v (receiver: %v)", err, reply.err)
		default:
			t.Fatal(err)
		}
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	receiver := <-result
	if receiver.err != nil || len(receiver.frames) != 3 {
		t.Fatalf("buffered receiver read %d frames, %v", len(receiver.frames), receiver.err)
	}
	caf := filepath.Join(t.TempDir(), "media.caf")
	if err := os.WriteFile(caf, multiFrameALACCAFForFormat(receiver.frames, 48000, 24), 0o600); err != nil {
		t.Fatal(err)
	}
	decoder := exec.CommandContext(ctx, ffmpeg, "-v", "error", "-i", caf, "-f", "s24le", "-")
	decoded, err := decoder.Output()
	if err != nil {
		t.Fatalf("decode captured buffered ALAC: %v", err)
	}
	want := make([]byte, 3*alacScreenFrameSamples*audioChannels*3)
	copy(want, pcm)
	if !bytes.Equal(decoded, want) {
		t.Fatalf("buffered audio was not lossless, got %d bytes, want %d", len(decoded), len(want))
	}
}

func writeBufferedAudioWAV(t *testing.T, file string, pcm []byte) {
	t.Helper()
	var wav bytes.Buffer
	wav.WriteString("RIFF")
	write32 := func(n uint32) { _ = binary.Write(&wav, binary.LittleEndian, n) }
	write16 := func(n uint16) { _ = binary.Write(&wav, binary.LittleEndian, n) }
	write32(uint32(len(pcm) + 36))
	wav.WriteString("WAVEfmt ")
	write32(16)
	write16(1)
	write16(2)
	write32(48000)
	write32(48000 * 6)
	write16(6)
	write16(24)
	wav.WriteString("data")
	write32(uint32(len(pcm)))
	wav.Write(pcm)
	if err := os.WriteFile(file, wav.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

type bufferedFixtureResult struct {
	frames [][]byte
	err    error
}

func serveBufferedAudioFixture(ctx context.Context, server *ReceiverServer, conn net.Conn, media, events *net.TCPListener, pool *ptpClockPool, resume <-chan struct{}) ([][]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	pairing, err := newReceiverPairingState(receiverPairingConfig{
		identifier: server.identifier, privateKey: server.privateKey, controllers: server.controllers,
	})
	if err != nil {
		return nil, err
	}
	pairing.mediaTransient = true
	state := receiverConnection{server: server, conn: conn, reader: bufio.NewReader(conn), pairing: pairing}
	var stage int
	var clockID uint64
	var firstRTP uint32
	var key []byte
	var renderStart time.Time
	var mediaResult chan bufferedFixtureResult
	eventResult := make(chan error, 1)
	for {
		req, err := readReceiverRequest(state.reader)
		if err != nil {
			return nil, err
		}
		if req.method == "GET" && req.uri == "/info" {
			info := server.info(false)
			info["supportedAudioFormatsExtended"] = map[string][]uint64{"bufferStream": {72}}
			body, err := plist.Marshal(info, plist.BinaryFormat)
			if err != nil {
				return nil, err
			}
			if err := state.writeResponse(req, receiverOK(body, "application/x-apple-binary-plist")); err != nil {
				return nil, err
			}
			continue
		}
		if state.hap == nil {
			response, keys := state.dispatch(req)
			if err := state.writeResponse(req, response); err != nil {
				return nil, err
			}
			if keys != nil {
				if err := state.enableEncryption(*keys); err != nil {
					return nil, err
				}
			}
			continue
		}
		var body map[string]any
		if len(req.body) != 0 && req.method != "SETPEERSX" {
			if _, err := plist.Unmarshal(req.body, &body); err != nil {
				return nil, err
			}
		}
		if stage > 0 && req.headers["session"] != "buffer-token" {
			return nil, fmt.Errorf("%s lost the buffered RTSP session", req.method)
		}
		if stage == 1 && req.method == "SETUP" {
			conn, err := events.Accept()
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			keys, _ := pairing.sessionKeys()
			salt := []byte("Events-Salt")
			reader := hkdfSHA512(keys.sharedSecret, salt, []byte("Events-Read-Encryption-Key"), chacha20poly1305.KeySize)
			writer := hkdfSHA512(keys.sharedSecret, salt, []byte("Events-Write-Encryption-Key"), chacha20poly1305.KeySize)
			event, err := newReceiverHAPStream(conn, reader, writer)
			if err != nil {
				return nil, err
			}
			if err := sendURLPlaybackFixtureEvent(event, map[string]any{"type": "updateTimingPeerInfo", "value": map[string]any{"ClockID": uint64(42)}}, false); err != nil {
				return nil, err
			}
			go func() {
				select {
				case <-ctx.Done():
					eventResult <- ctx.Err()
				case <-resume:
					eventResult <- sendURLPlaybackFixtureEvent(event, map[string]any{"type": "sendMediaRemoteCommand", "value": "play"}, false)
				}
			}()
			stage++
		}
		response := receiverOK(nil, "")
		switch {
		case stage == 0 && req.method == "SETUP":
			response.headers = map[string]string{"Session": "buffer-token;timeout=1"}
			if body["sourceVersion"] != airPlaySourceVersion || body["combinedGetInfoWithControlSetup"] != true {
				return nil, errors.New("missing or incorrect buffered audio sourceVersion")
			}
			peer, _ := body["timingPeerInfo"].(map[string]any)
			clockID = plistUint64(peer["ClockID"])
			if body["asyncPTPClockConfig"] != true || body["timingProtocol"] != "PTP" || clockID == 0 || body["streams"] != nil {
				return nil, errors.New("invalid buffered session SETUP")
			}
			response.body, err = plist.Marshal(map[string]any{
				"asyncPTPClockConfig": true, "eventPort": events.Addr().(*net.TCPAddr).Port, "skipRecord": true,
				"info": map[string]any{"supportedAudioFormatsExtended": map[string][]uint64{"bufferStream": {21, 72}}},
			}, plist.BinaryFormat)
			stage++
		case stage == 2 && req.method == "SETUP":
			streams, _ := body["streams"].([]any)
			if len(streams) != 1 {
				return nil, errors.New("buffered SETUP did not contain one stream")
			}
			stream, _ := streams[0].(map[string]any)
			key, _ = stream["shk"].([]byte)
			if plistInt(stream["type"]) != 103 || plistInt(stream["ct"]) != 2 || len(key) != 32 ||
				plistInt(stream["sr"]) != 48000 || plistInt(stream["spf"]) != 352 || plistUint64(stream["audioFormat"]) != 1<<21 ||
				stream["latencyMin"] != nil || stream["latencyMax"] != nil || stream["dataPort"] != nil {
				return nil, errors.New("invalid buffered ALAC stream descriptor")
			}
			response.body, err = plist.Marshal(map[string]any{"streams": []map[string]any{
				{"type": 103, "dataPort": media.Addr().(*net.TCPAddr).Port},
			}}, plist.BinaryFormat)
			stage++
		case stage == 3 && req.method == "SETPEERSX":
			var peers []map[string]any
			if _, err := plist.Unmarshal(req.body, &peers); err != nil || len(peers) != 1 || plistUint64(peers[0]["ClockID"]) != clockID || peers[0]["ID"] == nil {
				return nil, fmt.Errorf("unexpected extended peer list %v", peers)
			}
			response.body, err = plist.Marshal(map[string]any{"ClockID": uint64(43)}, plist.BinaryFormat)
			stage++
		case stage == 4 && req.method == "POST" && req.uri == "/feedback":
			// Only signal PTP readiness once the sender has kept the session
			// alive before the first media anchor. Real exchanges are covered
			// by TestAirPlay2PTPAudioSharesClockAcrossRooms.
			pool.mu.Lock()
			clock := pool.clock
			clock.mu.Lock()
			now := time.Now()
			clock.exchanges[netip.MustParseAddr("127.0.0.1")] = ptpPeerExchange{clockID: 43, first: now.Add(-ptpClockLockInterval), last: now, count: 3}
			clock.mu.Unlock()
			pool.mu.Unlock()
		case stage == 4 && req.method == "SETRATEANCHORTIME":
			if plistInt(body["rate"]) != 1 || plistUint64(body["networkTimeTimelineID"]) != clockID ||
				body["networkTimeFlags"] == nil || body["rtpTime"] != body["firstAudibleRTPTime"] {
				return nil, fmt.Errorf("invalid buffered anchor %v", body)
			}
			nanos, _ := bits.Mul64(plistUint64(body["networkTimeFrac"]), uint64(time.Second))
			renderStart = time.Unix(int64(plistInt(body["networkTimeSecs"])), int64(nanos))
			firstRTP = uint32(plistUint64(body["rtpTime"]))
			mediaResult = make(chan bufferedFixtureResult, 1)
			go func() {
				packets, err := readBufferedAudioFixture(media, key, firstRTP)
				mediaResult <- bufferedFixtureResult{packets, err}
			}()
			stage++
		case stage == 5 && req.method == "SETRATEANCHORTIME":
			if plistInt(body["rate"]) != 0 || body["rtpTime"] != nil || body["networkTimeFrac"] != nil {
				return nil, fmt.Errorf("invalid buffered pause request %v", body)
			}
			response.body, err = plist.Marshal(map[string]any{"firstAvailableSampleTS": firstRTP + 32}, plist.BinaryFormat)
			stage++
		case stage == 6 && req.method == "SETRATEANCHORTIME":
			if plistInt(body["rate"]) != 1 || uint32(plistUint64(body["rtpTime"])) != firstRTP+32 ||
				plistUint64(body["networkTimeTimelineID"]) != clockID {
				return nil, fmt.Errorf("invalid buffered resume request %v", body)
			}
			nanos, _ := bits.Mul64(plistUint64(body["networkTimeFrac"]), uint64(time.Second))
			renderStart = time.Unix(int64(plistInt(body["networkTimeSecs"])), int64(nanos))
			stage++
		case req.method == "POST" && req.uri == "/feedback":
		case stage == 7 && req.method == "TEARDOWN":
			if err := state.writeResponse(req, response); err != nil {
				return nil, err
			}
			if time.Now().Before(renderStart.Add((3*352 - 32) * time.Second / 48000)) {
				return nil, errors.New("teardown arrived before the last buffered samples could play")
			}
			select {
			case err := <-eventResult:
				if err != nil {
					return nil, err
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			select {
			case result := <-mediaResult:
				return result.frames, result.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		default:
			return nil, fmt.Errorf("unexpected buffered RTSP request at stage %d: %s %s", stage, req.method, req.uri)
		}
		if err != nil {
			return nil, err
		}
		if err := state.writeResponse(req, response); err != nil {
			return nil, err
		}
	}
}

func readBufferedAudioFixture(listener *net.TCPListener, key []byte, rtp uint32) ([][]byte, error) {
	conn, err := listener.Accept()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	var frames [][]byte
	var initialSeq uint16
	for {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return frames, nil
			}
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(length[:])) - 2
		if size < 12+24 || len(frames) >= 3 {
			return nil, errors.New("unexpected buffered audio packet size or count")
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return nil, err
		}
		if len(frames) == 0 {
			initialSeq = binary.BigEndian.Uint16(packet[2:4])
		}
		marker := byte(0)
		if len(frames) == 0 {
			marker = 0x80
		}
		if packet[0] != 0x80 || packet[1] != marker|103 || binary.BigEndian.Uint32(packet[4:8]) != rtp+uint32(len(frames)*352) ||
			binary.BigEndian.Uint16(packet[2:4]) != initialSeq+uint16(len(frames)) || binary.BigEndian.Uint32(packet[8:12]) != 21<<24 {
			return nil, errors.New("invalid RTP header for buffered audio")
		}
		nonce := packet[len(packet)-8:]
		if binary.LittleEndian.Uint64(nonce) != uint64(len(frames)) {
			return nil, errors.New("buffered RTP nonce did not advance")
		}
		frame, err := aead.Open(nil, append([]byte{0, 0, 0, 0}, nonce...), packet[12:len(packet)-8], packet[4:12])
		if err != nil {
			return nil, err
		}
		frames = append(frames, frame)
	}
}
