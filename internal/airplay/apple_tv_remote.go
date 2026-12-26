package airplay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"howett.net/plist"
)

const (
	featureRemoteControl = 58 // Hangdog Remote Control
	remoteClientTypeUUID = "1910A70F-DBC0-4242-AF95-115DB30604E1"
	remoteTimeout        = 5 * time.Second
)

// RemoteTarget identifies the AirPlay endpoint and, optionally, the expected
// receiver ID. It uses the same credential store as screen mirroring.
type RemoteTarget struct {
	Host     string
	Port     int
	DeviceID string
	Password string
}

func connectRemoteReceiver(ctx context.Context, target RemoteTarget) (*AirPlayClient, string, func() bool, error) {
	client := NewAirPlayClient(target.Host, target.Port)
	client.SetPassword(target.Password)
	if err := client.Connect(ctx); err != nil {
		return nil, "", nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	info, err := client.GetInfo()
	if err == nil {
		id := discoveryDeviceID(info.DeviceID)
		switch {
		case id == "":
			err = errors.New("receiver did not supply a device ID")
		case target.DeviceID != "" && discoveryDeviceID(target.DeviceID) != id:
			err = fmt.Errorf("%w: expected receiver %q, found %q", ErrReceiverNotAuthenticated, target.DeviceID, info.DeviceID)
		case !info.HasFeature(featureRemoteControl):
			err = fmt.Errorf("%s does not advertise AirPlay remote control", info.Name)
		default:
			return client, "remote:" + id, stop, nil
		}
	}
	stop()
	_ = client.Close()
	return nil, "", nil, err
}

// PairAppleTVRemote requests an on-screen PIN and saves a dedicated remote
// pairing. An existing screen pairing can be used without this step.
func PairAppleTVRemote(ctx context.Context, target RemoteTarget, store *CredentialStore, readPIN func() (string, error)) error {
	client, key, stop, err := connectRemoteReceiver(ctx, target)
	if err != nil {
		return err
	}
	defer stop()
	defer client.Close()

	if err := client.startPINDisplay(pairingTypeLegacy); err != nil {
		return err
	}
	pin, err := readPIN()
	if err != nil {
		return err
	}
	if pin == "" {
		return errors.New("pairing PIN cannot be empty")
	}
	if err := client.pairWithPINType(ctx, pin, pairingTypeLegacy); err != nil {
		return err
	}
	return store.SavePairing(key, client.PairingID, client.PairKeys.Ed25519Public,
		client.PairKeys.Ed25519Private, client.PairingProtocol(), client.ReceiverIdentity())
}

// AppleTVRemote controls the receiver's active media player over an
// authenticated, remote-only AirPlay session.
type AppleTVRemote struct {
	client    *AirPlayClient
	event     net.Conn
	data      *eventChannel
	uri       string
	headers   map[string]string
	stopWatch func() bool
	stop      chan struct{}
	feedback  chan struct{}
	mrp       remoteProtocol
	closeOnce sync.Once
}

// OpenAppleTVRemote verifies a persistent HAP pairing before opening the
// remote-control DataStream. Pairing never happens implicitly.
func OpenAppleTVRemote(ctx context.Context, target RemoteTarget, store *CredentialStore) (*AppleTVRemote, error) {
	client, key, stopWatch, err := connectRemoteReceiver(ctx, target)
	if err != nil {
		return nil, err
	}
	remote := &AppleTVRemote{
		client: client, stopWatch: stopWatch, stop: make(chan struct{}),
		feedback: make(chan struct{}),
	}
	ready := false
	defer func() {
		if !ready {
			close(remote.feedback)
			remote.Close()
		}
	}()

	saved, err := store.LookupReceiver(key, key)
	if err != nil {
		return nil, err
	}
	if saved == nil {
		saved, err = store.LookupReceiver(target.DeviceID, client.info.DeviceID)
		if err != nil {
			return nil, err
		}
	}
	if !saved.HasPairingCredentials() || !saved.HasReceiverIdentity() || saved.UsesRawPairing() || saved.PairingProtocol == PairingProtocolPIN {
		return nil, errors.New("no authenticated AirPlay pairing; run doubletake remote with the pair command")
	}
	if err := client.RestorePairingCredentials(saved); err != nil {
		return nil, err
	}
	client.pairType = pairingTypeLegacy // AirPlay HAP, HKP 3.
	if err := client.PairVerify(ctx); err != nil {
		return nil, fmt.Errorf("verify remote pairing: %w", err)
	}
	if !client.encrypted {
		return nil, errors.New("remote control requires encrypted HAP verification")
	}

	if err := remote.setup(ctx); err != nil {
		return nil, err
	}
	ready = true
	go remote.keepAlive(ctx)
	return remote, nil
}

func (r *AppleTVRemote) setup(ctx context.Context) error {
	var entropy [20]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return err
	}
	authority := net.JoinHostPort(r.client.sessionPeerHost(), strconv.Itoa(r.client.port))
	r.uri = fmt.Sprintf("rtsp://%s/%d", authority, binary.BigEndian.Uint32(entropy[:4]))
	instance := fmt.Sprintf("%X", entropy[4:12])
	r.headers = map[string]string{
		"DACP-ID": instance, "Client-Instance": instance,
		"Active-Remote": strconv.FormatUint(uint64(binary.BigEndian.Uint32(entropy[12:16])), 10),
	}
	id := uuidToMAC(r.client.PairingID)
	var session struct {
		EventPort int `plist:"eventPort"`
	}
	err := r.setupRequest(map[string]any{
		"isRemoteControlOnly": true, "timingProtocol": "None",
		"name": pairingClientName(), "osName": runtime.GOOS, "model": "doubletake",
		"sourceVersion": airPlaySourceVersion, "sessionUUID": remoteUUID(),
		"deviceID": id, "macAddress": id,
	}, &session)
	if err != nil {
		return fmt.Errorf("remote session SETUP: %w", err)
	}
	if session.EventPort < 1 || session.EventPort > 65535 {
		return fmt.Errorf("invalid remote event port %d", session.EventPort)
	}
	r.event, err = r.client.connectEventChannel(ctx, session.EventPort, nil, nil)
	if err != nil {
		return err
	}
	if err := r.request("RECORD", r.uri); err != nil {
		return fmt.Errorf("remote RECORD: %w", err)
	}

	var seedBytes [8]byte
	if _, err := rand.Read(seedBytes[:]); err != nil {
		return err
	}
	seed := binary.BigEndian.Uint64(seedBytes[:])
	var stream struct {
		Streams []struct {
			DataPort int `plist:"dataPort"`
		} `plist:"streams"`
	}
	err = r.setupRequest(map[string]any{"streams": []map[string]any{{
		"type": 130, "controlType": 2, "clientTypeUUID": remoteClientTypeUUID,
		"channelID": remoteUUID(), "clientUUID": remoteUUID(), "seed": seed,
		"wantsDedicatedSocket": true,
	}}}, &stream)
	if err != nil {
		return fmt.Errorf("remote DataStream SETUP: %w", err)
	}
	if len(stream.Streams) != 1 || stream.Streams[0].DataPort < 1 || stream.Streams[0].DataPort > 65535 {
		return errors.New("receiver did not return a valid remote DataStream port")
	}
	dialer := net.Dialer{Timeout: remoteTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(r.client.sessionPeerHost(), strconv.Itoa(stream.Streams[0].DataPort)))
	if err != nil {
		return fmt.Errorf("open remote DataStream: %w", err)
	}
	r.data, err = newDataStreamChannel(conn, r.client.PairKeys.SharedSecret, seed)
	if err != nil {
		_ = conn.Close()
		return err
	}
	r.mrp.start(r.data, uint64(binary.BigEndian.Uint32(entropy[16:]))|1<<32)
	return r.mrp.initialize(ctx, r.client.PairingID)
}

func (r *AppleTVRemote) setupRequest(request map[string]any, response any) error {
	body, err := plist.Marshal(request, plist.BinaryFormat)
	if err != nil {
		return err
	}
	body, headers, err := r.client.rtspRequest("SETUP", r.uri, "application/x-apple-binary-plist", body, r.headers)
	if err != nil {
		return err
	}
	if session, _, _ := strings.Cut(headers["session"], ";"); session != "" {
		r.headers["Session"] = session
	}
	_, err = plist.Unmarshal(body, response)
	return err
}

func (r *AppleTVRemote) request(method, uri string) error {
	_, _, err := r.client.rtspRequest(method, uri, "", nil, r.headers)
	return err
}

func (r *AppleTVRemote) keepAlive(ctx context.Context) {
	defer close(r.feedback)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.mrp.fail(ctx.Err())
			return
		case <-r.stop:
			return
		case <-r.Done():
			return
		case <-ticker.C:
			timer := time.AfterFunc(remoteTimeout, func() { _ = r.client.Close() })
			err := r.request("POST", "/feedback")
			timer.Stop()
			if err != nil {
				r.mrp.fail(fmt.Errorf("remote keepalive: %w", err))
				return
			}
		}
	}
}

// Done closes when the receiver disconnects or the remote session closes.
func (r *AppleTVRemote) Done() <-chan struct{} { return r.mrp.done }

// Err reports the reason the session ended after Done is closed.
func (r *AppleTVRemote) Err() error { return r.mrp.err }

func (r *AppleTVRemote) Close() {
	r.closeOnce.Do(func() {
		close(r.stop)
		r.stopWatch()
		timer := time.AfterFunc(time.Second, func() { _ = r.client.Close() })
		defer timer.Stop()
		<-r.feedback
		if r.uri != "" {
			_ = r.request("TEARDOWN", r.uri)
		}
		_ = r.client.Close()
		if r.event != nil {
			_ = r.event.Close()
		}
		if r.data != nil {
			r.mrp.fail(net.ErrClosed)
			_ = r.data.conn.Close()
		}
	})
}

func remoteUUID() string { return strings.ToUpper(generateUUID()) }
