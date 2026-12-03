package airplay

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	companionSetupStart  byte = 3
	companionSetupNext   byte = 4
	companionVerifyStart byte = 5
	companionVerifyNext  byte = 6
	companionEncrypted   byte = 8

	companionEvent    = 1
	companionRequest  = 2
	companionResponse = 3

	companionMaxFrame = 1 << 20
	companionService  = "com.apple.tvremoteservices"
)

// CompanionTarget names the Apple TV's Companion Link endpoint. A zero port
// resolves the advertised _companion-link._tcp service for Host.
type CompanionTarget struct {
	Host string
	Port int
}

func (t CompanionTarget) credentialKey() string {
	if addr, err := netip.ParseAddr(t.Host); err == nil {
		return "companion:" + addr.Unmap().String()
	}
	return "companion:" + strings.ToLower(strings.TrimSuffix(t.Host, "."))
}

func (t CompanionTarget) address(ctx context.Context) (string, error) {
	if t.Port != 0 {
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), nil
	}
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	ifaces, traffic, err := airPlayMDNSInterfaces()
	if err != nil {
		return "", err
	}
	if len(ifaces) == 0 {
		return "", errNoAirPlayMDNSInterfaces
	}
	resolver, err := zeroconf.NewResolver(zeroconf.SelectIfaces(ifaces), zeroconf.SelectIPTraffic(traffic))
	if err != nil {
		return "", err
	}
	entries := make(chan *zeroconf.ServiceEntry, 16)
	if err := resolver.Browse(ctx, "_companion-link._tcp", "local.", entries); err != nil {
		return "", err
	}
	zones := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		zones[iface.Index] = iface.Name
	}
	for {
		select {
		case entry, ok := <-entries:
			if ok {
				if addr := companionServiceAddress(t.Host, entry, zones); addr != "" {
					return addr, nil
				}
				continue
			}
		case <-ctx.Done():
		}
		return "", fmt.Errorf("no Companion Link service found for %s; specify -companion-port if known", t.Host)
	}
}

func companionServiceAddress(host string, entry *zeroconf.ServiceEntry, zones map[int]string) string {
	if entry == nil || entry.Port < 1 || entry.Port > 65535 {
		return ""
	}
	zone := zones[entry.ReceivedIfIndex]
	if strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(entry.HostName, ".")) {
		if addr := serviceAddress(entry, zone); addr != "" {
			return net.JoinHostPort(addr, strconv.Itoa(entry.Port))
		}
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		for _, addresses := range [][]net.IP{entry.AddrIPv4, entry.AddrIPv6} {
			for _, advertised := range addresses {
				if !advertised.Equal(net.IP(ip.AsSlice())) {
					continue
				}
				if advertised.IsLinkLocalUnicast() && advertised.To4() == nil {
					if zone == "" || ip.Zone() != "" && ip.Zone() != zone {
						continue
					}
					host = ip.WithZone(zone).String()
				}
				return net.JoinHostPort(host, strconv.Itoa(entry.Port))
			}
		}
	}
	return ""
}

// AppleTVCompanion is an authenticated, sequential command session. A fresh
// session owns its TCP connection and both nonce counters.
type AppleTVCompanion struct {
	conn net.Conn
	stop func() bool

	reader, writer        cipher.AEAD
	readNonce, writeNonce uint64
	xid                   uint64
	sessionID             uint64
	powerState            string
}

func connectCompanion(ctx context.Context, target CompanionTarget) (*AppleTVCompanion, error) {
	address, err := target.address(ctx)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: remoteTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to Companion Link: %w", err)
	}
	return &AppleTVCompanion{
		conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() }), xid: uint64(rand.Uint32() & 0xffff),
	}, nil
}

// PairAppleTVCompanion pairs with the PIN shown on the TV. Its credentials are
// stored independently of AirPlay pairings and scoped to the supplied target.
func PairAppleTVCompanion(ctx context.Context, target CompanionTarget, store *CredentialStore, readPIN func() (string, error)) error {
	c, err := connectCompanion(ctx, target)
	if err != nil {
		return err
	}
	defer c.Close()
	m1 := tlv8EncodeOrdered([]tlv8Item{{tlvMethod, []byte{0}}, {tlvState, []byte{1}}})
	m2, err := exchangePairSetupM1(ctx, func() ([]byte, error) {
		return c.auth(ctx, companionSetupStart, companionSetupNext, 2, m1, companionMap{"_pwTy": 1})
	})
	if err != nil {
		return err
	}
	if len(m2[tlvSalt]) == 0 || len(m2[tlvPublicKey]) == 0 {
		return errors.New("Companion pair-setup M2 omitted the salt or public key")
	}
	pin, err := readPIN()
	if err != nil {
		return err
	}
	if len(pin) != 4 || strings.IndexFunc(pin, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return errors.New("Companion pairing requires the four-digit PIN shown on the Apple TV")
	}
	key, err := hapPairSetupProof(ctx, pin, m2[tlvSalt], m2[tlvPublicKey], false, func(m3 []byte) ([]byte, error) {
		return c.auth(ctx, companionSetupNext, companionSetupNext, 4, m3, companionMap{"_pwTy": 1})
	})
	if err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	id := generateUUID()
	name, err := appendOPACK(nil, companionMap{"name": pairingClientName()})
	if err != nil {
		return err
	}
	const tlvName = 0x11
	identity, err := hapPairSetupIdentity(key, id, &PairKeys{Ed25519Public: pub, Ed25519Private: priv}, true,
		[]tlv8Item{{tlvName, name}}, func(m5 []byte) ([]byte, error) {
			return c.auth(ctx, companionSetupNext, companionSetupNext, 6, m5, companionMap{"_pwTy": 1})
		})
	if err != nil {
		return err
	}
	return store.SavePairing(target.credentialKey(), id, pub, priv, PairingProtocolHAP, identity)
}

func OpenAppleTVCompanion(ctx context.Context, target CompanionTarget, store *CredentialStore) (*AppleTVCompanion, error) {
	saved, err := store.lookup(target.credentialKey())
	if err != nil {
		return nil, err
	}
	if !saved.HasPairingCredentials() || !saved.HasReceiverIdentity() || saved.PairingProtocol != PairingProtocolHAP {
		return nil, errors.New("Apple TV Companion Link is unpaired; run doubletake remote with pair-companion")
	}
	c, err := connectCompanion(ctx, target)
	if err != nil {
		return nil, err
	}
	_, priv := saved.Ed25519Keys()
	identity := &ReceiverIdentity{ID: saved.ReceiverID, PublicKey: saved.ReceiverPublicKey}
	secret, err := hapVerify(ctx, saved.PairingID, priv, identity, false, func(state byte, message []byte) ([]byte, error) {
		if state == 1 {
			return c.auth(ctx, companionVerifyStart, companionVerifyNext, 2, message, companionMap{"_auTy": 4})
		}
		return c.auth(ctx, companionVerifyNext, companionVerifyNext, 4, message, companionMap{})
	})
	if err == nil {
		err = c.enableEncryption(secret)
	}
	if err == nil {
		err = c.startSession(ctx, saved.PairingID)
	}
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open Apple TV Companion Link: %w", err)
	}
	return c, nil
}

func (c *AppleTVCompanion) auth(ctx context.Context, frame, reply, state byte, message []byte, content companionMap) ([]byte, error) {
	content["_pd"] = message
	content["_x"] = c.xid
	c.xid++
	if err := c.deadline(ctx, remoteTimeout); err != nil {
		return nil, err
	}
	if err := c.write(frame, content); err != nil {
		return nil, err
	}
	kind, response, err := c.read()
	if err != nil {
		return nil, err
	}
	if kind != reply {
		return nil, fmt.Errorf("unexpected Companion pairing frame %d", kind)
	}
	if err := companionReplyError(response); err != nil {
		return nil, err
	}
	data, _ := response["_pd"].([]byte)
	tlv := tlv8Decode(data)
	if len(data) == 0 || len(tlv[tlvError]) == 0 && !bytes.Equal(tlv[tlvState], []byte{state}) {
		return nil, fmt.Errorf("Companion pairing response omitted state %d", state)
	}
	return data, nil
}

func (c *AppleTVCompanion) enableEncryption(secret []byte) error {
	var err error
	c.reader, err = chacha20poly1305.New(hkdfSHA512(secret, nil, []byte("ServerEncrypt-main"), chacha20poly1305.KeySize))
	if err != nil {
		return err
	}
	c.writer, err = chacha20poly1305.New(hkdfSHA512(secret, nil, []byte("ClientEncrypt-main"), chacha20poly1305.KeySize))
	return err
}

func (c *AppleTVCompanion) deadline(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	return c.conn.SetDeadline(deadline)
}

func (c *AppleTVCompanion) write(kind byte, message companionMap) error {
	plain, err := appendOPACK(nil, message)
	if err != nil {
		return err
	}
	size := len(plain)
	if c.writer != nil {
		size += c.writer.Overhead()
	}
	if size > companionMaxFrame {
		return errors.New("Companion message exceeds frame limit")
	}
	packet := make([]byte, 4, 4+size)
	packet[0], packet[1], packet[2], packet[3] = kind, byte(size>>16), byte(size>>8), byte(size)
	if c.writer == nil {
		packet = append(packet, plain...)
	} else {
		var nonce [12]byte
		putCompanionNonce(&nonce, c.writeNonce)
		c.writeNonce++
		packet = c.writer.Seal(packet, nonce[:], plain, packet[:4])
	}
	n, err := c.conn.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func (c *AppleTVCompanion) read() (byte, companionMap, error) {
	var header [4]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return 0, nil, err
	}
	size := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if size > companionMaxFrame {
		return 0, nil, errors.New("Companion frame exceeds size limit")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return 0, nil, err
	}
	if size == 0 {
		return header[0], nil, nil
	}
	if c.reader != nil {
		var nonce [12]byte
		putCompanionNonce(&nonce, c.readNonce)
		plain, err := c.reader.Open(payload[:0], nonce[:], payload, header[:])
		if err != nil {
			return 0, nil, fmt.Errorf("authenticate Companion frame: %w", err)
		}
		c.readNonce++
		payload = plain
		if header[0] != companionEncrypted {
			return header[0], nil, nil
		}
	}
	value, err := readOPACK(payload)
	return header[0], value, err
}

func (c *AppleTVCompanion) send(kind int, name string, content companionMap) (uint64, error) {
	id := c.xid
	c.xid++
	return id, c.write(companionEncrypted, companionMap{"_i": name, "_t": kind, "_c": content, "_x": id})
}

func (c *AppleTVCompanion) request(ctx context.Context, name string, content companionMap) (companionMap, error) {
	if err := c.deadline(ctx, remoteTimeout); err != nil {
		return nil, err
	}
	id, err := c.send(companionRequest, name, content)
	if err != nil {
		return nil, fmt.Errorf("send Companion %s: %w", name, err)
	}
	for {
		kind, message, err := c.read()
		if err != nil {
			return nil, fmt.Errorf("read Companion %s: %w", name, err)
		}
		if kind != companionEncrypted {
			continue
		}
		data, _ := message["_c"].(companionMap)
		switch message["_t"] {
		case uint64(companionEvent):
			c.recordEvent(message["_i"], data)
		case uint64(companionResponse):
			if message["_x"] == id {
				return data, companionReplyError(message)
			}
		}
	}
}

type companionRejected string

func (e companionRejected) Error() string { return string(e) }

func companionReplyError(message companionMap) error {
	if text, ok := message["_em"].(string); ok && text != "" {
		return companionRejected(text)
	}
	if code, ok := message["_ec"].(uint64); ok && code != 0 {
		return companionRejected(fmt.Sprintf("Companion error %d", code))
	}
	return nil
}

func (c *AppleTVCompanion) startSession(ctx context.Context, pairingID string) error {
	// Use a stable local Rapport identifier distinct from the receiver's.
	id := sha256.Sum256([]byte(pairingID))
	id[0] = id[0]&0xfe | 0x02
	pubID := net.HardwareAddr(id[:6]).String()
	_, err := c.request(ctx, "_systemInfo", companionMap{
		"_bf": 0, "_cf": 512, "_clFl": 128, "_i": hex.EncodeToString(id[:6]),
		"_idsID": []byte(pairingID), "_pubID": pubID, "_sf": 256, "_sv": "170.18",
		"name": pairingClientName(), "model": "iPhone10,6",
	})
	if err != nil {
		return err
	}
	localID := uint64(rand.Uint32())
	response, err := c.request(ctx, "_sessionStart", companionMap{"_srvT": companionService, "_sid": localID})
	if err != nil {
		return err
	}
	remoteID, ok := response["_sid"].(uint64)
	if !ok || remoteID > math.MaxUint32 {
		return errors.New("Apple TV did not return a valid Companion session ID")
	}
	c.sessionID = remoteID<<32 | localID
	_, err = c.request(ctx, "TVRCSessionStart", companionMap{"ProtocolVersionKey": "1.2"})
	var rejected companionRejected
	if err != nil && !errors.As(err, &rejected) {
		return err
	}
	return nil
}

func (c *AppleTVCompanion) Close() {
	if c.stop() && c.sessionID != 0 {
		// Let tvOS release its application session. The socket close also
		// tears down the session if it has already gone away.
		if err := c.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err == nil {
			_, _ = c.send(companionRequest, "_sessionStop", companionMap{"_srvT": companionService, "_sid": c.sessionID})
		}
	}
	_ = c.conn.Close()
}

func putCompanionNonce(dst *[12]byte, counter uint64) {
	// Companion starts the little-endian counter at byte zero. AirPlay's
	// HAP framing uses a four-byte prefix before its counter instead.
	binary.LittleEndian.PutUint64(dst[:8], counter)
}
