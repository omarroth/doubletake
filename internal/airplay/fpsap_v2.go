package airplay

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
)

// fpsapV2Session holds the legacy selector-2 exchange and wrapping state.
type fpsapV2Session struct {
	localSAP  [128]byte
	remoteSAP [128]byte
	m3        [164]byte
	mode      byte
	hasM3     bool
	confirmed bool
}

func newFPSAPV2Session(entropy io.Reader, mode byte) (*fpsapV2Session, error) {
	if int(mode) >= len(fairplayV2MessageCiphers) {
		return nil, fmt.Errorf("unsupported v2 mode %d", mode)
	}
	session := &fpsapV2Session{mode: mode}
	session.localSAP[1] = 1
	if _, err := io.ReadFull(entropy, session.localSAP[2:]); err != nil {
		return nil, fmt.Errorf("initialize local v2 SAP: %w", err)
	}
	return session, nil
}

func (session *fpsapV2Session) message1() []byte {
	m1 := newFPSAPV2Record(1, 4)
	copy(m1[12:], []byte{0x02, 0x00, session.mode, 0xbb})
	return m1
}

func (session *fpsapV2Session) exchangeM3(m2 []byte) ([]byte, error) {
	session.hasM3 = false
	session.confirmed = false
	if err := validateFPSAPV2Record(m2, 2, 130); err != nil {
		return nil, fmt.Errorf("invalid v2 m2: %w", err)
	}
	if m2[12] != 2 {
		return nil, fmt.Errorf("invalid v2 m2 payload marker %d", m2[12])
	}
	mode := m2[13]
	if int(mode) >= len(fairplayV2MessageCiphers) {
		return nil, fmt.Errorf("v2 m2 selected unsupported mode %d", mode)
	}
	if mode != session.mode {
		return nil, fmt.Errorf("v2 m2 selected mode %d after m1 requested %d", mode, session.mode)
	}

	m3 := newFPSAPV2Record(3, 152)
	m3[12] = mode
	copy(m3[13:16], fpsapM3Label[:])
	if err := encryptFairPlayV2Message(mode, session.localSAP[:], m3[16:144]); err != nil {
		return nil, fmt.Errorf("encrypt v2 m3 SAP: %w", err)
	}
	if err := decryptFairPlayV2Message(mode, m2[14:142], session.remoteSAP[:]); err != nil {
		return nil, fmt.Errorf("decrypt v2 m2 SAP: %w", err)
	}
	tail := fairPlayV2Confirmation(session.localSAP, session.remoteSAP)
	copy(m3[144:], tail[:])
	copy(session.m3[:], m3)
	session.hasM3 = true
	return append([]byte(nil), m3...), nil
}

func (session *fpsapV2Session) confirmM4(m4 []byte) error {
	session.confirmed = false
	if !session.hasM3 {
		return fmt.Errorf("v2 m3 has not been generated")
	}
	if err := validateFPSAPV2Record(m4, 4, 20); err != nil {
		return err
	}
	if !hmac.Equal(m4[12:], session.m3[144:]) {
		return fmt.Errorf("v2 m4 confirmation does not match m3")
	}
	session.confirmed = true
	return nil
}

// wrapKey emits the inverse of the UxPlay FairPlay v2 receiver's unwrap.
func (session *fpsapV2Session) wrapKey(key [16]byte, entropy io.Reader) ([72]byte, error) {
	var record [72]byte
	if !session.confirmed {
		return record, fmt.Errorf("v2 exchange is not confirmed")
	}
	copy(record[:8], "FPLY\x01\x02\x01\x00")
	binary.BigEndian.PutUint32(record[8:12], 60)
	if _, err := io.ReadFull(entropy, record[16:32]); err != nil {
		return record, fmt.Errorf("generate v2 key mask: %w", err)
	}
	binary.BigEndian.PutUint32(record[32:36], 16)

	wrap := md5.New()
	wrap.Write([]byte("#l*GY&cqnwo*&5sd"))
	wrap.Write(session.localSAP[:])
	wrap.Write(session.remoteSAP[:])
	wrap.Write([]byte("57bv&%niulqpdg3z"))
	block, err := aes.NewCipher(wrap.Sum(nil))
	if err != nil {
		return record, err
	}
	var masked [16]byte
	for i := range masked {
		masked[i] = key[i] ^ record[16+i]
	}
	block.Encrypt(record[56:], masked[:])

	macKey := deriveFairPlayV2MACKey(session.localSAP, session.remoteSAP)
	mac := hmac.New(sha1.New, macKey[:])
	mac.Write(record[:36])
	mac.Write(key[:])
	copy(record[36:56], mac.Sum(nil))
	return record, nil
}

func deriveFairPlayV2MACKey(sender, receiver [128]byte) (key [20]byte) {
	hash := sha1.New()
	hash.Write([]byte("asdiuAD8AKA9a>/?"))
	hash.Write(sender[:])
	hash.Write(receiver[:])
	hash.Write([]byte("!D4H&2*203kjgha9"))
	copy(key[:], hash.Sum(nil))
	return key
}

func fairPlayV2Confirmation(sender, receiver [128]byte) (confirmation [20]byte) {
	key := deriveFairPlayV2MACKey(sender, receiver)
	mac := hmac.New(sha1.New, key[:])
	mac.Write([]byte{2, 2})
	copy(confirmation[:], mac.Sum(nil))
	return confirmation
}

func validateFPSAPV2Record(record []byte, messageType byte, payloadLength int) error {
	wantLength := 12 + payloadLength
	if len(record) != wantLength {
		return fmt.Errorf("length %d, want %d", len(record), wantLength)
	}
	if !bytes.Equal(record[:4], []byte("FPLY")) {
		return fmt.Errorf("invalid magic %x", record[:4])
	}
	if record[4] != 2 || record[5] != 1 || record[6] != messageType || record[7] != 0 {
		return fmt.Errorf("invalid v2 version/type %x", record[4:8])
	}
	if got := int(binary.BigEndian.Uint32(record[8:12])); got != payloadLength {
		return fmt.Errorf("declared payload length %d, want %d", got, payloadLength)
	}
	return nil
}

func newFPSAPV2Record(messageType byte, payloadLength int) []byte {
	record := make([]byte, 12+payloadLength)
	copy(record[:4], "FPLY")
	copy(record[4:8], []byte{2, 1, messageType, 0})
	binary.BigEndian.PutUint32(record[8:12], uint32(payloadLength))
	return record
}
