package airplay

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"howett.net/plist"
)

func TestLegacyPINProof(t *testing.T) {
	// Independent SRP-6a client vector (srptools, AirPlay session-key profile).
	a := new(big.Int).SetBytes(bytes.Repeat([]byte{0xab}, 32))
	salt := bytes.Repeat([]byte{0x55}, 16)
	public := bytes.Repeat([]byte{0x4d}, 256)
	proof, err := legacyPINProof("00:11:22:33:44:55", "0123", public, salt, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(proof.public) != 256 ||
		fmt.Sprintf("%x", proof.client) != "cd0ebea34d8e035c89e1b3f9f6e03ea16f741bf7" ||
		fmt.Sprintf("%x", proof.server) != "babf0ff3f64d2a5b3245ba45e12474435f6673a6" ||
		fmt.Sprintf("%x", proof.key) != "a726652ebdfb68f0795e9d454ddc15e01ea205669bd944e524feea86f1f47776ad28cf789ebada14" {
		t.Fatal("unexpected SRP proof or session key")
	}
	for _, bad := range [][]byte{nil, {0}, legacyPINModulus.Bytes(), make([]byte, 257)} {
		if _, err := legacyPINProof("user", "0123", bad, salt, a); err == nil {
			t.Error("accepted invalid receiver public value")
		}
	}
	for _, bad := range [][]byte{nil, {0}, make([]byte, 17)} {
		if _, err := legacyPINProof("user", "0123", public, bad, a); err == nil {
			t.Error("accepted invalid salt")
		}
	}
}

func TestLegacyPINNegotiation(t *testing.T) {
	const legacy = 1 << 27
	for _, tc := range []struct {
		name     string
		features uint64
		status   int
		body     []byte
		fallback bool
	}{
		{"empty M2", legacy, 200, nil, true},
		{"unsupported format", legacy, 415, nil, true},
		{"authentication refused", legacy, 401, nil, false},
		{"bad code", legacy, 200, tlv8EncodeOrdered([]tlv8Item{{Tag: tlvError, Value: []byte{2}}}), false},
		{"no legacy capability", 0, 415, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, peer := newPairingNegotiationPipe(t)
			defer conn.Close()
			defer peer.Close()
			client := &AirPlayClient{conn: conn, info: &ReceiverInfo{Features: tc.features}, sessionID: generateUUID()}
			done := make(chan error, 1)
			go func() { done <- client.PairWithCode(t.Context(), "0123") }()
			reader := bufio.NewReader(peer)
			exchange := func(uri string, status int, body []byte) {
				req, err := readRTSPTestRequest(reader)
				if err != nil || req.uri != uri {
					t.Fatalf("expected %s, got %s (%v)", uri, req.uri, err)
				}
				if err := writeRTSPTestResponse(peer, status, nil, body); err != nil {
					t.Fatal(err)
				}
			}
			exchange("/pair-setup", tc.status, tc.body)
			if tc.fallback {
				send := func(fields map[string][]byte) {
					data, err := plist.Marshal(fields, plist.BinaryFormat)
					if err != nil {
						t.Fatal(err)
					}
					exchange("/pair-setup-pin", 200, data)
				}
				send(map[string][]byte{"pk": bytes.Repeat([]byte{0x4d}, 256), "salt": bytes.Repeat([]byte{0x55}, 16)})
				send(map[string][]byte{"proof": make([]byte, 20)})
			}
			if err := requireNoPairingFallback(reader, peer); err != nil {
				t.Fatal(err)
			}
			err := <-done
			if err == nil || tc.fallback && !errors.Is(err, ErrReceiverNotAuthenticated) || client.ReceiverIdentity() != nil || client.PairingProtocol() != PairingProtocolUnknown {
				t.Fatalf("unverified enrollment returned %v, protocol %q", err, client.PairingProtocol())
			}
		})
	}
}

func TestLegacyPINCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	store, err := NewCredentialStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receiver, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SavePairing("device", generateUUID(), pub, priv, PairingProtocolPIN, &ReceiverIdentity{PublicKey: receiver}); err != nil {
		t.Fatal(err)
	}
	store, err = NewCredentialStore(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := store.Lookup("device")
	client := &AirPlayClient{}
	if err = client.RestorePairingCredentials(saved); err != nil {
		t.Fatal(err)
	}
	if client.PairingProtocol() != PairingProtocolPIN || !saved.HasReceiverIdentity() || saved.UsesRawPairing() || !bytes.Equal(client.receiver.PublicKey, receiver) {
		t.Fatal("saved legacy PIN identity was not preserved")
	}
	if AfterSavedPairing(saved, func() error { return ErrReceiverNotAuthenticated }) != SavedPairingRefuse {
		t.Fatal("receiver identity failure permitted retry")
	}
	saved.ReceiverPublicKey = nil
	if AfterSavedPairing(saved, nil) != SavedPairingPairWithCode {
		t.Fatal("PIN enrollment cannot fall back to anonymous setup")
	}
}
