package airplay

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"math/big"

	"howett.net/plist"
)

func (c *AirPlayClient) legacyPINStep(ctx context.Context, req map[string]any) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := plist.Marshal(req, plist.BinaryFormat)
	if err != nil {
		return nil, err
	}
	body, err := c.rawRequest("POST", "/pair-setup-pin", "application/x-apple-binary-plist", data)
	if err != nil {
		return nil, err
	}
	var response map[string][]byte
	if _, err = plist.Unmarshal(body, &response); err != nil {
		return nil, err
	}
	return response, nil
}

func (c *AirPlayClient) pairLegacyPIN(ctx context.Context, pin string) error {
	// The same controller identifier is sent during mirroring SETUP.
	user := uuidToMAC(c.sessionID)
	first, err := c.legacyPINStep(ctx, map[string]any{"user": user, "method": "pin"})
	if err != nil {
		return fmt.Errorf("PIN start: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
	if err != nil {
		return err
	}
	proof, err := legacyPINProof(user, pin, first["pk"], first["salt"], a)
	if err != nil {
		return err
	}
	defer clear(proof.key)
	second, err := c.legacyPINStep(ctx, map[string]any{"pk": proof.public, "proof": proof.client})
	if err != nil {
		return fmt.Errorf("PIN proof: %w", err)
	}
	if !hmac.Equal(proof.server, second["proof"]) {
		return fmt.Errorf("%w: invalid PIN receiver proof", ErrReceiverNotAuthenticated)
	}
	key := sha512DeriveKey("Pair-Setup-AES-Key", proof.key)
	iv := sha512DeriveKey("Pair-Setup-AES-IV", proof.key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return err
	}
	iv[len(iv)-1]++
	sealed := gcm.Seal(nil, iv, c.PairKeys.Ed25519Public, nil)
	final, err := c.legacyPINStep(ctx, map[string]any{"epk": sealed[:ed25519.PublicKeySize], "authTag": sealed[ed25519.PublicKeySize:]})
	if err != nil {
		return fmt.Errorf("PIN confirmation: %w", err)
	}
	iv[len(iv)-1]++
	if len(final["epk"]) != ed25519.PublicKeySize || len(final["authTag"]) != gcm.Overhead() {
		return fmt.Errorf("%w: missing PIN identity", ErrReceiverNotAuthenticated)
	}
	peerKey, err := gcm.Open(nil, iv, append(final["epk"], final["authTag"]...), nil)
	if err != nil || (c.receiver.valid() && !bytes.Equal(c.receiver.PublicKey, peerKey)) {
		return fmt.Errorf("%w: PIN receiver identity", ErrReceiverNotAuthenticated)
	}
	previous := c.receiver
	c.receiver = &ReceiverIdentity{PublicKey: ed25519.PublicKey(peerKey)}
	if err := c.rawPairVerify(ctx); err != nil {
		c.receiver = previous
		return fmt.Errorf("PIN pair-verify: %w", err)
	}
	c.pairingProtocol = pairingProtocolPIN
	dbg("[PAIR] legacy PIN receiver verified")
	return nil
}

// RFC 5054 Appendix A, 2048-bit group, generator 2. The original AirPlay
// PIN profile uses SHA-1 and a two-block session key, unlike HAP.
var legacyPINModulus, _ = new(big.Int).SetString(
	"AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CB"+
		"B4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0"+
		"CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740A"+
		"DBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481"+
		"F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDB"+
		"F52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C382"+
		"71AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F"+
		"9E4AFF73", 16)

type pinProof struct{ public, client, server, key []byte }

func legacyPINProof(user, pin string, public, salt []byte, a *big.Int) (*pinProof, error) {
	const width = 256
	if len(public) == 0 || len(public) > width || len(salt) == 0 || len(salt) > 16 || a.Sign() <= 0 || pin == "" {
		return nil, errors.New("invalid legacy PIN exchange parameters")
	}
	N, g := legacyPINModulus, big.NewInt(2)
	B := new(big.Int).SetBytes(public)
	if B.Sign() == 0 || B.Cmp(N) >= 0 {
		return nil, errors.New("invalid PIN receiver public value")
	}
	hash := func(parts ...[]byte) []byte {
		h := sha1.New()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	// SRP-6a uses padded group elements for k and u, but minimal
	// unsigned integers for the two authentication proofs.
	A := new(big.Int).Exp(g, a, N)
	padded := padTo(A.Bytes(), width)
	k := new(big.Int).SetBytes(hash(N.Bytes(), padTo(g.Bytes(), width)))
	u := new(big.Int).SetBytes(hash(padded, padTo(B.Bytes(), width)))
	if u.Sign() == 0 {
		return nil, errors.New("invalid PIN scrambling parameter")
	}
	// The salt may arrive without leading zero octets.
	salt = bytes.TrimLeft(salt, "\x00")
	if len(salt) == 0 {
		return nil, errors.New("invalid PIN salt")
	}
	x := new(big.Int).SetBytes(hash(salt, hash([]byte(user), []byte(":"), []byte(pin))))
	v := new(big.Int).Exp(g, x, N)
	base := new(big.Int).Sub(B, new(big.Int).Mul(k, v))
	exponent := new(big.Int).Add(a, new(big.Int).Mul(u, x))
	secret := new(big.Int).Exp(base, exponent, N).Bytes()
	if len(secret) == 0 {
		return nil, errors.New("invalid PIN shared secret")
	}
	defer clear(secret)
	K := append(hash(secret, []byte{0, 0, 0, 0}), hash(secret, []byte{0, 0, 0, 1})...)
	group := hash(N.Bytes())
	for i, b := range hash(g.Bytes()) {
		group[i] ^= b
	}
	M := hash(group, hash([]byte(user)), salt, A.Bytes(), B.Bytes(), K)
	return &pinProof{public: padded, client: M, server: hash(A.Bytes(), M, K), key: K}, nil
}
