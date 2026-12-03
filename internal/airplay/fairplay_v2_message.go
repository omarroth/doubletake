package airplay

import (
	"encoding/hex"
	"fmt"
)

// FairPlay v2 uses the same AES round operations as v3, but none of its four
// cipher modes shares v3's round material. Each mode also has its own masks
// around the block transform and feedback chain.
type fairplayV2MessageCipher struct {
	inputMask  [16]byte
	outputMask [16]byte
	chainMask  [16]byte
	roundKeys  [11][16]byte
}

// encryptFairPlayV2Message encrypts the 128-byte SAP body carried after the
// two-byte v2 mode marker in an FPLY message.
func encryptFairPlayV2Message(mode byte, plaintext, encrypted []byte) error {
	if int(mode) >= len(fairplayV2MessageCiphers) {
		return fmt.Errorf("unsupported FairPlay v2 mode %d", mode)
	}
	if len(plaintext) != 128 || len(encrypted) != 128 {
		return fmt.Errorf("FairPlay v2 message body lengths are %d and %d, want 128", len(plaintext), len(encrypted))
	}

	cipher := &fairplayV2MessageCiphers[mode]
	var previousOutput [16]byte
	for block := 0; block < 8; block++ {
		start := block * 16
		var state [16]byte
		for i := range state {
			state[i] = plaintext[start+i] ^ cipher.inputMask[i]
			if block > 0 {
				state[i] ^= previousOutput[i] ^ cipher.chainMask[i]
			}
		}
		encryptFairPlayV2MessageBlock(&state, &cipher.roundKeys)
		previousOutput = state
		for i := range state {
			encrypted[start+i] = state[i] ^ cipher.outputMask[i]
		}
	}
	return nil
}

// decryptFairPlayV2Message is the inverse of encryptFairPlayV2Message.
func decryptFairPlayV2Message(mode byte, encrypted, plaintext []byte) error {
	if int(mode) >= len(fairplayV2MessageCiphers) {
		return fmt.Errorf("unsupported FairPlay v2 mode %d", mode)
	}
	if len(encrypted) != 128 || len(plaintext) != 128 {
		return fmt.Errorf("FairPlay v2 message body lengths are %d and %d, want 128", len(encrypted), len(plaintext))
	}

	cipher := &fairplayV2MessageCiphers[mode]
	var previousOutput [16]byte
	for block := 0; block < 8; block++ {
		start := block * 16
		var state [16]byte
		for i := range state {
			state[i] = encrypted[start+i] ^ cipher.outputMask[i]
		}
		currentOutput := state
		decryptFairPlayV2MessageBlock(&state, &cipher.roundKeys)
		for i := range state {
			plaintext[start+i] = state[i] ^ cipher.inputMask[i]
			if block > 0 {
				plaintext[start+i] ^= previousOutput[i] ^ cipher.chainMask[i]
			}
		}
		previousOutput = currentOutput
	}
	return nil
}

func encryptFairPlayV2MessageBlock(state *[16]byte, roundKeys *[11][16]byte) {
	xorAESRoundKey(state, &roundKeys[0])
	for i := range state {
		state[i] = forwardAESSBox[state[i]]
	}
	aesShiftRows(state)
	for round := 1; round < 10; round++ {
		aesMixColumns(state)
		xorAESRoundKey(state, &roundKeys[round])
		for i := range state {
			state[i] = forwardAESSBox[state[i]]
		}
		aesShiftRows(state)
	}
	xorAESRoundKey(state, &roundKeys[10])
}

func decryptFairPlayV2MessageBlock(state *[16]byte, roundKeys *[11][16]byte) {
	xorAESRoundKey(state, &roundKeys[10])
	for round := 9; round > 0; round-- {
		inverseAESShiftRows(state)
		for i := range state {
			state[i] = inverseAESSBox[state[i]]
		}
		xorAESRoundKey(state, &roundKeys[round])
		inverseAESMixColumns(state)
	}
	inverseAESShiftRows(state)
	for i := range state {
		state[i] = inverseAESSBox[state[i]]
	}
	xorAESRoundKey(state, &roundKeys[0])
}

var fairplayV2MessageCiphers = func() (out [4]fairplayV2MessageCipher) {
	inputMasks := [4]string{
		"00000000000000000000000000000000",
		"00000000000000000000000000000000",
		"080e315dccc14e78902754d816da4138",
		"00000000000000000000000000000000",
	}
	outputMasks := [4]string{
		"d722a1baaa108af5c0d80b3cffed93e1",
		"4b668f57a903869dffdc7812b5703ec5",
		"bcb74bb1ceddd35e09c82a73e66376ee",
		"03e94bd912af458dc77af251726c16a5",
	}
	chainMasks := [4]string{
		"30e1e44faa036e66ded238dec605203a",
		"756eb00fe6fa0ea3b6f08b77fc724627",
		"1b5a6354a4f25931778ed005bc0f72e4",
		"6a6360e5e0c5eda4760f48d55e809284",
	}
	roundKeys := [4]string{
		"523263286e2de137049c00832cd65607" +
			"0628a0846816a5207280964167be739d" +
			"aaa7fe01c2b15b21b031cd60d78fbefd" +
			"dd09aa0f1fb8f12eaf893c4e780682b3" +
			"ba1ac7b3a5a2369d0a2b0ad3722d8860" +
			"72de17f3d77c216edd572bbdaf7aa3dd" +
			"88d4d68a5fa8f7e482ffdc592d857f84" +
			"5f06895200ae7eb68251a2efafd4dd6b" +
			"97c7f62b9769889d15382a72baecf719" +
			"42af22dfd5c6aa42c0fe80307a127729" +
			"6a7826bfc28ca7b268baa64b2d9d49bf",
		"d5a9ce40a0f13f2229f9fc95e08eec56" +
			"8e837ccb618bcbd7015ec427a8d25093" +
			"39d0a009585b6bde5905aff9f1d7ff6a" +
			"33c6a2a86b9dc9763298668fc34f99e5" +
			"bf287b86d4b5b2f0e62dd47f25624d9a" +
			"05cbc3b9d17e71493753a5361231e8ac" +
			"e2505270332e2339047d860f164c6ea3" +
			"8bcf5837b8e17b0ebc9cfd01aad093a2" +
			"7b13629bc3f219957f6ee494d5be7736" +
			"cee667980d147e0d727a9a99a7c4edaf" +
			"afd5919340a4e654640182428969293a",
		"86989d3be7920dc2f5e37fd5f61124af" +
			"7494da7735e813a22e6ac2d994cda344" +
			"cb9ec155fe76d2f7d01c102e44d1b36a" +
			"f1f3c34e0f8511b9df9901979b48b2fd" +
			"abc4975aa44186e37bd88774e0903589" +
			"db5230bb7f13b65804cb312ce45b04a5" +
			"c2a036d2bdb3808ab978b1a65d23b503" +
			"a4754d9e19c6cd14a0be7cb2fd9dc9b1" +
			"7aa885ca636e48dec3d0346c3e4dfddd" +
			"82fc4478e1920ca6224238ca1c0fc517" +
			"7eedff55ed156b1c0842aafbfbe63371",
		"48cb53065e61a30ea823779991ed11e3" +
			"5c6b5d40f0605667e9369b7a54370eb8" +
			"c4c0316034a06707dd96fc7d89a1f2c5" +
			"f24997c7c6e9f0c01b7f0cbd92defe78" +
			"e7f22b88211bdb483a64d7f5a8ba298d" +
			"0357764a224cad0218287af7b092537a" +
			"6cbaacad4ef601af56de7b58e64c2822" +
			"058e3f234b783e8c1da645d4fbea6df6" +
			"02b27d2c49ca43a0546c0674af866b82" +
			"5dcd6e5514072df5406b2b81efed4003" +
			"3d2d5e53386c7df2add2e1aff7294558",
	}

	decode := func(name string, mode int, encoded string, destination []byte) {
		decoded, err := hex.DecodeString(encoded)
		if err != nil || len(decoded) != len(destination) {
			panic(fmt.Sprintf("invalid FairPlay v2 %s for mode %d", name, mode))
		}
		copy(destination, decoded)
	}
	for mode := range out {
		decode("input mask", mode, inputMasks[mode], out[mode].inputMask[:])
		decode("output mask", mode, outputMasks[mode], out[mode].outputMask[:])
		decode("chain mask", mode, chainMasks[mode], out[mode].chainMask[:])
		decodedKeys, err := hex.DecodeString(roundKeys[mode])
		if err != nil || len(decodedKeys) != len(out[mode].roundKeys)*16 {
			panic(fmt.Sprintf("invalid FairPlay v2 round keys for mode %d", mode))
		}
		for round := range out[mode].roundKeys {
			copy(out[mode].roundKeys[round][:], decodedKeys[round*16:(round+1)*16])
		}
	}
	return out
}()
