package airplay

import (
	"bytes"
	"testing"
)

func TestFPSAPV2SessionAppleHandshake(t *testing.T) {
	sender := mustDecodeHexFP(
		"000184522b57e41168dea9a4e13294e6883c9c89963caf2db4d2c924f149d4c" +
			"029633abac87447adb1a79bf22d0995425dda5cb2e66fb88b8a63f03532c307" +
			"c1612cef5e5e3cef3299d854a0bdafb68fe21257e8b85b3d51243c27d035b89" +
			"be6731924a4d3c04ab902e96170748be699b680d7e618bafc168c6ad29a3327" +
			"2954")
	m2 := mustDecodeHexFP(
		"46504c590201020000000082020210aa74af856e08e4edee79177326246d0756" +
			"494f1250d51338dbbee842e06d220db234def0cd8fdddca9930c2aa37241a021" +
			"2ef85076dc60b6dd5f49db0e06aacadfd39447c828ad71fda65eb407c7bdbc6" +
			"faafa86538fc0041acdf86862be069bbb75e521da8b20f5ae50e57c47c99b86" +
			"0592a09eab354a73c69556a969c608")
	wantM3 := mustDecodeHexFP(
		"46504c590201030000000098028f1a9cff9b5507f10dc0fcff339eca1a67aa4e" +
			"d7556ea081752f8beebfd2673454762c4db9ceb2d754d30e4e88f16f4ceaca67" +
			"f51c3b6bb5741524bca8a330f16e4d1eca614985c3ad9765a2fa7c99ceddc29" +
			"5e247a6afc24ebc9ee1f7973e3043a5b671c0a33895ea496a6098639114dd5e" +
			"deda3d7d0b656b2db06bbc7d805e9a6548a7a12e4a03de0430551810b58b3a" +
			"b107426784ff")
	m4 := mustDecodeHexFP("46504c590201040000000014a7a12e4a03de0430551810b58b3ab107426784ff")

	session, err := newFPSAPV2Session(bytes.NewReader(sender[2:]), 2)
	if err != nil {
		t.Fatal(err)
	}
	wantM1 := mustDecodeHexFP("46504c590201010000000004020002bb")
	if got := session.message1(); !bytes.Equal(got, wantM1) {
		t.Fatalf("v2 m1 = %x, want %x", got, wantM1)
	}
	gotM3, err := session.exchangeM3(m2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotM3, wantM3) {
		t.Fatalf("v2 m3 = %x, want %x", gotM3, wantM3)
	}
	if err := session.confirmM4(m4); err != nil {
		t.Fatalf("confirm Apple v2 m4: %v", err)
	}
	var rawKey [16]byte
	for i := range rawKey {
		rawKey[i] = byte(i)
	}
	mask := mustDecodeHexFP("ccf15737e496774c0ffaf65bf567a1c6")
	wrapped, err := session.wrapKey(rawKey, bytes.NewReader(mask))
	if err != nil {
		t.Fatal(err)
	}
	wantWrapped := mustDecodeHexFP(
		"46504c59010201000000003c00000000ccf15737e496774c0ffaf65bf567a1c6" +
			"000000100bed89519a7aaee8fe37269d8da0325abe453205d7d8cf91641fc7a22" +
			"c52e852e58a5fc9")
	if !bytes.Equal(wrapped[:], wantWrapped) {
		t.Fatalf("v2 wrapped key = %x, want intercepted Apple record %x", wrapped, wantWrapped)
	}
	m4[12] ^= 1
	if err := session.confirmM4(m4); err == nil {
		t.Fatal("accepted a modified v2 M4")
	}
	if _, err := session.wrapKey(rawKey, bytes.NewReader(mask)); err == nil {
		t.Fatal("wrapped a key after rejecting confirmation")
	}
}

func TestFairPlayVersionSelection(t *testing.T) {
	for _, tc := range []struct {
		et       string
		override int
		want     int
	}{
		{"", FairPlayAuto, FairPlayV3},
		{"0,3,5", FairPlayAuto, FairPlayV3},
		{"0, 3", FairPlayAuto, FairPlayV2},
		{"0,3,5", FairPlayV2, FairPlayV2},
		{"0,3", FairPlayV3, FairPlayV3},
	} {
		client := NewAirPlayClientForDevice(AirPlayDevice{
			RAOP: &RAOPAdvertisement{TXT: map[string]string{"et": tc.et}},
		})
		client.SetFairPlayVersion(tc.override)
		if got := client.preferredFairPlayVersion(); got != tc.want {
			t.Errorf("FairPlay version for et=%q and override=%d is %d, want %d", tc.et, tc.override, got, tc.want)
		}
	}
}

func TestFPSAPV2Message1SelectsMode(t *testing.T) {
	for mode := byte(0); mode < 4; mode++ {
		session, err := newFPSAPV2Session(bytes.NewReader(make([]byte, 126)), mode)
		if err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
		want := mustDecodeHexFP("46504c590201010000000004020000bb")
		want[14] = mode
		if got := session.message1(); !bytes.Equal(got, want) {
			t.Errorf("mode %d m1 = %x, want %x", mode, got, want)
		}
	}
	if _, err := newFPSAPV2Session(bytes.NewReader(make([]byte, 126)), 4); err == nil {
		t.Fatal("newFPSAPV2Session accepted unsupported mode 4")
	}
}

func TestFairPlayV2MessageAppleOracleVectors(t *testing.T) {
	zero := make([]byte, 128)
	pattern := make([]byte, 128)
	for i := range pattern {
		pattern[i] = byte(i)
	}
	tests := []struct {
		name      string
		mode      byte
		plaintext []byte
		want      string
	}{
		{
			name:      "mode 0 zero",
			mode:      0,
			plaintext: zero,
			want: "f2ea47372ed49f8bd77f804ac853c9b438483a7ed6d899de6acaee802cf7b5b7" +
				"19b189ce403cc51bd519b791fd11293ed94701c2d402eaa6816bcdc23744a0c5" +
				"284a0090e433c329c3b72f9278d907839f7fb78a2fc4f7dbd5eecf50287f9bf" +
				"673445d3212f46b1e1c044ed7a75c7cfdec395e4d940afe01f7b4d3eb52d26ca5",
		},
		{
			name:      "mode 0 pattern",
			mode:      0,
			plaintext: pattern,
			want: "1e543a0bc9a4a6f6f6b664c562bf9f352b6630c6818a5830b2487d2521d82e25" +
				"e26e2b8263aea8e39da2f6bc4bae7c646de0a77c23abdc4a36189fef34adf25f" +
				"112199bf85c1cc889b5eded0cf1ae15bb7f1f87e9b1191710ee25ea25388e92c" +
				"bf18972f95c6b67214abe6538b6758b9d5b0dc372f53cd8deeb761f44484fd32",
		},
		{
			name:      "mode 1 zero",
			mode:      1,
			plaintext: zero,
			want: "e46f4c7ddab8208ee82a08994d4ae797e1460e21cf6aee310fded400cfee03e2" +
				"8958d878ff407395b13337e65a5ba5249b3dcce7f1e8600752bf86e81fd7098f" +
				"eaaefaecc4c9ca93930af908cf592aa0858723995391cdbdee66df152db04a497" +
				"f40a64c4671b395ecbc066a82d400c9ed763866345826a493707ce476242b8d",
		},
		{
			name:      "mode 1 pattern",
			mode:      1,
			plaintext: pattern,
			want: "e90f9880d4ddb007e6958b9a09b45217cde67649f2a3e8ced5b2e719f5f6b2b1" +
				"615e5dcd8c223c9b6773b7a2c802f1062da5d22ca268110d000f6b430bba522a" +
				"1680082198f9fbe4778fbec14436c0fa6a1ef717857c34cee46214187ec69c933" +
				"aabb02ecaf073a3f393847697a9c34112f0239726c005dabfe38d2252562657",
		},
		{
			name:      "mode 2 zero",
			mode:      2,
			plaintext: zero,
			want: "a798489aa2ef20a3dd62e3f1dc3a6ecf130849fe367c18a8e7c80781f238c628" +
				"96fdaafa26779fda5fb1ef24c8b7ac5b5faf7a3a810e59e55c66e59c6010028f" +
				"ce8a08aa5776eb34ff1430df07a7c92b83ee08c6b8a608fea5af190938b5a60d" +
				"d5a7736ff04f7d5d0fdd236c82e3ea3aff61224a2c75e1ffb7645dc71cf1fb50",
		},
		{
			name:      "mode 2 pattern",
			mode:      2,
			plaintext: pattern,
			want: "4356a5913aac5cdd84968d5fb21a365d35b024f4487f6543aad6b1e2b210c89a" +
				"72d939fb74df061e088760f1a72a933464a75e5f54e9b55a88719976d1e1c898" +
				"77e64fd178ed5d7ba749745e024599b429ae6b0a4de63bf2d60bc2f9ce7881e8" +
				"e48317a1460eca01fe9f85d5b61bf72a1d34d8a6fc0f06a11a3178e7dd2941fe",
		},
		{
			name:      "mode 3 zero",
			mode:      3,
			plaintext: zero,
			want: "097b4fb80d3adb7e6ead2001134487e9aa3d5d5320ea72a5a28baf4ce06899a6" +
				"a2a558dda7419e55578beb7f35c3640fe96b18bd9367f4c1baf48a866d3a036a" +
				"f4a6090d142b57589be4ca0336df126552828b5f6d91f8119545a4156457320c" +
				"032287d1cec75ab437acef52fdcf2284583a849d4a7b4a5c705e7982fe941f44",
		},
		{
			name:      "mode 3 pattern",
			mode:      3,
			plaintext: pattern,
			want: "ec7d91c3f1e635f544e98613f39f54f0af468b39921a02f57a44bce90f50ee2c" +
				"71652d29b730b6ccb49b0b6a1c8de527b27808c55b116219ee476cda901c8684" +
				"0f0205f834a50d128ad22ad591525152842d9eba0235b47a4cebe47f11642518b" +
				"a2045421468fb8718077137cefba4c62745ab2f438f0c757d5da8a2a899f8c8",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			want := mustDecodeHexFP(test.want)
			encrypted := make([]byte, 128)
			if err := encryptFairPlayV2Message(test.mode, test.plaintext, encrypted); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encrypted, want) {
				t.Fatalf("encrypted body = %x, want %x", encrypted, want)
			}

			decrypted := make([]byte, 128)
			if err := decryptFairPlayV2Message(test.mode, encrypted, decrypted); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decrypted, test.plaintext) {
				t.Fatalf("decrypted body = %x, want %x", decrypted, test.plaintext)
			}
		})
	}
}
