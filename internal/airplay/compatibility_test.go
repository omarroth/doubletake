package airplay

import (
	"errors"
	"reflect"
	"testing"
)

func receiverWithFeatures(bits ...uint) ReceiverInfo {
	var features uint64
	for _, bit := range bits {
		features |= uint64(1) << bit
	}
	return ReceiverInfo{Features: features}
}

func compatibilityForReceiver(info *ReceiverInfo, encrypted, audioEnabled bool) (receiverCompatibility, error) {
	return sessionCompatibility(info, encrypted).withScreenAudio(info, audioEnabled, 0)
}

func mustCompatibility(t *testing.T, info *ReceiverInfo, encrypted bool) receiverCompatibility {
	t.Helper()
	policy, err := compatibilityForReceiver(info, encrypted, true)
	if err != nil {
		t.Fatalf("compatibilityForReceiver: %v", err)
	}
	return policy
}

func TestReceiverCompatibilityUsesIndependentCapabilities(t *testing.T) {
	info := receiverWithFeatures(
		43, // system pairing
		featurePTP,
		featureAudioStreamConnectionSetup,
	)
	info.SourceVersion = "354.54.6"
	info.SupportedFormats = StreamFormats{ScreenStream: FormatMask(screenAudioFormatALAC)}

	got := mustCompatibility(t, &info, true)
	if got.mediaSecurity != mediaSecurityChaCha || got.audioConnections != audioLayoutStreamConnections {
		t.Fatalf("audio policy = security %d/layout %d, want ChaCha/streamConnections", got.mediaSecurity, got.audioConnections)
	}
	if got.audioCodec != AudioCodecALAC {
		t.Fatalf("audio codec = %d, want ALAC", got.audioCodec)
	}
	if got.fairPlayRoots != fairPlayDescriptorOnly {
		t.Fatalf("FairPlay roots = %d, want descriptor-only", got.fairPlayRoots)
	}
}

func TestFeature59OnlyControlsInitialAudioDescriptorLayout(t *testing.T) {
	withFeature := receiverWithFeatures(featureAudioStreamConnectionSetup)
	withoutFeature := receiverWithFeatures()
	coreUtilsWithFeature := receiverWithFeatures(43, featureAudioStreamConnectionSetup)
	coreUtilsWithoutFeature := receiverWithFeatures(43)

	for _, test := range []struct {
		name       string
		info       *ReceiverInfo
		encrypted  bool
		wantLayout audioConnectionLayout
		wantRoots  fairPlayRootPlacement
	}{
		{
			name: "encrypted feature 59",
			info: &withFeature, encrypted: true,
			wantLayout: audioLayoutStreamConnections, wantRoots: fairPlaySessionRoot,
		},
		{
			name:       "plaintext feature 59",
			info:       &withFeature,
			wantLayout: audioLayoutStreamConnections, wantRoots: fairPlaySessionRoot,
		},
		{
			name: "encrypted without feature 59",
			info: &withoutFeature, encrypted: true,
			wantLayout: audioLayoutControlPort, wantRoots: fairPlaySessionRoot,
		},
		{
			name: "CoreUtils with feature 59",
			info: &coreUtilsWithFeature, encrypted: true,
			wantLayout: audioLayoutStreamConnections, wantRoots: fairPlayDescriptorOnly,
		},
		{
			name: "CoreUtils without feature 59",
			info: &coreUtilsWithoutFeature, encrypted: true,
			wantLayout: audioLayoutControlPort, wantRoots: fairPlayDescriptorOnly,
		},
		{
			name:       "unknown receiver",
			wantLayout: audioLayoutControlPort, wantRoots: fairPlaySessionRoot,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := mustCompatibility(t, test.info, test.encrypted)
			if got.audioConnections != test.wantLayout || got.fairPlayRoots != test.wantRoots {
				t.Fatalf("policy = layout %d/roots %d, want %d/%d", got.audioConnections, got.fairPlayRoots, test.wantLayout, test.wantRoots)
			}
		})
	}
}

func TestAudioMediaDataControlRequiresBothFeaturesAndSourceVersion(t *testing.T) {
	capable := receiverWithFeatures(featureAudioStreamConnectionSetup, featureAudioMediaDataControl)
	capable.SourceVersion = "450.1.0"

	for _, test := range []struct {
		name string
		info ReceiverInfo
		want bool
	}{
		{name: "all predicates", info: capable, want: true},
		{name: "newer version", info: func() ReceiverInfo {
			i := capable
			i.SourceVersion = "980.71.1"
			return i
		}(), want: true},
		{name: "version below floor", info: func() ReceiverInfo {
			i := capable
			i.SourceVersion = "450.0.99"
			return i
		}()},
		{name: "missing stream connections", info: func() ReceiverInfo {
			i := capable
			i.Features &^= uint64(1) << featureAudioStreamConnectionSetup
			return i
		}()},
		{name: "missing media data control", info: func() ReceiverInfo {
			i := capable
			i.Features &^= uint64(1) << featureAudioMediaDataControl
			return i
		}()},
		{name: "invalid version", info: func() ReceiverInfo {
			i := capable
			i.SourceVersion = "unknown"
			return i
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := mustCompatibility(t, &test.info, true)
			if got.audioMediaDataControl != test.want {
				t.Fatalf("audioMediaDataControl = %t, want %t", got.audioMediaDataControl, test.want)
			}
		})
	}
}

func TestPTPRequiresCapabilityVersionAndEncryption(t *testing.T) {
	ptp := receiverWithFeatures(featurePTP)
	ptp.SourceVersion = "354.54.6"
	ptp.hasPTPInfo = false
	ptpInfoOnly := receiverWithFeatures()
	ptpInfoOnly.SourceVersion = "980.71.1"
	ptpInfoOnly.hasPTPInfo = true

	for _, test := range []struct {
		name      string
		info      ReceiverInfo
		encrypted bool
		want      string
	}{
		{name: "all predicates", info: ptp, encrypted: true, want: timingProtocolPTP},
		{name: "plaintext", info: ptp, want: timingProtocolNTP},
		{name: "PTPInfo without feature", info: ptpInfoOnly, encrypted: true, want: timingProtocolNTP},
		{name: "feature below version floor", info: func() ReceiverInfo {
			i := ptp
			i.SourceVersion = "354.54.5"
			return i
		}(), encrypted: true, want: timingProtocolNTP},
		{name: "capable third party version", info: func() ReceiverInfo {
			i := ptp
			i.SourceVersion = "377.40.12"
			return i
		}(), encrypted: true, want: timingProtocolPTP},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := test.info.preferredTiming(clockScreen, test.encrypted); got != timingProtocolNTP {
				t.Fatalf("screen timing = %q, want NTP", got)
			}
			if got := test.info.preferredTiming(clockPlayback, test.encrypted); got != test.want {
				t.Fatalf("playback timing = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSupportsPTPSourceVersion(t *testing.T) {
	for _, test := range []struct {
		version string
		want    bool
	}{
		{version: "354.54.5"},
		{version: "354.54.6", want: true},
		{version: "354.55", want: true},
		{version: "355.0", want: true},
		{version: "377.39.99", want: true},
		{version: "377.40", want: true},
		{version: "377.40.0", want: true},
		{version: "377.40.999", want: true},
		{version: "377.41", want: true},
		{version: "980.71.1", want: true},
		{version: ""},
		{version: "354"},
		{version: "354.54.beta"},
		{version: "354.54.6.1"},
	} {
		t.Run(test.version, func(t *testing.T) {
			if got := supportsPTPSourceVersion(test.version); got != test.want {
				t.Fatalf("supportsPTPSourceVersion(%q) = %t, want %t", test.version, got, test.want)
			}
		})
	}
}

func TestSupportsInitialVolume(t *testing.T) {
	featureReceiver := receiverWithFeatures(featureVolumeControl)
	for _, test := range []struct {
		name string
		info *ReceiverInfo
		want bool
	}{
		{name: "nil receiver"},
		{name: "volume feature", info: &featureReceiver, want: true},
		{name: "version below floor", info: &ReceiverInfo{SourceVersion: "120.1.99"}},
		{name: "version at floor", info: &ReceiverInfo{SourceVersion: "120.2.0"}, want: true},
		{name: "newer version", info: &ReceiverInfo{SourceVersion: "377.40.00"}, want: true},
		{name: "invalid version", info: &ReceiverInfo{SourceVersion: "unknown"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := supportsInitialVolume(test.info); got != test.want {
				t.Fatalf("supportsInitialVolume(%+v) = %t, want %t", test.info, got, test.want)
			}
		})
	}
}

func TestScreenAudioCodecUsesAdvertisedFormatMask(t *testing.T) {
	for _, test := range []struct {
		name         string
		mask         uint64
		allowAACELD  bool
		want         AudioCodec
		wantError    error
		wantAnyError bool
	}{
		{name: "missing mask", want: AudioCodecALAC},
		{name: "ALAC", mask: screenAudioFormatALAC, want: AudioCodecALAC},
		{name: "AAC ELD preferred", mask: screenAudioFormatALAC | screenAudioFormatAACELD44100Stereo, allowAACELD: true, want: AudioCodecAACELD},
		{name: "ALAC fallback without AAC encoder", mask: screenAudioFormatALAC | screenAudioFormatAACELD44100Stereo, want: AudioCodecALAC},
		{name: "AAC ELD only", mask: screenAudioFormatAACELD44100Stereo, allowAACELD: true, want: AudioCodecAACELD},
		{name: "AAC ELD unavailable", mask: screenAudioFormatAACELD44100Stereo, wantError: ErrAACELDUnavailable},
		{name: "unsupported advertised mask", mask: 0x800000, wantAnyError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: FormatMask(test.mask)}}
			got, err := screenAudioCodec(info, test.allowAACELD)
			if test.wantError != nil {
				if !errors.Is(err, test.wantError) {
					t.Fatalf("screenAudioCodec error = %v, want %v", err, test.wantError)
				}
				return
			}
			if test.wantAnyError {
				if err == nil {
					t.Fatal("screenAudioCodec succeeded, want error")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("screenAudioCodec = %d, %v, want %d, nil", got, err, test.want)
			}
		})
	}
}

func TestScreenAudioCodecSynthesizesLegacyFormatsFromFeatures(t *testing.T) {
	for _, test := range []struct {
		name     string
		features []uint
		want     AudioCodec
		wantErr  bool
	}{
		{name: "AAC ELD precedes ALAC", features: []uint{featureAudioFormatAACELD44100Stereo, featureAudioFormatALAC44100Stereo}, want: AudioCodecAACELD},
		{name: "AAC ELD", features: []uint{featureAudioFormatAACELD44100Stereo}, want: AudioCodecAACELD},
		{name: "ALAC", features: []uint{featureAudioFormatALAC44100Stereo}, want: AudioCodecALAC},
		{name: "unsupported AAC LC", features: []uint{featureAudioFormatAACLC44100Stereo}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := receiverWithFeatures(test.features...)
			got, err := screenAudioCodec(&info, true)
			if (err != nil) != test.wantErr {
				t.Fatalf("screenAudioCodec error = %v, want error=%t", err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("screenAudioCodec = %d, want %d", got, test.want)
			}
		})
	}

	info := receiverWithFeatures(featureAudioFormatAACELD44100Stereo)
	info.SupportedFormats.ScreenStream = FormatMask(screenAudioFormatALAC)
	if got, err := screenAudioCodec(&info, true); err != nil || got != AudioCodecALAC {
		t.Fatalf("explicit supportedFormats override = %d, %v, want ALAC", got, err)
	}
}

func TestVideoOnlyCompatibilityKeepsAdvertisedAACELDWithoutLocalEncoder(t *testing.T) {
	info := &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: FormatMask(screenAudioFormatAACELD44100Stereo)}}
	policy, err := compatibilityForReceiver(info, false, false)
	if err != nil || policy.audioCodec != AudioCodecAACELD {
		t.Fatalf("video-only compatibility = codec %d, %v, want AAC-ELD", policy.audioCodec, err)
	}
}

func TestRFC2198RedundancyRequiresAdvertisedFeature(t *testing.T) {
	without := receiverWithFeatures()
	without.SupportedFormats.ScreenStream = FormatMask(screenAudioFormatALAC)
	with := receiverWithFeatures(featureRFC2198Redundancy)
	with.SupportedFormats.ScreenStream = FormatMask(screenAudioFormatALAC)
	if mustCompatibility(t, &without, false).audioRFC2198 {
		t.Fatal("RFC 2198 enabled without feature 61")
	}
	if !mustCompatibility(t, &with, false).audioRFC2198 {
		t.Fatal("RFC 2198 disabled with feature 61")
	}
}

func TestMediaDataControlRequiresAdvertisedFeature(t *testing.T) {
	without := receiverWithFeatures(featureAudioStreamConnectionSetup)
	with := receiverWithFeatures(featureAudioStreamConnectionSetup, featureAudioMediaDataControl)
	without.SourceVersion = "450.1.0"
	with.SourceVersion = "450.1.0"
	if mustCompatibility(t, &without, true).audioMediaDataControl {
		t.Fatal("MediaDataControl enabled without feature 60")
	}
	if !mustCompatibility(t, &with, true).audioMediaDataControl {
		t.Fatal("MediaDataControl disabled with feature 60")
	}
}

func TestUnsupportedScreenAudioFormatDoesNotBlockVideoOnlySession(t *testing.T) {
	info := &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}
	policy, err := compatibilityForReceiver(info, false, false)
	if err != nil {
		t.Fatalf("video-only compatibility: %v", err)
	}
	if policy.audioCodec != AudioCodecALAC {
		t.Fatalf("inert video-only audio descriptor codec = %d, want ALAC", policy.audioCodec)
	}
}

func TestMediaSecurityRequiresCoreUtilsCapability(t *testing.T) {
	legacy := receiverWithFeatures(27)
	for _, encrypted := range []bool{false, true} {
		if got := mustCompatibility(t, nil, encrypted); got.mediaSecurity != mediaSecurityLegacyAES || got.fairPlayRoots != fairPlaySessionRoot || got.recordBeforeMediaSetup != !encrypted {
			t.Fatalf("unknown receiver with encrypted=%t selected media policy %+v", encrypted, got)
		}
		if got := mustCompatibility(t, &legacy, encrypted); got.mediaSecurity != mediaSecurityLegacyAES || got.fairPlayRoots != fairPlaySessionRoot || got.recordBeforeMediaSetup != !encrypted {
			t.Fatalf("legacy receiver with encrypted=%t selected media policy %+v", encrypted, got)
		}
	}
	for _, bit := range []uint{38, 43, 46, 48} {
		info := receiverWithFeatures(bit)
		if got := mustCompatibility(t, &info, false); got.mediaSecurity != mediaSecurityLegacyAES || got.fairPlayRoots != fairPlaySessionRoot || !got.recordBeforeMediaSetup {
			t.Fatalf("plaintext capability %d selected media policy %+v", bit, got)
		}
		if got := mustCompatibility(t, &info, true); got.mediaSecurity != mediaSecurityChaCha || got.fairPlayRoots != fairPlayDescriptorOnly || !got.recordBeforeMediaSetup {
			t.Fatalf("encrypted capability %d selected media policy %+v", bit, got)
		}
	}
}

func TestIdentityDoesNotChangeCompatibilityPolicy(t *testing.T) {
	base := receiverWithFeatures(featurePTP, featureAudioStreamConnectionSetup)
	base.SourceVersion = "980.71.1"
	want := mustCompatibility(t, &base, true)

	for _, identity := range []ReceiverInfo{
		{Name: "receiver one", Model: "model one", Manufacturer: "vendor one"},
		{Name: "receiver two", Model: "model two", Manufacturer: "vendor two"},
	} {
		info := base
		info.Name = identity.Name
		info.Model = identity.Model
		info.Manufacturer = identity.Manufacturer
		if got := mustCompatibility(t, &info, true); !reflect.DeepEqual(got, want) {
			t.Fatalf("identity changed compatibility policy: got %+v, want %+v", got, want)
		}
	}
}

func TestHybridAudioDescriptorLayouts(t *testing.T) {
	key := make([]byte, 32)
	legacy := map[string]interface{}{}
	addScreenAudioStreamFields(legacy, key, 6001, audioLayoutControlPort)
	if got := plistInt(legacy["controlPort"]); got != 6001 {
		t.Fatalf("legacy controlPort = %d, want 6001", got)
	}
	if got, _ := legacy["shk"].([]byte); len(got) != len(key) {
		t.Fatalf("legacy shk length = %d, want %d", len(got), len(key))
	}
	if _, ok := legacy["streamConnections"]; ok {
		t.Fatal("legacy audio unexpectedly contains streamConnections")
	}

	modern := map[string]interface{}{"controlPort": int64(1)}
	addScreenAudioStreamFields(modern, key, 6002, audioLayoutStreamConnections)
	if _, ok := modern["controlPort"]; ok {
		t.Fatal("modern audio retained controlPort")
	}
	connections, _ := modern["streamConnections"].(map[string]interface{})
	if len(connections) == 0 {
		t.Fatal("modern audio omitted streamConnections")
	}

	plaintext := map[string]interface{}{}
	addScreenAudioStreamFields(plaintext, nil, 6003, audioLayoutStreamConnections)
	if _, ok := plaintext["shk"]; ok {
		t.Fatal("plaintext streamConnections descriptor unexpectedly contains shk")
	}
	plaintextConnections, _ := plaintext["streamConnections"].(map[string]interface{})
	rtp, _ := plaintextConnections["streamConnectionTypeRTP"].(map[string]interface{})
	if encrypted, ok := rtp["streamConnectionKeyUseStreamEncryptionKey"].(bool); !ok || encrypted {
		t.Fatalf("plaintext streamConnections encryption flag = %#v, want false", rtp["streamConnectionKeyUseStreamEncryptionKey"])
	}
}

func TestRealtimeAudioCodec(t *testing.T) {
	info := ReceiverInfo{}
	if codec, err := realtimeAudioCodec(&info, false); err != nil || codec != AudioCodecALAC {
		t.Fatalf("missing audioStream: %d %v", codec, err)
	}
	info.SupportedFormats.AudioStream = FormatMask(screenAudioFormatALAC | screenAudioFormatAACELD44100Stereo)
	if codec, err := realtimeAudioCodec(&info, true); err != nil || codec != AudioCodecALAC {
		t.Fatalf("mixed formats: %d %v", codec, err)
	}
	info.SupportedAudioFormatsExtended = map[string][]uint64{"audioStream": {24, 64}}
	if codec, err := realtimeAudioCodec(&info, true); err != nil || codec != AudioCodecAACELD {
		t.Fatalf("extended formats: %d %v", codec, err)
	}
	if _, err := realtimeAudioCodec(&info, false); !errors.Is(err, ErrAACELDUnavailable) {
		t.Fatalf("missing encoder: %v", err)
	}
	info.SupportedAudioFormatsExtended["audioStream"] = []uint64{22}
	if _, err := realtimeAudioCodec(&info, true); err == nil {
		t.Fatal("accepted unsupported AAC-LC only")
	}
}

func TestScreenAudioExtendedFormats(t *testing.T) {
	info := &ReceiverInfo{
		SupportedFormats:              StreamFormats{ScreenStream: FormatMask(screenAudioFormatALAC)},
		SupportedAudioFormatsExtended: map[string][]uint64{"audioStream": {24}},
	}
	if got, err := screenAudioCodec(info, true); err != nil || got != AudioCodecALAC {
		t.Fatalf("unrelated extended stream changed screen audio to %v, %v", got, err)
	}
	info.SupportedAudioFormatsExtended["screenStream"] = []uint64{24, 71}
	if info.SupportsAudioFormat("screenStream", screenAudioFormatALAC) || !info.SupportsAudioFormat("screenStream", screenAudioFormatAACELD44100Stereo) {
		t.Fatal("extended screen offer did not replace legacy mask")
	}
	policy, err := sessionCompatibility(info, false).withScreenAudio(info, false, AudioCodecALAC)
	if err != nil || policy.audioCodec != AudioCodecAACELD {
		t.Fatalf("ALAC preference overrode ELD-only offer: %v, %v", policy.audioCodec, err)
	}
	for _, indices := range [][]uint64{{}, {71}} {
		info.SupportedAudioFormatsExtended["screenStream"] = indices
		if _, err := screenAudioCodec(info, true); err == nil {
			t.Fatalf("accepted unsupported extended offer %v", indices)
		}
	}
}

func TestScreenAudioUsesSetupEvents(t *testing.T) {
	base := &ReceiverInfo{SupportedFormats: StreamFormats{ScreenStream: 0x800000}}
	events := &mirrorEvents{}
	update := receiverWithFeatures(featureAudioStreamConnectionSetup, featureAudioMediaDataControl, featureRFC2198Redundancy)
	if err := events.update(map[string]any{
		"features": update.Features, "sourceVersion": "450.1.0",
		"supportedAudioFormatsExtended": map[string][]uint64{"screenStream": {18}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := events.prepare(base); err != nil {
		t.Fatal(err)
	}
	info, err := events.streamInfo(base)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := sessionCompatibility(base, true).withScreenAudio(info, true, 0)
	if err != nil || policy.audioCodec != AudioCodecALAC || policy.audioConnections != audioLayoutStreamConnections || !policy.audioMediaDataControl || !policy.audioRFC2198 {
		t.Fatalf("updated audio policy = %+v, %v", policy, err)
	}
	if err := events.update(map[string]any{"supportedAudioFormatsExtended": map[string][]uint64{"screenStream": {71}}}); err != nil {
		t.Fatal(err)
	}
	latest, err := events.streamInfo(base)
	if err != nil || latest.SupportsAudioFormat("screenStream", screenAudioFormatALAC) || !info.SupportsAudioFormat("screenStream", screenAudioFormatALAC) {
		t.Fatalf("late update failed to preserve independent stream snapshots: %v", err)
	}
}
