package airplay

import (
	"fmt"
	"strconv"
	"strings"
)

type audioConnectionLayout uint8

const (
	audioLayoutControlPort audioConnectionLayout = iota
	audioLayoutStreamConnections
)

type fairPlayRootPlacement uint8

const (
	fairPlayDescriptorOnly fairPlayRootPlacement = iota
	fairPlaySessionRoot
)

type receiverCompatibility struct {
	mediaSecurity          mediaSecurityMode
	recordBeforeMediaSetup bool
	audioConnections       audioConnectionLayout
	audioCodec             AudioCodec
	audioRFC2198           bool
	audioMediaDataControl  bool
	fairPlayRoots          fairPlayRootPlacement
}

const (
	// These bit numbers are AirPlay feature indices, not receiver fingerprints.
	// Feature 41 advertises PTP, feature 59 advertises streamConnections, and
	// feature 60 advertises the audio MediaDataControl performance-report stream.
	featureAudioFormatPCM44100Stereo    uint   = 18
	featureAudioFormatALAC44100Stereo   uint   = 19
	featureAudioFormatAACLC44100Stereo  uint   = 20
	featureAudioFormatAACELD44100Stereo uint   = 21
	featureVolumeControl                uint   = 32
	featurePTP                          uint   = 41
	featureThirdPartyTVFamily           uint   = 49
	featureAudioStreamConnectionSetup   uint   = 59
	featureAudioMediaDataControl        uint   = 60
	featureRFC2198Redundancy            uint   = 61
	minimumPTPSourceVersionMajor               = 354
	minimumPTPSourceVersionMinor               = 54
	minimumPTPSourceVersionPatch               = 6
	minimumMediaDataControlVersionMajor        = 450
	minimumMediaDataControlVersionMinor        = 1
	minimumMediaDataControlVersionPatch        = 0
	minimumInitialVolumeVersionMajor           = 120
	minimumInitialVolumeVersionMinor           = 2
	minimumInitialVolumeVersionPatch           = 0
	screenAudioFormatPCM44100Stereo     uint64 = 0x00000800
	screenAudioFormatALAC               uint64 = 0x00040000
	screenAudioFormatAACLC44100Stereo   uint64 = 0x00400000
	screenAudioFormatAACELD44100Stereo  uint64 = 0x01000000
)

func sessionCompatibility(info *ReceiverInfo, encrypted bool) receiverCompatibility {
	// Apple's apsession_createKeyHolder selects media security from the
	// SupportsCoreUtilsPairingAndEncryption capability. Legacy HKP type 3 can
	// encrypt its control connection while still requiring FairPlay/AES media.
	coreUtilsMedia := encrypted && info.supportsCoreUtilsPairing()
	policy := receiverCompatibility{
		mediaSecurity: mediaSecurityLegacyAES,
		fairPlayRoots: fairPlaySessionRoot,
	}
	// A legacy AES video stream over HAP must receive its keys before RECORD
	// starts the decoder. Other sessions retain their early audio preparation.
	policy.recordBeforeMediaSetup = !encrypted || coreUtilsMedia
	if coreUtilsMedia {
		policy.mediaSecurity = mediaSecurityChaCha
		// CoreUtils media carries its keys in stream descriptors. A legacy key
		// holder shares ekey/eiv at the session root even with encrypted control.
		policy.fairPlayRoots = fairPlayDescriptorOnly
	}

	return policy
}

// Keep the negotiated session keys and RECORD order fixed while resolving
// stream capabilities from the latest receiver information.
func (policy receiverCompatibility) withScreenAudio(info *ReceiverInfo, audioEnabled bool, preferred AudioCodec) (receiverCompatibility, error) {
	audioCodec, err := screenAudioCodec(info, aacELDEncoderAvailable || !audioEnabled)
	if err != nil && audioEnabled {
		return receiverCompatibility{}, err
	}
	if err != nil {
		// A video-only session still creates AirPlay's screen-audio descriptor so
		// legacy receivers reach the same ready state, but no audio packets follow.
		// Keep the historical descriptor value as an inert placeholder rather than
		// rejecting a usable video path for an audio mask it will never consume.
		audioCodec = AudioCodecALAC
	}
	if preferred == AudioCodecALAC && info.SupportsAudioFormat("screenStream", screenAudioFormatALAC) {
		audioCodec = AudioCodecALAC
	}
	policy.audioCodec = audioCodec
	policy.audioConnections = audioLayoutControlPort
	if info == nil {
		return policy, nil
	}

	// Feature 59 specifies streamConnections. It does not select SETUP order;
	// the sender starts control-first and negotiates a legacy media-first
	// sequence only after an explicit protocol rejection.
	if info.HasFeature(featureAudioStreamConnectionSetup) {
		policy.audioConnections = audioLayoutStreamConnections
	}
	// Apple's SupportsAudioMediaDataControl property requires both the
	// streamConnections and MediaDataControl feature bits plus sourceVersion
	// 450.1.0. Keep this independent of receiver identity.
	policy.audioMediaDataControl =
		info.HasFeature(featureAudioStreamConnectionSetup) &&
			info.HasFeature(featureAudioMediaDataControl) &&
			supportsMediaDataControlSourceVersion(info.SourceVersion)
	policy.audioRFC2198 = info.HasFeature(featureRFC2198Redundancy)

	return policy, nil
}

func screenAudioCodec(info *ReceiverInfo, allowAACELD bool) (AudioCodec, error) {
	if info == nil {
		return AudioCodecALAC, nil
	}
	mask, extended := info.streamFormatMask("screenStream", info.effectiveSupportedFormats().ScreenStream)
	if mask == 0 && !extended {
		return AudioCodecALAC, nil
	}
	if mask&screenAudioFormatAACELD44100Stereo != 0 && allowAACELD {
		return AudioCodecAACELD, nil
	}
	if mask&screenAudioFormatALAC != 0 {
		return AudioCodecALAC, nil
	}
	if mask&screenAudioFormatAACELD44100Stereo != 0 {
		return 0, fmt.Errorf("%w: receiver only offers AAC-ELD for screen audio", ErrAACELDUnavailable)
	}
	return 0, fmt.Errorf(
		"receiver advertises unsupported supportedFormats.screenStream mask 0x%x (need ALAC 0x%x or AAC-ELD 0x%x)",
		mask, screenAudioFormatALAC, screenAudioFormatAACELD44100Stereo,
	)
}

type clockUsage uint8

const (
	clockScreen clockUsage = iota
	clockPlayback
)

// endpoint_getPreferredNetworkClockType (AirPlaySender 21H16 and 26A5388g)
// gates PTP by primary usage before checking SupportsPTP. Standalone mirroring
// leaves Apple's enableMirroringPTP setting off, even with screen audio.
// Probing PTP first can strand a receiver in a partial session (issue #88).
func (info *ReceiverInfo) preferredTiming(usage clockUsage, encrypted bool) string {
	if usage == clockPlayback && encrypted && info.supportsPTP() {
		return timingProtocolPTP
	}
	return timingProtocolNTP
}

func (info *ReceiverInfo) supportsPTP() bool {
	return info != nil && info.HasFeature(featurePTP) && supportsPTPSourceVersion(info.SourceVersion)
}

func supportsPTPSourceVersion(sourceVersion string) bool {
	major, minor, patch, ok := parseSourceVersion(sourceVersion)
	if !ok {
		return false
	}
	return compareVersion(
		major, minor, patch,
		minimumPTPSourceVersionMajor,
		minimumPTPSourceVersionMinor,
		minimumPTPSourceVersionPatch,
	) >= 0
}

func supportsMediaDataControlSourceVersion(sourceVersion string) bool {
	major, minor, patch, ok := parseSourceVersion(sourceVersion)
	if !ok {
		return false
	}
	return compareVersion(
		major, minor, patch,
		minimumMediaDataControlVersionMajor,
		minimumMediaDataControlVersionMinor,
		minimumMediaDataControlVersionPatch,
	) >= 0
}

// supportsInitialVolume follows AirPlaySender's SupportsInitialVolume
// property: feature 32 advertises it directly, while receivers at
// SourceVersion 120.2.0 or newer are known to implement GET_PARAMETER volume.
func supportsInitialVolume(info *ReceiverInfo) bool {
	if info == nil {
		return false
	}
	if info.HasFeature(featureVolumeControl) {
		return true
	}
	major, minor, patch, ok := parseSourceVersion(info.SourceVersion)
	if !ok {
		return false
	}
	return compareVersion(
		major, minor, patch,
		minimumInitialVolumeVersionMajor,
		minimumInitialVolumeVersionMinor,
		minimumInitialVolumeVersionPatch,
	) >= 0
}

func parseSourceVersion(sourceVersion string) (major, minor, patch int, ok bool) {
	parts := strings.Split(sourceVersion, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	values := []*int{&major, &minor, &patch}
	for index, part := range parts {
		if part == "" {
			return 0, 0, 0, false
		}
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return 0, 0, 0, false
		}
		*values[index] = value
	}
	return major, minor, patch, true
}

func compareVersion(aMajor, aMinor, aPatch, bMajor, bMinor, bPatch int) int {
	for _, pair := range [][2]int{
		{aMajor, bMajor},
		{aMinor, bMinor},
		{aPatch, bPatch},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}

func (p receiverCompatibility) fairPlayOnSessionRoot() bool {
	return p.fairPlayRoots == fairPlaySessionRoot
}
