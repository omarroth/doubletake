package airplay

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/grandcat/zeroconf"
)

func TestConsumeAirPlayEntriesCancellationDoesNotWaitForChannelClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entries := make(chan *zeroconf.ServiceEntry)
	done := make(chan error, 1)
	go func() {
		done <- consumeAirPlayEntries(ctx, entries, nil, nil, nil)
	}()

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("consumeAirPlayEntries() error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("consumeAirPlayEntries() waited for the result channel to close after cancellation")
	}
}

func TestConsumeAirPlayEntriesReportsParsedDevices(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry, 1)
	entry := zeroconf.NewServiceEntry("Living\\ Room", "_airplay._tcp", "local.")
	entry.Port = 7000
	entry.AddrIPv4 = []net.IP{net.ParseIP("192.0.2.10")}
	entry.Text = []string{"deviceid=AA:BB:CC:DD:EE:FF", "model=AppleTV14,1"}
	entries <- entry

	devices := make(chan AirPlayDevice, 1)
	done := make(chan error, 1)
	go func() {
		done <- consumeAirPlayEntries(ctx, entries, nil, nil, func(device AirPlayDevice) {
			devices <- device
		})
	}()

	select {
	case device := <-devices:
		if device.Name != "Living Room" || device.IP != "192.0.2.10" || device.Model != "AppleTV14,1" {
			t.Fatalf("reported device = %+v", device)
		}
		cancel()
	case <-time.After(time.Second):
		t.Fatal("consumeAirPlayEntries() did not report the parsed device")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("consumeAirPlayEntries() error = %v, want context cancellation", err)
	}
}

func TestIsAirPlayMDNSInterface(t *testing.T) {
	tests := []struct {
		name    string
		iface   net.Interface
		hasIPv4 bool
		hasIPv6 bool
		want    bool
	}{
		{
			name:    "ethernet with usable ipv4",
			iface:   testInterface("enp0s31f6", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			hasIPv4: true,
			want:    true,
		},
		{
			name:    "wifi with usable ipv6",
			iface:   testInterface("wlan0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			hasIPv6: true,
			want:    true,
		},
		{
			name:    "down interface",
			iface:   testInterface("eth0", net.FlagBroadcast|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:    "loopback interface",
			iface:   testInterface("lo", net.FlagUp|net.FlagLoopback|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:    "point to point tunnel",
			iface:   testInterface("ppp0", net.FlagUp|net.FlagPointToPoint|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:    "bluetooth pan interface",
			iface:   testInterface("bnep0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:    "bluetooth interface",
			iface:   testInterface("bt0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:    "docker bridge interface",
			iface:   testInterface("docker0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			hasIPv4: true,
			want:    false,
		},
		{
			name:  "no usable addresses",
			iface: testInterface("eth0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast),
			want:  false,
		},
		{
			name:    "no multicast support",
			iface:   testInterface("eth0", net.FlagUp|net.FlagBroadcast),
			hasIPv4: true,
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isAirPlayMDNSInterface(tt.iface, tt.hasIPv4, tt.hasIPv6); got != tt.want {
				t.Fatalf("isAirPlayMDNSInterface() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMDNSAddressFamilies(t *testing.T) {
	tests := []struct {
		name     string
		addrs    []net.Addr
		wantIPv4 bool
		wantIPv6 bool
	}{
		{
			name:     "private ipv4 is usable",
			addrs:    []net.Addr{testIPNet("192.168.1.25")},
			wantIPv4: true,
		},
		{
			name:     "unique local ipv6 is usable",
			addrs:    []net.Addr{testIPNet("fd00::25")},
			wantIPv6: true,
		},
		{
			name:     "link local IPv6 supports scoped mDNS",
			addrs:    []net.Addr{testIPNet("169.254.1.2"), testIPNet("fe80::1")},
			wantIPv6: true,
		},
		{
			name:  "loopback and unspecified addresses are ignored",
			addrs: []net.Addr{testIPNet("127.0.0.1"), testIPNet("::"), testIPNet("0.0.0.0")},
		},
		{
			name:     "mixed addresses keep usable families",
			addrs:    []net.Addr{testIPNet("fe80::1"), testIPNet("10.0.0.5"), testIPNet("fd12::5")},
			wantIPv4: true,
			wantIPv6: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotIPv4, gotIPv6 := mdnsAddressFamilies(tt.addrs)
			if gotIPv4 != tt.wantIPv4 || gotIPv6 != tt.wantIPv6 {
				t.Fatalf("mdnsAddressFamilies() = (%v, %v), want (%v, %v)", gotIPv4, gotIPv6, tt.wantIPv4, tt.wantIPv6)
			}
		})
	}
}

func TestMDNSTrafficMatchesEligibleInterfaceAddressFamilies(t *testing.T) {
	ifaces := []struct {
		iface   net.Interface
		hasIPv4 bool
		hasIPv6 bool
	}{
		{iface: testInterface("eth0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast), hasIPv4: true},
		{iface: testInterface("wlan0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast), hasIPv6: true},
		{iface: testInterface("bnep0", net.FlagUp|net.FlagBroadcast|net.FlagMulticast), hasIPv4: true},
	}

	var traffic zeroconf.IPType
	for _, candidate := range ifaces {
		if !isAirPlayMDNSInterface(candidate.iface, candidate.hasIPv4, candidate.hasIPv6) {
			continue
		}
		if candidate.hasIPv4 {
			traffic |= zeroconf.IPv4
		}
		if candidate.hasIPv6 {
			traffic |= zeroconf.IPv6
		}
	}

	if traffic != zeroconf.IPv4AndIPv6 {
		t.Fatalf("traffic = %v, want %v", traffic, zeroconf.IPv4AndIPv6)
	}
}

func TestUnescapeDNSName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "escaped punctuation",
			in:   "Living\\ Room\\ \\(2\\)",
			want: "Living Room (2)",
		},
		{
			name: "utf8 apostrophe encoded as decimal bytes",
			in:   "Emily\\226\\128\\153s MacBook Pro",
			want: "Emily’s MacBook Pro",
		},
		{
			name: "simple ascii apostrophe remains literal",
			in:   "Emily\\'s MacBook Pro",
			want: "Emily's MacBook Pro",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unescapeDNSName(tt.in); got != tt.want {
				t.Fatalf("unescapeDNSName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseFeaturesUsesLowThenHighWireOrder(t *testing.T) {
	if got, want := parseFeatures("0x89ABCDEF,0x01234567"), uint64(0x0123456789abcdef); got != want {
		t.Fatalf("parseFeatures() = 0x%x, want 0x%x", got, want)
	}
	if got, want := parseFeatures("0x1e5a7ffff7"), uint64(0x1e5a7ffff7); got != want {
		t.Fatalf("single-word parseFeatures() = 0x%x, want 0x%x", got, want)
	}
	if got := parseFeatures("not-a-feature-mask"); got != 0 {
		t.Fatalf("invalid parseFeatures() = 0x%x, want 0", got)
	}
}

func TestParseServiceEntryPreservesCapabilityAdvertisement(t *testing.T) {
	entry := zeroconf.NewServiceEntry("Living\\ Room\\ TV", "_airplay._tcp", "local.")
	entry.Port = 7000
	entry.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.124")}
	entry.Text = []string{
		"deviceid=46:7F:F0:39:E3:D8",
		"fex=1d9/St5/Fzw4oY7cDg",
		"features=0x4A7FDFD5,0x3C177FDE",
		"flags=0x18644",
		"model=AppleTV14,1",
		"protovers=1.1",
		"pi=92a5af57-631f-4453-8eb2-d90aa0558dea",
		"psi=447FF039-E3D8-4828-A804-3A60F64DBFCA",
		"pk=9d6c6f7b96fd15faad5b840fca30d2399daae390a7855ce7cd85fff2c604af0e",
		"srcvers=980.77.2",
		"osvers=27.0",
		"vv=1",
	}

	device := parseServiceEntry(entry, nil)
	if device == nil {
		t.Fatal("parseServiceEntry returned nil")
	}
	if device.Name != "Living Room TV" || device.IP != "192.168.1.124" || device.Port != 7000 {
		t.Fatalf("address fields = %+v", device)
	}
	if device.Model != "AppleTV14,1" || device.DeviceID != "46:7F:F0:39:E3:D8" {
		t.Fatalf("identity fields = %+v", device)
	}
	if device.SourceVersion != "980.77.2" || device.ProtocolVersion != "1.1" || device.VV != 1 {
		t.Fatalf("version fields = %+v", device)
	}
	if device.PI != "92a5af57-631f-4453-8eb2-d90aa0558dea" || device.PSI != "447FF039-E3D8-4828-A804-3A60F64DBFCA" {
		t.Fatalf("pairing identifiers = %+v", device)
	}
	if device.Features != 0x3c177fde4a7fdfd5 || device.Flags != 0x18644 {
		t.Fatalf("legacy features/status = (0x%x, 0x%x)", device.Features, device.Flags)
	}
	if device.FEX != "1d9/St5/Fzw4oY7cDg" || device.FeaturesEx.Low64() != device.Features {
		t.Fatalf("extended features = %q/%x", device.FEX, []byte(device.FeaturesEx))
	}
	if !device.HasFeature(99) {
		t.Fatal("extended feature bit 99 was not preserved")
	}
	if device.RawTXT["osvers"] != "27.0" || device.RawTXT["fex"] != device.FEX {
		t.Fatalf("raw TXT = %#v", device.RawTXT)
	}
}

func TestFeatureSetSupportsBitsBeyondLegacyMask(t *testing.T) {
	features, err := decodeFeatureSet("AAAAAAAAAAAI") // bit 67 in little-endian wire order
	if err != nil {
		t.Fatal(err)
	}
	if features.Has(66) || !features.Has(67) {
		t.Fatalf("decoded feature bits = %x", []byte(features))
	}
}

func testInterface(name string, flags net.Flags) net.Interface {
	return net.Interface{Name: name, Flags: flags}
}

func testIPNet(ip string) *net.IPNet {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		panic("invalid test IP: " + ip)
	}
	bits := 128
	if parsed.To4() != nil {
		bits = 32
	}
	return &net.IPNet{
		IP:   parsed,
		Mask: net.CIDRMask(bits, bits),
	}
}

func TestSupportsFairPlaySAP(t *testing.T) {
	rokuFeatures := uint64(0x38bcf46007f8ad0)
	if (&ReceiverInfo{Features: rokuFeatures}).SupportsFairPlaySAP() {
		t.Fatalf("Roku feature mask unexpectedly advertises FPSAP")
	}
	if (&AirPlayDevice{Features: rokuFeatures}).SupportsFairPlaySAP() {
		t.Fatalf("Roku discovery feature mask unexpectedly advertises FPSAP")
	}

	withFairPlay := rokuFeatures | FeatureFPSAP25
	if !(&ReceiverInfo{Features: withFairPlay}).SupportsFairPlaySAP() {
		t.Fatalf("ReceiverInfo with FPSAP bit did not advertise FairPlay SAP")
	}
	if !(&AirPlayDevice{Features: withFairPlay}).SupportsFairPlaySAP() {
		t.Fatalf("AirPlayDevice with FPSAP bit did not advertise FairPlay SAP")
	}
}

func TestSupportsScreenUsesMirroringFeatureNotRotation(t *testing.T) {
	if !(&AirPlayDevice{Features: FeatureScreen}).SupportsScreen() {
		t.Fatal("screen-mirroring feature was not recognized")
	}
	if (&AirPlayDevice{Features: FeatureScreenRotate}).SupportsScreen() {
		t.Fatal("screen-rotation-only feature was mistaken for screen mirroring")
	}
}

func TestSupportsTransientPairingUsesModernFeatureBits(t *testing.T) {
	for _, bit := range []uint64{FeatureSystemPairing, FeatureTransientPairing} {
		if !(&ReceiverInfo{Features: bit}).SupportsTransientPairing() {
			t.Fatalf("ReceiverInfo feature bit 0x%x did not advertise transient pairing", bit)
		}
		if !(&AirPlayDevice{Features: bit}).SupportsTransientPairing() {
			t.Fatalf("AirPlayDevice feature bit 0x%x did not advertise transient pairing", bit)
		}
	}

	// Bit 19 was previously (and incorrectly) treated as transient pairing.
	if (&ReceiverInfo{Features: 1 << 19}).SupportsTransientPairing() {
		t.Fatal("legacy bit 19 unexpectedly advertises transient pairing")
	}
	if (*ReceiverInfo)(nil).SupportsTransientPairing() {
		t.Fatal("nil ReceiverInfo advertises transient pairing")
	}
}

func TestCoreUtilsPairingCapabilityIsIndependentOfThirdPartyBits(t *testing.T) {
	const rokuFeatures = uint64(0x38bcf46007f8ad0)

	tests := []struct {
		name     string
		features uint64
		want     bool
	}{
		{name: "system pairing", features: FeatureSystemPairing, want: true},
		{name: "transient pairing", features: FeatureTransientPairing, want: true},
		{name: "CoreUtils pairing", features: 1 << 38, want: true},
		{name: "HomeKit access control", features: 1 << 46, want: true},
		{name: "legacy pairing", features: 1 << 27},
		{name: "Roku-advertised capabilities", features: rokuFeatures, want: true},
		{name: "third-party bit 26 with modern bits", features: 1<<26 | FeatureSystemPairing | FeatureTransientPairing, want: true},
		{name: "third-party bit 51 with modern bits", features: 1<<51 | FeatureSystemPairing | FeatureTransientPairing, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (&ReceiverInfo{Features: tt.features}).supportsCoreUtilsPairing(); got != tt.want {
				t.Fatalf("supportsCoreUtilsPairing() = %v, want %v", got, tt.want)
			}
			wantLegacyProbe := tt.features&featureThirdPartyReceiverMask != 0 || !tt.want
			if got := (&ReceiverInfo{Features: tt.features}).PrefersLegacyPairing(); got != wantLegacyProbe {
				t.Fatalf("PrefersLegacyPairing() = %v, want %v", got, wantLegacyProbe)
			}
		})
	}

	if (*ReceiverInfo)(nil).supportsCoreUtilsPairing() {
		t.Fatal("nil ReceiverInfo supports CoreUtils pairing")
	}
}

func TestDiscoveryKeepsAirPlayAndRAOPServiceCapabilitiesSeparate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	screen := make(chan *zeroconf.ServiceEntry)
	audio := make(chan *zeroconf.ServiceEntry)
	updates := make(chan AirPlayDevice, 3)
	go consumeAirPlayEntries(ctx, screen, audio, nil, func(device AirPlayDevice) { updates <- device })

	next := func(entries chan<- *zeroconf.ServiceEntry, entry *zeroconf.ServiceEntry) AirPlayDevice {
		t.Helper()
		select {
		case entries <- entry:
		case <-ctx.Done():
			t.Fatal("mDNS consumer stopped before reading the entry")
		}
		select {
		case device := <-updates:
			return device
		case <-ctx.Done():
			t.Fatal("mDNS consumer did not report the entry")
			return AirPlayDevice{}
		}
	}

	ap := zeroconf.NewServiceEntry("Display", "_airplay._tcp", "local.")
	ap.AddrIPv4, ap.Port = []net.IP{net.ParseIP("192.0.2.1")}, 7000
	ap.Text = []string{"deviceid=12:34:56:78:AB:CD", "pk=display-key", "features=0x480"}
	raop := zeroconf.NewServiceEntry("12345678ABCD@Display", "_raop._tcp", "local.")
	raop.AddrIPv4, raop.Port = ap.AddrIPv4, 5000
	raop.Text = []string{"pk=audio-key", "cn=1", "et=0", "am=Speaker"}
	only := next(audio, raop)
	if !only.RAOPOnly || only.Name != "Display" || only.Port != 5000 || only.Model != "Speaker" || only.PK != "" {
		t.Fatalf("RAOP-only announcement: %+v", only)
	}

	both := next(screen, ap)
	if both.RAOPOnly || both.UsesClassicRAOP() || both.Port != 7000 || both.PK != "display-key" ||
		both.RAOP == nil || both.RAOP.Port != 5000 || both.RAOP.TXT["pk"] != "audio-key" {
		t.Fatalf("combined announcement: %+v", both)
	}

	other := zeroconf.NewServiceEntry("12345678ABCD@Display", "_raop._tcp", "local.")
	other.AddrIPv4, other.Port = []net.IP{net.ParseIP("192.0.2.2")}, 5001
	if device := next(audio, other); !device.RAOPOnly || device.Port != 5001 {
		t.Fatalf("merged addresses based on advertised ID alone: %+v", device)
	}
}

func TestRAOPDiscoveredBeforeScreen(t *testing.T) {
	entry := zeroconf.NewServiceEntry("12345678ABCD@Display", "_raop._tcp", "local.")
	entry.AddrIPv4, entry.Port = []net.IP{net.ParseIP("192.0.2.1")}, 5000
	for _, tc := range []struct {
		ft        string
		audioOnly bool
	}{
		{"0x527FFEE6,0x0", false},
		{"0x80", false},
		{"0x400,0x0", true},
		{"0x100", true},
		{"invalid", true},
		{"", true},
	} {
		entry.Text = []string{"ft=" + tc.ft}
		dev := parseRAOPServiceEntry(entry, nil)
		if dev.UsesAudioOnly() != tc.audioOnly || dev.UsesClassicRAOP() != tc.audioOnly {
			t.Errorf("ft=%q: audio-only = %v, want %v", tc.ft, dev.UsesAudioOnly(), tc.audioOnly)
		}
		if !dev.RAOPOnly || dev.Features != 0 || dev.AudioOnlyPort() != 5000 || dev.SupportsAirPlay2Audio() {
			t.Errorf("ft=%q changed service identity or audio capabilities: %+v", tc.ft, dev)
		}
	}
	entry.Text = []string{"ft=0x80"}
	first := *parseRAOPServiceEntry(entry, nil)
	later := AirPlayDevice{Name: first.Name, IP: first.IP, DeviceID: first.DeviceID, Port: 7000, Features: FeatureAudio}
	devices, _ := UpdateDiscoveredDevices([]AirPlayDevice{first}, later)
	if len(devices) != 1 || devices[0].Port != 7000 || devices[0].RAOPOnly || !devices[0].UsesAudioOnly() || devices[0].AudioOnlyPort() != 5000 {
		t.Fatalf("later AirPlay record should take precedence and preserve the separate audio port: %+v", devices)
	}
}

func TestDiscoveryCombinesTwoServiceIDsForOneSpeaker(t *testing.T) {
	screenEntry := zeroconf.NewServiceEntry("Kitchen", "_airplay._tcp", "local.")
	screenEntry.HostName, screenEntry.Port = "kitchen.local.", 7000
	screenEntry.AddrIPv6 = []net.IP{net.ParseIP("2001:db8::1")}
	screenEntry.Text = []string{"deviceid=12:34:56:78:AB:CD", "features=0x400"}
	audioEntry := zeroconf.NewServiceEntry("0123456789ab@Kitchen", "_raop._tcp", "local.")
	audioEntry.HostName, audioEntry.Port = "KITCHEN.local.", 5000
	audioEntry.AddrIPv4 = []net.IP{net.ParseIP("192.0.2.1")}
	audioEntry.Text = []string{"et=0", "cn=1"}
	screen := *parseServiceEntry(screenEntry, nil)
	audio := *parseRAOPServiceEntry(audioEntry, nil)

	for _, order := range [][2]AirPlayDevice{{screen, audio}, {audio, screen}} {
		devices, index := UpdateDiscoveredDevices([]AirPlayDevice{order[0]}, order[1])
		if len(devices) != 1 || index != 0 {
			t.Fatalf("speaker shown more than once: %+v", devices)
		}
		device := devices[0]
		if device.RAOPOnly || !device.UsesClassicRAOP() || device.DeviceID != screen.DeviceID ||
			device.RAOP.DeviceID != audio.DeviceID || device.RAOP.IP != audio.IP {
			t.Fatalf("combined advertisement: %+v", device)
		}
		devices, index = UpdateDiscoveredDevices(devices, audio)
		if len(devices) != 1 || index != 0 || devices[0].DeviceID != screen.DeviceID {
			t.Fatalf("repeated RAOP advertisement replaced the AirPlay record: %+v", devices)
		}
	}

	audio.HostName = "other.local."
	devices, _ := UpdateDiscoveredDevices([]AirPlayDevice{screen}, audio)
	if len(devices) != 2 {
		t.Fatalf("merged two devices with the same display name: %+v", devices)
	}
}

func TestDiscoveryPreservesLinkLocalIPv6Interface(t *testing.T) {
	entry := zeroconf.NewServiceEntry("Speaker", "_airplay._tcp", "local.")
	entry.Port = 7000
	entry.AddrIPv6 = []net.IP{net.ParseIP("fe80::1234")}
	entry.ReceivedIfIndex = 7
	zones := map[int]string{3: "eth0", 7: "wlan0"}
	if device := parseServiceEntry(entry, zones); device == nil || device.IP != "fe80::1234%wlan0" {
		t.Fatalf("scoped receiver = %+v", device)
	}
	if device := parseServiceEntry(entry, nil); device != nil {
		t.Fatalf("advertised a link-local receiver without a usable scope: %+v", device)
	}
	entry.AddrIPv6 = append(entry.AddrIPv6, net.ParseIP("fd00::1234"))
	if device := parseServiceEntry(entry, zones); device == nil || device.IP != "fd00::1234" {
		t.Fatalf("did not prefer the routable address: %+v", device)
	}
}

func TestDiscoveryKeepsDistinctReceiversWithoutIDs(t *testing.T) {
	first := AirPlayDevice{Name: "Display", HostName: "display-one.local.", IP: "192.0.2.1", Port: 7000}
	second := AirPlayDevice{Name: "Display", HostName: "display-two.local.", IP: "192.0.2.2", Port: 7000}
	if devices, _ := UpdateDiscoveredDevices([]AirPlayDevice{first}, second); len(devices) != 2 {
		t.Fatalf("merged separate addresses with no receiver ID: %+v", devices)
	}
}

func TestDirectAudioUsesMediaProtocolWithSupportedTiming(t *testing.T) {
	device := AirPlayDevice{
		Port: 7000, Features: 1<<featureUnifiedMedia | FeatureTransientPairing,
		RAOP: &RAOPAdvertisement{Port: 5000},
	}
	if device.AudioOnlyPort() != 7000 || !device.UsesAudioOnly() {
		t.Fatalf("expected the AirPlay 2 media endpoint: %+v", device)
	}
	device.Features |= 1 << featurePTP
	if device.AudioOnlyPort() != 7000 || !device.UsesAudioOnly() {
		t.Fatalf("expected the AirPlay 2 endpoint for PTP media: %+v", device)
	}
	device.Features &^= 1 << featureUnifiedMedia
	if device.AudioOnlyPort() != 5000 {
		t.Fatalf("expected the classic endpoint for non-unified media: %+v", device)
	}
	device.Features |= FeatureScreen
	if device.UsesAudioOnly() {
		t.Fatal("a display must keep mirroring by default")
	}
}
