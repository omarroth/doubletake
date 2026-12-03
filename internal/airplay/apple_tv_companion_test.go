package airplay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/grandcat/zeroconf"
	"golang.org/x/crypto/chacha20poly1305"
	"howett.net/plist"
)

func TestAppleTVCompanionRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listener := remoteTestListener(t)
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := receiverPairingConfig{
		identifier: "companion-receiver", privateKey: privateKey, pin: "0123", controllers: newReceiverControllerStore(),
	}
	serverDone := make(chan error, 1)
	go func() {
		for _, purpose := range []string{"bad PIN", "pair", "control"} {
			conn, err := listener.Accept()
			if err == nil {
				err = serveCompanionTest(conn, cfg, purpose)
			}
			if err != nil {
				serverDone <- fmt.Errorf("%s: %w", purpose, err)
				return
			}
		}
		serverDone <- nil
	}()
	store, err := NewCredentialStore(filepath.Join(t.TempDir(), "companion.json"))
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	target := CompanionTarget{Host: "127.0.0.1", Port: port}
	if remote, err := OpenAppleTVCompanion(ctx, target, store); err == nil {
		remote.Close()
		t.Fatal("opened an unpaired Companion service")
	}
	if err := PairAppleTVCompanion(ctx, target, store, func() (string, error) { return "9999", nil }); err == nil || store.Len() != 0 {
		t.Fatalf("bad PIN returned %v and saved %d pairings", err, store.Len())
	}
	if err := PairAppleTVCompanion(ctx, target, store, func() (string, error) { return "0123", nil }); err != nil {
		t.Fatal(err)
	}
	remote, err := OpenAppleTVCompanion(ctx, target, store)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if err := remote.SetPower(ctx, true); err != nil {
		t.Fatal(err)
	}
	if state, err := remote.PowerState(ctx); err != nil || state != "awake" {
		t.Fatalf("power status = %q, %v", state, err)
	}
	if err := remote.Swipe(ctx, "left"); err != nil {
		t.Fatal(err)
	}
	if err := remote.Tap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := remote.TypeText(ctx, "Música"); err != nil {
		t.Fatal(err)
	}
	apps, err := remote.Apps(ctx)
	wantApps := []AppleTVApp{{BundleID: "com.apple.TV", Name: "TV"}, {BundleID: "com.example.player", Name: "Player"}}
	if err != nil || !reflect.DeepEqual(apps, wantApps) {
		t.Fatalf("apps = %+v, %v", apps, err)
	}
	if err := remote.Launch(ctx, "com.example.player"); err != nil {
		t.Fatal(err)
	}
	if err := remote.Launch(ctx, "player://library"); err != nil {
		t.Fatal(err)
	}
	if err := remote.SetPower(ctx, false); err != nil {
		t.Fatal(err)
	}
	remote.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func serveCompanionTest(conn net.Conn, cfg receiverPairingConfig, purpose string) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(9 * time.Second))
	wire := &AppleTVCompanion{conn: conn}
	pairing, err := newReceiverPairingState(cfg)
	if err != nil {
		return err
	}
	frames := []byte{3, 4, 4}
	if purpose == "bad PIN" {
		frames = frames[:2]
	}
	if purpose == "control" {
		frames = []byte{5, 6}
	}
	for i, want := range frames {
		kind, m, err := wire.read()
		if err != nil {
			return err
		}
		if kind != want {
			return fmt.Errorf("pairing frame %d = %d, want %d", i, kind, want)
		}
		body, _ := m["_pd"].([]byte)
		var response []byte
		if purpose == "control" {
			if i == 0 && m["_auTy"] != uint64(4) {
				return fmt.Errorf("pair-verify omitted auth type")
			}
			response, err = pairing.pairVerify(body)
			kind = 6
		} else {
			if m["_pwTy"] != uint64(1) {
				return fmt.Errorf("pair-setup omitted PIN type")
			}
			response, err = pairing.pairSetup(body)
			kind = 4
		}
		if err != nil {
			return err
		}
		if err := wire.write(kind, companionMap{"_pd": response}); err != nil {
			return err
		}
	}
	if purpose != "control" {
		return nil
	}
	keys, ok := pairing.sessionKeys()
	if !ok {
		return fmt.Errorf("controller did not verify")
	}
	wire.reader, err = chacha20poly1305.New(hkdfSHA512(keys.sharedSecret, nil, []byte("ClientEncrypt-main"), 32))
	if err != nil {
		return err
	}
	wire.writer, err = chacha20poly1305.New(hkdfSHA512(keys.sharedSecret, nil, []byte("ServerEncrypt-main"), 32))
	if err != nil {
		return err
	}
	return serveCompanionTestControls(wire)
}

func serveCompanionTestControls(wire *AppleTVCompanion) error {
	type command struct {
		name  string
		check companionMap
		reply companionMap
	}
	uuid := bytes.Repeat([]byte{0xac}, 16)
	keyboard, err := plist.Marshal(rtiArchive{
		Top: map[string]any{"sessionUUID": plist.UID(1)}, Objects: []any{"$null", uuid},
	}, plist.BinaryFormat)
	if err != nil {
		return err
	}
	commands := []command{
		{"_systemInfo", companionMap{"_cf": uint64(512)}, nil},
		{"_sessionStart", companionMap{"_srvT": "com.apple.tvremoteservices"}, companionMap{"_sid": 123}},
		{"TVRCSessionStart", companionMap{"ProtocolVersionKey": "1.2"}, nil},
		{"_hidC", companionMap{"_hidC": uint64(13), "_hBtS": uint64(2)}, nil},
		{"_interest", companionMap{"_regEvents": []any{"TVSystemStatus", "SystemStatus"}}, nil},
		{"FetchAttentionState", nil, nil},
		{"_touchStart", companionMap{"_width": 1000.0, "_height": 1000.0}, nil},
		{"_hidT", companionMap{"_tPh": uint64(1), "_cx": uint64(800), "_cy": uint64(500)}, nil},
	}
	for step := 1; step < 8; step++ {
		commands = append(commands, command{"_hidT", companionMap{"_tPh": uint64(3), "_cx": uint64(800 - step*75)}, nil})
	}
	commands = append(commands,
		command{"_hidT", companionMap{"_tPh": uint64(4), "_cx": uint64(200), "_cy": uint64(500)}, nil},
		command{"_touchStop", nil, nil},
		command{"_touchStart", nil, nil},
		command{"_hidC", companionMap{"_hidC": uint64(6), "_hBtS": uint64(1)}, nil},
		command{"_hidC", companionMap{"_hidC": uint64(6), "_hBtS": uint64(2)}, nil},
		command{"_hidT", companionMap{"_tPh": uint64(5)}, nil},
		command{"_touchStop", nil, nil},
		command{"_tiStart", nil, companionMap{"_tiD": keyboard}},
		command{"_tiC", companionMap{"_tiV": uint64(1)}, nil},
		command{"_tiStop", nil, nil},
		command{"FetchLaunchableApplicationsEvent", nil, companionMap{"com.example.player": "Player", "com.apple.TV": "TV"}},
		command{"_launchApp", companionMap{"_bundleID": "com.example.player"}, nil},
		command{"_launchApp", companionMap{"_urlS": "player://library"}, nil},
		command{"_hidC", companionMap{"_hidC": uint64(12), "_hBtS": uint64(2)}, nil},
		command{"_sessionStop", companionMap{"_srvT": "com.apple.tvremoteservices"}, nil},
	)
	var sid uint64
	for _, command := range commands {
		kind, request, err := wire.read()
		if err != nil {
			return fmt.Errorf("read %s: %w", command.name, err)
		}
		if kind != 8 || request["_i"] != command.name {
			return fmt.Errorf("expected encrypted %s, got frame %d %v", command.name, kind, request["_i"])
		}
		content, _ := request["_c"].(companionMap)
		for key, want := range command.check {
			if !reflect.DeepEqual(content[key], want) {
				return fmt.Errorf("%s.%s = %v, want %v", command.name, key, content[key], want)
			}
		}
		if command.name == "_sessionStart" {
			local, _ := content["_sid"].(uint64)
			sid = 123<<32 | local
		}
		if command.name == "_sessionStop" {
			if content["_sid"] != sid {
				return fmt.Errorf("incorrect teardown session ID")
			}
			return nil
		}
		if command.name == "_tiC" {
			var archive rtiArchive
			blob, _ := content["_tiD"].([]byte)
			if _, err := plist.Unmarshal(blob, &archive); err != nil {
				return err
			}
			if archive.Archiver != "RTIKeyedArchiver" || len(archive.Objects) != 8 || archive.Objects[3] != "Música" {
				return fmt.Errorf("unexpected RTI archive %+v", archive)
			}
			if uuidObject, ok := archive.Objects[5].(map[string]any); !ok || !reflect.DeepEqual(uuidObject["NS.uuidbytes"], uuid) {
				return fmt.Errorf("incorrect RTI target UUID")
			}
		}
		if command.name == "_interest" || command.name == "_hidT" || command.name == "_tiC" {
			if request["_t"] != uint64(1) {
				return fmt.Errorf("%s must be sent as an event", command.name)
			}
			continue
		}
		if request["_t"] != uint64(2) {
			return fmt.Errorf("%s must be sent as a request", command.name)
		}
		response := companionMap{"_t": 3, "_x": request["_x"], "_c": command.reply}
		if command.name == "FetchAttentionState" {
			// Some current tvOS versions respond to the subscription rather
			// than the explicit snapshot request.
			response["_em"] = "No request handler"
		}
		if err := wire.write(8, response); err != nil {
			return err
		}
		if command.name == "FetchAttentionState" {
			if err := wire.write(8, companionMap{"_t": 1, "_i": "TVSystemStatus", "_c": companionMap{"state": 3}}); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestCompanionOPACK(t *testing.T) {
	// Literal keys and one shared string reference, followed by a separate
	// truncated reference that must fail cleanly.
	value, err := readOPACK([]byte{0xe2, 0x41, 'a', 0x41, 'x', 0x41, 'b', 0xa1})
	if err != nil || value["a"] != "x" || value["b"] != "x" {
		t.Fatalf("OPACK reference = %v, %v", value, err)
	}
	if _, err := readOPACK([]byte{0xe1, 0x41, 'a', 0xc2, 0x01}); err == nil {
		t.Fatal("accepted a truncated OPACK reference")
	}
	var nonce [12]byte
	putCompanionNonce(&nonce, 0x0102)
	if nonce != [12]byte{2, 1} {
		t.Fatalf("Companion nonce = %x", nonce)
	}
}

func TestCompanionDiscoveryZone(t *testing.T) {
	entry := &zeroconf.ServiceEntry{
		HostName: "Apple-TV.local.", Port: 49153, AddrIPv6: []net.IP{net.ParseIP("fe80::1234")}, ReceivedIfIndex: 5,
	}
	zones := map[int]string{5: "eth0"}
	for _, host := range []string{"Apple-TV.local", "fe80::1234", "fe80::1234%eth0"} {
		if addr := companionServiceAddress(host, entry, zones); addr != "[fe80::1234%eth0]:49153" {
			t.Errorf("%s discovered %q", host, addr)
		}
	}
	if addr := companionServiceAddress("fe80::1234%eth1", entry, zones); addr != "" {
		t.Errorf("discovery crossed interfaces: %s", addr)
	}
}
