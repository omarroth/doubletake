package airplay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/grandcat/zeroconf"
)

// Opt in because this uses the real mDNS group and port, restricted to lo.
func TestMulticastDiscoveryTwoRooms(t *testing.T) {
	if os.Getenv("DOUBLETAKE_TEST_MDNS_LOOPBACK") != "1" {
		t.Skip("set DOUBLETAKE_TEST_MDNS_LOOPBACK=1 to run multicast discovery on loopback")
	}
	loop, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	interfaces := []net.Interface{*loop}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for i := 1; i <= 2; i++ {
		name := fmt.Sprintf("DoubletakeRoom%d", i)
		address := []string{fmt.Sprintf("127.0.0.%d", i)}
		for _, record := range []struct {
			instance, service, txt string
			port                   int
		}{
			{name, "_airplay._tcp", fmt.Sprintf("deviceid=02:00:00:00:00:0%d", i), 7000 + i},
			{fmt.Sprintf("02000000000%d@%s", i, name), "_raop._tcp", "am=Speaker", 5000 + i},
		} {
			server, err := zeroconf.RegisterProxy(record.instance, record.service, "local.", record.port, name, address, []string{record.txt}, interfaces)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Shutdown()
		}
	}
	found := make(map[string]AirPlayDevice)
	err = browseAirPlayOnInterfaces(ctx, interfaces, zeroconf.IPv4, func(d AirPlayDevice) {
		if d.RAOPOnly || d.RAOP == nil || (d.Name != "DoubletakeRoom1" && d.Name != "DoubletakeRoom2") {
			return
		}
		found[d.Name] = d
		if len(found) == 2 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("discovery ended with %v, found %+v", err, found)
	}
	for i := 1; i <= 2; i++ {
		d := found[fmt.Sprintf("DoubletakeRoom%d", i)]
		if d.IP != fmt.Sprintf("127.0.0.%d", i) || d.Port != 7000+i || d.RAOP.IP != d.IP || d.RAOP.Port != 5000+i || d.RAOP.DeviceID != d.DeviceID {
			t.Fatalf("incorrect endpoints for room %d: %+v, RAOP %+v", i, d, d.RAOP)
		}
	}
}
