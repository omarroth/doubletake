module doubletake

go 1.25.0

require (
	github.com/aead/chacha20poly1305 v0.0.0-20201124145622-1a5aba2a8b29
	github.com/godbus/dbus/v5 v5.2.2
	github.com/grandcat/zeroconf v1.0.0
	github.com/jfreymuth/pulse v0.1.3
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/crypto v0.31.0
	golang.org/x/sys v0.28.0
	golang.org/x/term v0.27.0
	google.golang.org/protobuf v1.36.11
	howett.net/plist v1.0.1
)

require (
	github.com/aead/chacha20 v0.0.0-20180709150244-8b13a72661da // indirect
	github.com/aead/poly1305 v0.0.0-20180717145839-3fee0db0b635 // indirect
	github.com/cenkalti/backoff v2.2.1+incompatible // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/miekg/dns v1.1.62 // indirect
	golang.org/x/mod v0.22.0 // indirect
	golang.org/x/net v0.33.0 // indirect
	golang.org/x/sync v0.10.0 // indirect
	golang.org/x/tools v0.28.0 // indirect
)

// Preserve the receiving interface for IPv6 link-local DNS-SD addresses (grandcat/zeroconf#117).
replace github.com/grandcat/zeroconf v1.0.0 => github.com/jclab-joseph/zeroconf v0.0.0-20231207120421-09af95e78527
