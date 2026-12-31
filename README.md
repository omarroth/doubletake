<img src="cast/icon-128.png" alt="" width="72">

# DoubleTake Cast

A Linux tray app that uses your TV as an extra monitor over AirPlay. It wraps
[doubletake](https://github.com/omarroth/doubletake), which is built in, so
there is nothing else to download.

- Use the TV as an extra display, or copy a screen you already have.
- Adjust bitrate, frame rate, resolution, buffer and encoder.
- Connect, mute and disconnect from the tray icon.

## Install

For CachyOS, Arch and other Arch-based systems. Run this as your normal user:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/void4121/DoubleTake-Cast/main/install.sh)
```

Then open **DoubleTake Cast** from your start menu. To update, run the same command again.

The extra display needs KDE Plasma or Hyprland on Wayland. Other desktops can
still copy a screen. The TV needs AirPlay turned on and must be on the same network.

## Use

1. Pick your TV and leave **Show** on "Extra display (third monitor)".
2. Press **Connect**, and enter the code if the TV shows one.
3. If your desktop asks what to share, choose **DoubleTake-TV**.

Closing the window keeps the app in the tray. If the picture is choppy, try the
**Steady (weak Wi-Fi)** preset or set the bitrate yourself.

### Which TVs work

The app lists AirPlay devices it finds on your network, so it isn't tied to one
TV. That includes Apple TV and many Roku, Samsung, TCL and Hisense models; see the
[tested receivers](docs/compatibility.md#receivers-tested). Chromecast-only and
Miracast-only devices won't show up.

If your TV isn't listed, check that AirPlay is on and that it isn't on a guest
network. You can also type its IP address into the **TV** box.

If it's listed but won't connect, your firewall may be blocking it. With `ufw`, use
your TV's IP address here:

```bash
sudo ufw allow from 192.168.1.77 proto udp to any port 60000:60010
```

## Uninstall

```bash
doubletake-cast uninstall
```

This asks whether to also remove your settings and TV pairing. You can also
right-click the app in the start menu and choose **Uninstall DoubleTake Cast**,
which keeps them.

## Credits and license

The AirPlay sender is [omarroth/doubletake](https://github.com/omarroth/doubletake),
unmodified. This project uses the same license, [LGPL-3.0-or-later](LICENSE).

---

# doubletake documentation

The rest of this page is doubletake's own README. You don't need its install
steps to use DoubleTake Cast.

Mirror a desktop and audio to Apple TV, macOS, and compatible AirPlay receivers.

- Screen capture on Linux (Wayland and X11), macOS, and Windows.
- Automatic video quality adjustment and configurable resolution.
- System audio capture, with a selectable output on Linux.
- Multiple receivers through the daemon and [KDE Plasma widget](plasmoid/).

See the [compatibility notes](docs/compatibility.md) for tested receivers,
capture requirements, and troubleshooting.

## Install

### Linux

Download `doubletake-VERSION-linux-x86_64.tar.gz` or
`doubletake-VERSION-linux-arm64.tar.gz` from
[Releases](https://github.com/omarroth/doubletake/releases), along with
`SHA256SUMS`. Verify the download, then extract it into the filesystem root
(replace `vX.Y.Z` with the downloaded version):

```sh
sha256sum --ignore-missing -c SHA256SUMS
sudo tar -xzf doubletake-vX.Y.Z-linux-x86_64.tar.gz -C /
```

Each archive includes `/usr/bin/doubletake`, a manpage, Bash completion,
licenses, and a systemd user service. Enable the service separately if desired.

`doubletake` requires GStreamer 1.16+ and its runtime plugins. Install FDK-AAC
to enable AAC-ELD audio; otherwise doubletake uses ALAC when supported by the
receiver. Release binaries target Ubuntu 20.04 and newer Linux systems.

On Ubuntu/Debian:

```sh
sudo apt install gstreamer1.0-plugins-base \
  gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly \
  gstreamer1.0-libav gstreamer1.0-pipewire gstreamer1.0-pulseaudio pulseaudio-utils \
  bash-completion
```

For AAC-ELD, also install `libfdk-aac2` (`libfdk-aac1` on Ubuntu 20.04).
FDK-AAC may require enabling additional package repositories.

On Arch Linux:

```sh
sudo pacman -S --needed gstreamer gst-plugins-base gst-plugins-good \
  gst-plugins-bad gst-plugins-ugly gst-libav gst-plugin-pipewire libpulse fdk-aac \
  bash-completion
```

Wayland also requires PipeWire and a working desktop screencast portal.
For AMD/Intel capture, install the package providing `vapostproc`
(`gst-plugin-va` on Arch). See [compatibility notes](docs/compatibility.md)
for compositor-specific issues.

Arch users can also use the AUR packages
[`doubletake`](https://aur.archlinux.org/packages/doubletake),
[`doubletake-git`](https://aur.archlinux.org/packages/doubletake-git), or
[`doubletake-bin`](https://aur.archlinux.org/packages/doubletake-bin).

### Nix / NixOS

The flake builds doubletake with FDK-AAC and wraps it with the GStreamer plugins
it needs (including `vapostproc` and `pipewiresrc`):

```sh
nix run github:omarroth/doubletake -- -h
nix profile install github:omarroth/doubletake
```

On NixOS, add the flake's `overlays.default` and put `pkgs.doubletake` in
`environment.systemPackages`. Wayland capture still needs PipeWire and a screencast
portal, and the firewall needs the UDP ports listed under Troubleshooting. The
systemd user unit is installed to `lib/systemd/user` in the package. `nix develop`
gives a development shell.

### macOS and Windows

Download the matching archive and `SHA256SUMS` from
[Releases](https://github.com/omarroth/doubletake/releases).

| Platform | Archive |
| --- | --- |
| macOS 13+ on Apple silicon or Intel | `doubletake-VERSION-macos-universal.tar.gz` |
| Windows x86-64 | `doubletake-VERSION-windows-x86_64.zip` |
| Windows ARM64 | `doubletake-VERSION-windows-arm64.zip` |

Extract the archive into a folder and run `./doubletake` on macOS or
`.\doubletake.exe` in PowerShell. These builds use native desktop capture and
need no GStreamer installation.
On macOS, allow Screen & System Audio Recording.
File, HTTP, and stdin playback require a GStreamer-enabled sender.

For AAC-ELD on Windows, put `libfdk-aac-2.dll` alongside the executable.
Use the MSYS2 package for [x86-64](https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-fdk-aac)
or [ARM64](https://packages.msys2.org/packages/mingw-w64-clang-aarch64-fdk-aac).
See the [native capture compatibility notes](docs/compatibility.md#builds-without-gstreamer).

## Build from source

Requires Go 1.25+, a C compiler, `pkg-config`, and GStreamer/FDK-AAC development headers.
On Ubuntu/Debian, install these in addition to the runtime packages:

```sh
sudo apt install build-essential pkg-config \
  libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev libfdk-aac-dev gstreamer1.0-tools
```

```sh
make                 # bin/doubletake
make test
sudo make install    # executable, manpage, completion, licenses, and user service
```

For a user installation:

```sh
make install PREFIX="$HOME/.local" SYSTEMDUSERDIR="$HOME/.local/share/systemd/user"
```

Use `make uninstall` with the same prefix to remove an installation.
[Developer notes](docs/development.md) cover codec build options,
the diagnostic receiver, tests, and distribution packaging.

Bash completion covers `doubletake` and `doubletake ctl`, their options, and
file paths. With `bash-completion` installed, open a new shell after installation.

## Builds without GStreamer

`make doubletake-native` builds the same CLI at `bin/native/TARGET/doubletake`
(`doubletake.exe` on Windows).

- macOS 13+ uses ScreenCaptureKit and VideoToolbox for desktop mirroring.
- Windows uses built-in screen capture, Media Foundation H.264, and WASAPI audio.
- Linux supports audio-only playback with PulseAudio or pipewire-pulse.

Use the regular build for file, HTTP, and stdin sources, Linux desktop
mirroring, or the selectable Linux audio output. See the
[platform details](docs/compatibility.md#builds-without-gstreamer).

## Usage

Run `doubletake` to discover receivers and select one as it appears. You can also
connect directly:

```sh
doubletake -target 192.168.1.77
```

Follow the pairing prompt on first connection; credentials are saved for reuse.
For a configured receiver password, use `DOUBLETAKE_CODE`. After resetting or
replacing a receiver, use `-pair` to pair again. Saved pairings verify the
receiver's identity on reconnect.

By default, doubletake streams audio from your default local output while it
continues playing locally. On Linux with GStreamer, use `-audio-source output`
and select **doubletake** in your sound settings to route audio to the receiver.
Use `-no-audio` for video only or `-no-video` for audio-only playback.

Resolution defaults to the highest usable receiver mode. Video bitrate and frame
rate adapt to network conditions unless you set a fixed `-bitrate`.

```sh
doubletake -s 1920x1080@60       # limit resolution and set capture frame rate
doubletake -hwaccel nvenc       # request NVIDIA hardware encoding
doubletake -hwaccel vaapi       # request Intel/AMD hardware encoding
doubletake -hwaccel none        # use software encoding
```

Common options:

| Option | Purpose |
| --- | --- |
| `-target ADDRESS` | Connect to a specific receiver |
| `-pair` | Establish a new pairing |
| `-resolution WIDTHxHEIGHT[@FPS]`, `-s` | Set the target canvas; default `max` |
| `-fps FPS` | Capture frame rate; default `30` |
| `-bitrate KBPS` | Fixed bitrate; default `0` enables adaptation |
| `-hwaccel METHOD` | `auto`, `nvenc`, `vaapi`, `v4l2`, `openh264`, or `none` |
| `-video-codec CODEC` | `auto`, `h264`, or `hevc` |
| `-audio-source SOURCE` | `monitor` (default) or selectable `output` |
| `-no-audio` | Disable audio |
| `-no-video` | Stream audio only to a receiver with a supported audio endpoint |
| `-target-latency-ms MS` | Override the audio/video playout budget |
| `-debug` | Enable diagnostic logging |

Use `doubletake -help` or `man doubletake` for all options, and
`doubletake -version` when reporting a problem.

## Play media

```sh
doubletake -target 192.168.1.77 -video-source ./clip.mp4
doubletake -target 192.168.1.77 -video-source - < clip.mkv
doubletake -target 192.168.1.77 -video-source 'https://example.net/clip.mp4'
doubletake ctl play ./clip.mp4 192.168.1.77
```

Custom sources play the clip's video and audio and stop at end of input.
They require a GStreamer-enabled sender. Use `-no-audio` to play video only.
GStreamer must have decoders for the input tracks. Direct HTTP(S) media URLs
are fetched by doubletake. For stdin,
use a streamable container such as Matroska or MPEG-TS and pair first if the
receiver needs an interactive PIN. For example, pipe Streamlink output with
`streamlink --stdout URL best | doubletake -target RECEIVER_IP -video-source -`.
With a running daemon, `play` accepts a file or URL and uses the first free
display if you omit the target. Use `doubletake ctl disconnect TARGET` to stop early.

## Multiple receivers

Start the daemon, then control it from another terminal:

```sh
doubletake -daemonize
doubletake ctl connect 192.168.1.77
doubletake ctl connect 192.168.1.133
doubletake ctl status
doubletake ctl disconnect 192.168.1.77
doubletake ctl disconnect                # stop all streams
```

The daemon shares capture and encoding where receiver formats allow it.
Use `doubletake ctl -help` for all commands.
Use `doubletake ctl volume TARGET` to read an active receiver's level or
`doubletake ctl volume TARGET -18` to set it in dB.
Mirroring sessions default to 250 ms of playout lead.

HomePods and other compatible AirPlay speakers can stream audio without screen
capture. Choose one from interactive discovery, or use
`doubletake ctl devices` and connect several in daemon mode. Start the daemon
with `-no-video` to request audio-only playback on all connections. A direct
`-target` can also identify an AirPlay 2 speaker. With `-no-video`, doubletake
looks up the audio endpoint via mDNS. It prefers realtime AirPlay 2 audio and
shares one PTP clock across compatible speakers.
Speakers that offer classic RAOP can also use that transport. A speaker started
on its own defaults to a 2-second playout lead. New live streams inherit the
active group's lead. If a receiver needs a larger lead, start it first or set
`-target-latency-ms` when starting the daemon. `doubletake ctl status` reports
the transport, clock and playout leads for each destination.
AirPlay 2 uses transient pairing or saved HomeKit credentials. Speakers that
require a new persistent pairing cannot be enrolled in audio-only mode yet.

Direct AirPlay 2 PTP audio binds UDP ports 319 and 320 independently of
`-port-range`. If it cannot bind them, doubletake tries AirPlay 2 with NTP.
If the receiver rejects that setup, doubletake can try its advertised classic
RAOP endpoint. On Linux systems that restrict access to these ports, enable
PTP with
`sudo setcap cap_net_bind_service=+ep "$(realpath ./bin/doubletake)"`.

Classic RAOP supports clear or RSA-wrapped audio and Digest passwords.
Audio-only playback follows the captured output's volume and mute when the
sound server provides those levels. See `doubletake ctl -help` for pairing and mute commands.

To run the installed daemon as a systemd user service:

```sh
systemctl --user daemon-reload
systemctl --user enable --now doubletake.service
```

## Troubleshooting

- **Firewall:** use `-port-range 60000-60010` and allow inbound UDP to that range
  from your receivers. Reserve three ports per simultaneous receiver. Allow UDP
  ports 319 and 320 from speakers using direct AirPlay 2 PTP audio. No router
  port forwarding is needed.
- **Capture or encoder errors:** check the [compatibility notes](docs/compatibility.md).
  `-hwaccel none` selects software encoding for comparison.
- **Audio:** check that audio is playing on your default local output. If using
  `-audio-source output`, route the desired applications to **doubletake**.
  Receivers requiring AAC-ELD need FDK-AAC installed. See [audio codecs](docs/development.md#audio-codecs).

## Disclaimer and license

The majority of code for this project was written by LLMs. I've read through the code to make sure there's nothing obviously stupid, but if you're in a production or security-sensitive environment and need to use AirPlay (for whatever reason), do not use this project.

Since I assume most of the code for this project was trained from [UxPlay](https://github.com/FDH2/UxPlay) and similar projects, I've provided this project under a similar license. Most of the reverse engineering work has already been done by many other people and this project would not be possible without them.

Licensed under [LGPL-3.0-or-later](LICENSE); see [COPYING.GPL](COPYING.GPL) for
the incorporated GPLv3 terms. Releases v0.3.2 and earlier used GPL-3.0-or-later.
