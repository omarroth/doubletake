{ lib
, buildGoModule
, pkg-config
, makeWrapper
, installShellFiles
, gst_all_1
, fdk_aac
, libpulseaudio
, pipewire
, version ? "devel"
, rev ? "unknown"
, src
}:

let
  gstPlugins = with gst_all_1; [
    # Core elements such as queue; the default output (bin) ships no plugins
    gstreamer.out
    gst-plugins-base
    gst-plugins-good
    gst-plugins-bad
    gst-plugins-ugly
    gst-libav
  ] ++ [ pipewire ];
in
buildGoModule {
  pname = "doubletake";
  inherit version src;

  # Shared with the dev shell so both find the same plugins
  passthru = { inherit gstPlugins; };

  # Run `nix build` with lib.fakeHash and copy the reported hash here after go.mod/go.sum change.
  vendorHash = "sha256-XOUpy/2uNOSMgAmxc7ZcjXWKn90Owswm+buAoZSaE54=";

  nativeBuildInputs = [ pkg-config makeWrapper installShellFiles ];
  buildInputs = [
    gst_all_1.gstreamer
    gst_all_1.gst-plugins-base
    fdk_aac
  ];

  subPackages = [ "cmd/doubletake" ];

  # Same as the Makefile default on Linux: AAC-ELD via FDK-AAC (loaded with dlopen at runtime)
  tags = [ "fdk_aac" ];
  env.CGO_ENABLED = "1";
  ldflags = [
    "-s"
    "-w"
    "-X doubletake/internal/version.Version=${version}"
    "-X doubletake/internal/version.Commit=${rev}"
  ];

  # Tests need GStreamer plugins, a sound server and local sockets
  doCheck = false;

  postInstall = ''
    installManPage man/man1/doubletake.1
    installShellCompletion --bash --name doubletake completions/doubletake.bash

    install -Dm644 systemd/doubletake.service.in $out/lib/systemd/user/doubletake.service
    substituteInPlace $out/lib/systemd/user/doubletake.service --replace-fail "@bindir@" "$out/bin"

    install -Dm644 LICENSE COPYING.GPL -t $out/share/licenses/doubletake
  '';

  # libfdk-aac is dlopen()ed by soname, GStreamer plugins are looked up at runtime
  postFixup = ''
    wrapProgram $out/bin/doubletake \
      --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath [ fdk_aac libpulseaudio pipewire ]} \
      --prefix GST_PLUGIN_SYSTEM_PATH_1_0 : ${lib.makeSearchPath "lib/gstreamer-1.0" gstPlugins}
  '';

  meta = {
    description = "AirPlay sender: mirror a desktop and audio to Apple TV and other AirPlay receivers";
    homepage = "https://github.com/omarroth/doubletake";
    license = with lib.licenses; [ lgpl3Plus ];
    mainProgram = "doubletake";
    platforms = lib.platforms.linux;
  };
}
