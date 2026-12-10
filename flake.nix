{
  description = "doubletake: AirPlay sender for Linux, macOS and Windows";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        doubletake = pkgs.callPackage ./nix/package.nix {
          src = self;
          version = self.shortRev or self.dirtyShortRev or "devel";
          rev = self.rev or self.dirtyRev or "unknown";
        };
        default = doubletake;
      });

      overlays.default = final: _prev: {
        doubletake = self.packages.${final.stdenv.hostPlatform.system}.doubletake;
      };

      devShells = forAllSystems (pkgs:
        let
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) doubletake;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ doubletake ];
            packages = [ pkgs.go ] ++ doubletake.gstPlugins;
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [ pkgs.fdk_aac ];
          };
        });
    };
}
