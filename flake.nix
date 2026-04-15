{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        jsh = pkgs.rustPlatform.buildRustPackage {
          pname = "jsh";
          version = "0.1.0";
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # Nix sandbox blocks the loopback socket integration test.
          checkFlags = [ "--skip=client::tests::reverse_tunnel_echoes_multiple_connections" ];

          meta = {
            description = "Small Rust reverse tunnel CLI";
            license = pkgs.lib.licenses.mit;
            mainProgram = "jsh";
            platforms = pkgs.lib.platforms.linux ++ pkgs.lib.platforms.darwin;
          };
        };
      in
      {
        packages = rec {
          default = jsh;
          inherit jsh;
        };

        apps.default = flake-utils.lib.mkApp { drv = jsh; };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            rustc
            rustfmt
            rust-analyzer
          ];
        };
      }
    );
}
