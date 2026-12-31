{
  description = "ZenGit (zgit) - A drop-in git that remembers your repo's history";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "zengit";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            doCheck = true;
            preCheck = ''
              export HOME="$(mktemp -d)"
            '';
            # Unit tests only: the differential parity suites need a system `git`, `python3` and
            # `setsid` fixtures, so restrict `nix flake check` to `--bins`.
            cargoTestFlags = [ "--bins" ];
            meta = with pkgs.lib; {
              description = "A drop-in git that remembers your repo's history. Millisecond git log -S and -G, with output identical to stock git.";
              homepage = "https://github.com/PedroACFerreira/ZenGit";
              license = with licenses; [ mit unlicense ];
              mainProgram = "zgit";
            };
          };
        });
    };
}
