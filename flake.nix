{
  description = "Daemon that mirrors Proton Pass vaults one-way into a folder of a GNU pass store";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

    # Zig 0.17.1 and a current pass-cli.
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    home-manager = {
      url = "github:nix-community/home-manager/release-26.05";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-unstable,
      home-manager,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems = nixpkgs.lib.genAttrs systems;

      mkPkgs = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (
        system:
        let
          unstable = nixpkgs-unstable.legacyPackages.${system};
        in
        {
          default = self.packages.${system}.daemon;
          daemon = unstable.callPackage ./nix/daemon-package.nix { };
          pass-cli = unstable.proton-pass-cli;
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.daemon}/bin/proton-pass-sync";
          meta.description = "Mirror Proton Pass custom items into a folder of a GNU pass store";
        };
      });

      checks = forAllSystems (
        system:
        let
          pkgs = mkPkgs system;
        in
        {
          daemon = self.packages.${system}.daemon;
          daemon-module = import ./nix/tests/daemon-module.nix {
            inherit home-manager pkgs;
            module = self.homeManagerModules.daemon;
          };
        }
        // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          daemon-service = import ./nix/tests/daemon-service.nix {
            inherit home-manager pkgs;
            module = self.homeManagerModules.daemon;
          };
        }
      );

      homeManagerModules = {
        default = self.homeManagerModules.daemon;
        daemon = import ./nix/daemon.nix { inherit self; };
      };
    };
}
