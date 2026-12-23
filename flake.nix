{
  description = "One-way Proton Pass to GNU pass synchronization for an encrypted offline cache";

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
          pkgs = mkPkgs system;
          proton-pass-sync = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit proton-pass-sync;
          default = proton-pass-sync;
          daemon = nixpkgs-unstable.legacyPackages.${system}.callPackage ./nix/daemon-package.nix { };
          pass-cli = nixpkgs-unstable.legacyPackages.${system}.proton-pass-cli;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          proton-pass-system-provision = import ./nix/provision.nix { inherit pkgs; };
        }
      );

      apps = forAllSystems (system: {
        proton-pass-sync = {
          type = "app";
          program = "${self.packages.${system}.proton-pass-sync}/bin/proton-pass-sync";
          meta.description = "Synchronize Proton Pass custom fields into GNU pass";
        };

        default = self.apps.${system}.proton-pass-sync;
      });

      checks = forAllSystems (
        system:
        let
          pkgs = mkPkgs system;
        in
        {
          package = self.packages.${system}.proton-pass-sync;

          home-manager = import ./nix/tests/home-manager.nix {
            inherit home-manager pkgs;
            module = self.homeManagerModules.default;
            package = self.packages.${system}.proton-pass-sync;
          };
        }
        // {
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
          system-isolation = import ./nix/tests/system.nix {
            inherit pkgs;
            module = self.nixosModules.default;
            package = self.packages.${system}.default;
          };
        }
      );

      nixosModules.default = import ./nix/nixos.nix { inherit self; };

      homeManagerModules = {
        proton-pass-sync = import ./nix/home-manager.nix { inherit self; };
        default = self.homeManagerModules.proton-pass-sync;
        # The Zig rewrite. Import this one or the one above, not both.
        daemon = import ./nix/daemon.nix { inherit self; };
      };
    };
}
