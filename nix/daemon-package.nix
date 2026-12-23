{
  lib,
  stdenvNoCC,
  zig,
}:
let
  inherit (stdenvNoCC.hostPlatform) isDarwin parsed;
  # Named explicitly, so that Zig uses its own copy of the system interfaces instead of looking for an SDK.
  target = "${parsed.cpu.name}-${if isDarwin then "macos" else "linux"}";
in
stdenvNoCC.mkDerivation {
  pname = "proton-pass-sync";
  version = "0.2.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../build.zig
      ../build.zig.zon
      (lib.fileset.fileFilter (file: file.hasExt "zig") ../src)
    ];
  };
  nativeBuildInputs = [ zig ];
  dontConfigure = true;
  buildPhase = ''
    runHook preBuild
    export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig
    zig build --release -Dtarget=${target} --prefix $out
    runHook postBuild
  '';
  dontInstall = true;
  # The binary is already final. Changing it would break its signature on macOS.
  dontFixup = true;
  meta = {
    description = "Daemon that mirrors Proton Pass items into a folder of a GNU pass store";
    homepage = "https://github.com/Napolitain/proton-pass-sync";
    license = lib.licenses.mit;
    mainProgram = "proton-pass-sync";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "x86_64-darwin"
      "aarch64-darwin"
    ];
  };
}
