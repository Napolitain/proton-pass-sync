//! The mirror must be readable by the real GNU pass, using real GnuPG encryption.
const std = @import("std");
const harness = @import("harness.zig");
const T = std.testing;

fn find(a: std.mem.Allocator, name: []const u8) !?[]const u8 {
    var dirs = std.mem.splitScalar(u8, T.environ.getPosix("PATH") orelse "", ':');
    while (dirs.next()) |dir| {
        const path = try std.fs.path.join(a, &.{ dir, name });
        std.Io.Dir.cwd().access(T.io, path, .{ .execute = true }) catch continue;
        return path;
    }
    return null;
}

test "real gpg encrypts and real pass decrypts" {
    try roundTrip(false);
}

test "the same when gpg reads keys through its background service" {
    try roundTrip(true);
}

fn roundTrip(key_service: bool) !void {
    var h: harness.Harness = undefined;
    // Agent sockets have a short path limit, so keep the key folder outside the deep test directory.
    try h.init();
    defer h.deinit();
    const a = h.arena.allocator();
    const gpg = try find(a, "gpg");
    const pass = try find(a, "pass");
    if (gpg == null or pass == null) {
        // CI must never skip this silently.
        if (T.environ.getPosix("CI") != null) return error.ToolsMissing;
        return error.SkipZigTest;
    }
    var bytes: [4]u8 = undefined;
    T.io.random(&bytes);
    const home = try std.fmt.allocPrint(a, "/tmp/pps-test-{s}", .{&std.fmt.hex(@as(u32, @bitCast(bytes)))});
    try std.Io.Dir.cwd().createDir(T.io, home, .fromMode(0o700));
    defer std.Io.Dir.cwd().deleteTree(T.io, home) catch {};

    if (key_service) try std.Io.Dir.cwd().writeFile(T.io, .{ .sub_path = try std.fs.path.join(a, &.{ home, "common.conf" }), .data = "use-keyboxd\n" });

    var env: std.process.Environ.Map = .init(a);
    try env.put("PATH", T.environ.getPosix("PATH").?);
    try env.put("HOME", h.root);
    try env.put("GNUPGHOME", home);
    try env.put("PASSWORD_STORE_DIR", h.settings.store);
    defer if (std.process.run(a, T.io, .{ .argv = &.{ "gpgconf", "--kill", "all" }, .environ_map = &env })) |_| {} else |_| {};

    const key = try std.process.run(a, T.io, .{ .environ_map = &env, .argv = &.{
        gpg.?, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "alice <alice@example.invalid>", "default", "default", "never",
    } });
    errdefer std.debug.print("{s}\n", .{key.stderr});
    try T.expect(key.term.success());

    h.settings.gpg = gpg.?;
    h.settings.gnupg_home = home;
    const value = "first line\nsecond: \u{e9}\n";
    try h.set(.{ .items = &.{harness.item("1", "my service", value)} });
    _ = try h.syncOk();
    const shown = try std.process.run(a, T.io, .{ .environ_map = &env, .argv = &.{ pass.?, "show", "proton/vault/my service/prod/token" } });
    try T.expectEqualStrings(value, shown.stdout);
}
