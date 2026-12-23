//! Encrypts with the recipients' public keys. No private key or agent is needed.
//! gpg runs in a sandbox where it can read its home but not change it.
const std = @import("std");
const child = @import("child.zig");
const config = @import("config.zig");

pub fn encrypt(arena: std.mem.Allocator, io: std.Io, self_exe: []const u8, settings: config.Settings, keys: []const []const u8, plaintext: []const u8) ![]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{
        self_exe, "__exec", "encrypt", settings.gnupg_home, settings.gpg, "--batch", "--quiet", "--yes", "--no-tty", "--no-encrypt-to", "--compress-algo=none", "--lock-never", "--no-auto-check-trustdb", "--no-autostart", "--encrypt",
    });
    for (keys) |key| try argv.appendSlice(arena, &.{ "--recipient", key });
    const out = child.run(arena, io, .{ .argv = argv.items, .env = &environment(settings), .stdin = plaintext }) catch |err|
        return if (err == error.ChildFailed) error.EncryptionFailed else err;
    if (!looksEncrypted(out)) return error.EncryptionFailed;
    return out;
}

fn environment(settings: config.Settings) [3][2][]const u8 {
    return .{ .{ "HOME", settings.home }, .{ "GNUPGHOME", settings.gnupg_home }, .{ "LC_ALL", "C" } };
}

/// Lets gpg do its housekeeping before it is confined: refreshing its trust database and, in newer
/// setups, starting the background service that reads keys. That service outlives this program, and
/// a confined one could not save the keys you import later.
pub fn prepare(arena: std.mem.Allocator, io: std.Io, settings: config.Settings) !void {
    // If this fails, encrypting reports the problem.
    _ = child.run(arena, io, .{ .argv = &.{ settings.gpg, "--batch", "--quiet", "--list-keys" }, .env = &environment(settings) }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {},
    };
}

/// The message must start with a "public-key encrypted session key" packet, in the old or new header format.
fn looksEncrypted(bytes: []const u8) bool {
    if (bytes.len < 2) return false;
    return bytes[0] & 0xfc == 0x84 or bytes[0] == 0xc1;
}

test looksEncrypted {
    for ([_][]const u8{ "\x84x", "\x85x", "\x86x", "\xc1x" }) |bytes| try std.testing.expect(looksEncrypted(bytes));
    for ([_][]const u8{ "", "\x85", "plain", "-----BEGIN", "\x90x", "\xcbx" }) |bytes| try std.testing.expect(!looksEncrypted(bytes));
}
