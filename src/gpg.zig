//! Encrypts with the recipients' public keys. No private key or agent is needed.
const std = @import("std");
const child = @import("child.zig");
const config = @import("config.zig");

pub fn encrypt(arena: std.mem.Allocator, io: std.Io, settings: config.Settings, keys: []const []const u8, plaintext: []const u8) ![]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{
        settings.gpg, "--batch", "--quiet", "--yes", "--no-tty", "--no-encrypt-to", "--compress-algo=none", "--encrypt",
    });
    for (keys) |key| try argv.appendSlice(arena, &.{ "--recipient", key });
    var env: std.ArrayList([2][]const u8) = .empty;
    try env.appendSlice(arena, &.{ .{ "HOME", settings.home }, .{ "LC_ALL", "C" } });
    if (settings.gnupg_home) |home| try env.append(arena, .{ "GNUPGHOME", home });
    const out = child.run(arena, io, .{ .argv = argv.items, .env = env.items, .stdin = plaintext }) catch |err|
        return if (err == error.ChildFailed) error.EncryptionFailed else err;
    if (!looksEncrypted(out)) return error.EncryptionFailed;
    return out;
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
