//! Reads the Proton token when a login is needed, and stores it encrypted.
const std = @import("std");
const child = @import("child.zig");
const config = @import("config.zig");
const keychain = @import("keychain.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const is_mac = @import("builtin").os.tag == .macos;
const limit = 16 << 10;

pub fn load(arena: Allocator, io: Io, settings: config.Settings) ![]const u8 {
    const text = if (settings.token_file) |path|
        Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(limit)) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => return error.TokenUnreadable,
        }
    else
        try keychain.read(arena, null);
    const token = std.mem.trim(u8, text, " \t\r\n");
    return if (token.len == 0) error.TokenUnreadable else token;
}

/// Reads one line from standard input, without showing it on a terminal.
pub fn ask(arena: Allocator, io: Io, log: *Io.Writer) ![]const u8 {
    const stdin: Io.File = .stdin();
    const terminal: ?std.posix.termios = std.posix.tcgetattr(stdin.handle) catch null;
    if (terminal) |shown| {
        var hidden = shown;
        hidden.lflag.ECHO = false;
        try std.posix.tcsetattr(stdin.handle, .FLUSH, hidden);
        try log.writeAll("Proton token (not shown): ");
        try log.flush();
    }
    defer if (terminal) |shown| {
        std.posix.tcsetattr(stdin.handle, .FLUSH, shown) catch {};
        log.writeAll("\n") catch {};
    };
    const buffer = try arena.alloc(u8, limit);
    var reader: Io.File.Reader = .initStreaming(stdin, io, buffer);
    const line = (reader.interface.takeDelimiter('\n') catch return error.TokenUnreadable) orelse "";
    const token = std.mem.trim(u8, line, " \t\r");
    // Anything else would be a paste mistake, and the token becomes an environment variable.
    for (token) |byte| if (!std.ascii.isPrint(byte) or byte == ' ') return error.TokenUnreadable;
    return if (token.len == 0) error.TokenUnreadable else token;
}

/// On Linux, `path` receives a file that only this user on this machine can decrypt.
pub fn store(arena: Allocator, io: Io, path: []const u8, token: []const u8) !void {
    if (is_mac) return keychain.write(null, token);
    const sealed = child.run(arena, io, .{
        .argv = &.{ "systemd-creds", "--user", "--name=proton-token", "encrypt", "-", "-" },
        .stdin = token,
    }) catch |err| return if (err == error.ChildFailed) error.CredentialsFailed else err;
    const dir = std.fs.path.dirname(path).?;
    _ = try Io.Dir.cwd().createDirPathStatus(io, dir, .fromMode(0o700));
    var file = try Io.Dir.cwd().createFileAtomic(io, path, .{ .permissions = .fromMode(0o600), .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, sealed);
    try file.replace(io);
}
