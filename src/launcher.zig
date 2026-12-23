//! Starts helper programs inside their own, narrower sandbox.
//! The daemon runs itself as `__exec ROLE FOLDER PROGRAM ARGS...`; that process confines itself and
//! then becomes PROGRAM.
const std = @import("std");
const sandbox = @import("sandbox.zig");
const Allocator = std.mem.Allocator;
const is_linux = @import("builtin").os.tag == .linux;

pub const Role = enum {
    /// pass-cli. FOLDER is its session folder, the only place it can write to.
    internet,
    /// gpg. FOLDER is the GnuPG home, which it can only read,
    /// except for its trust database on macOS.
    encrypt,
};

pub fn policy(arena: Allocator, role: Role, folder: []const u8, program: []const u8) !sandbox.Policy {
    const execute = try std.mem.concat(arena, []const u8, &.{ &sandbox.system_programs, &.{program} });
    return switch (role) {
        .internet => .{
            .execute = execute,
            .read = &sandbox.system_settings,
            .write = try arena.dupe([]const u8, &.{folder}),
            .sockets = &sandbox.resolver_sockets,
            .internet = true,
            .calls = .internet,
        },
        .encrypt => .{
            .execute = execute,
            .read = try std.mem.concat(arena, []const u8, &.{ &sandbox.system_settings, &.{folder} }),
            // It opens this file for writing even when it only reads it. On Linux it accepts the refusal.
            .write = if (is_linux) &.{} else try arena.dupe([]const u8, &.{try std.fs.path.join(arena, &.{ folder, "trustdb.gpg" })}),
            .sockets = try gnupgSockets(arena, folder),
            .calls = .local,
        },
    };
}

/// GnuPG keeps the sockets of its services in its home or in the user's runtime folder.
pub fn gnupgSockets(arena: Allocator, home: []const u8) ![]const []const u8 {
    if (!is_linux) return arena.dupe([]const u8, &.{home});
    const runtime = try std.fmt.allocPrint(arena, "/run/user/{d}/gnupg", .{std.os.linux.getuid()});
    return arena.dupe([]const u8, &.{ home, runtime });
}

/// Only returns if the program could not be started.
pub fn exec(arena: Allocator, io: std.Io, role: Role, folder: []const u8, argv: []const []const u8) !noreturn {
    _ = sandbox.enter(try policy(arena, role, folder, argv[0]));
    return std.process.replace(io, .{ .argv = argv });
}
