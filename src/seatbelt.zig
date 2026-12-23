//! The macOS sandbox. Apple marks the function deprecated but has no replacement for command-line
//! programs, and its own system still depends on it.
//!
//! A confined process cannot confine its children further, so only the helpers and the parser are
//! confined, each by itself.
const std = @import("std");
const Policy = @import("sandbox.zig").Policy;

extern "c" fn sandbox_init_with_parameters(profile: [*:0]const u8, flags: u64, parameters: [*:null]const ?[*:0]const u8, message: *?[*:0]u8) c_int;
extern "c" fn sandbox_check(pid: c_int, operation: ?[*:0]const u8, kind: c_int, ...) c_int;

/// The parser: memory and open pipes only.
const nothing = "(version 1)\n(deny default)\n";

const program =
    \\(version 1)
    \\(deny default)
    \\(allow file-read-metadata)
    \\(allow file-read* (literal "/"))
    \\(allow file-write-data (literal "/dev/null"))
    \\(allow sysctl-read)
    \\(allow process-fork)
    \\(allow signal (target self))
    \\
;

/// The trust service checks certificates. The Keychain services stay out of reach.
const internet =
    \\(allow network-outbound (remote tcp "*:443") (remote tcp "*:53") (remote udp "*:53"))
    \\(allow network-outbound (literal "/private/var/run/mDNSResponder"))
    \\(allow mach-lookup (global-name "com.apple.trustd.agent"))
    \\
;

/// True inside any sandbox, also one that somebody else applied.
pub fn confined(pid: c_int) bool {
    return sandbox_check(pid, null, 0) != 0;
}

/// Cannot be undone. Returns false when nothing was applied.
pub fn enter(policy: Policy) bool {
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    return tryEnter(arena.allocator(), policy) catch false;
}

fn tryEnter(arena: std.mem.Allocator, policy: Policy) !bool {
    var text: std.Io.Writer.Allocating = .init(arena);
    // Paths are passed beside the profile, never inside it, so that no path can add rules.
    var parameters: std.ArrayList(?[*:0]const u8) = .empty;
    if (policy.calls == .compute) {
        try text.writer.writeAll(nothing);
    } else {
        try text.writer.writeAll(program);
        try allow(arena, &text.writer, &parameters, "file-read* file-map-executable process-exec", policy.execute);
        try allow(arena, &text.writer, &parameters, "file-read*", policy.read);
        try allow(arena, &text.writer, &parameters, "file-read* file-write*", policy.write);
        try allow(arena, &text.writer, &parameters, "network-outbound", policy.sockets);
        if (policy.internet) try text.writer.writeAll(internet);
    }
    try parameters.append(arena, null);
    var message: ?[*:0]u8 = null;
    const list = parameters.items[0 .. parameters.items.len - 1 :null];
    return sandbox_init_with_parameters(try text.toOwnedSliceSentinel(0), 0, list.ptr, &message) == 0;
}

fn allow(arena: std.mem.Allocator, text: *std.Io.Writer, parameters: *std.ArrayList(?[*:0]const u8), operations: []const u8, paths: []const []const u8) !void {
    for (paths) |path| {
        // The kernel compares real paths, such as /private/etc instead of /etc. Missing ones stay denied.
        var buffer: [std.c.PATH_MAX]u8 = undefined;
        const real = std.c.realpath(try arena.dupeSentinel(u8, path, 0), &buffer) orelse continue;
        const name = try std.fmt.allocPrintSentinel(arena, "P{d}", .{parameters.items.len}, 0);
        try parameters.appendSlice(arena, &.{ name, try arena.dupeSentinel(u8, std.mem.span(real), 0) });
        try text.print("(allow {s} (subpath (param \"{s}\")))\n", .{ operations, name });
    }
}
