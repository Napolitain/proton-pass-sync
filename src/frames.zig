//! Wire format between the sandboxed parser and the daemon:
//! a little-endian u32 count, then that many length-prefixed strings.
const std = @import("std");
const Io = std.Io;

pub const Error = error{MalformedFrames};

pub fn write(writer: *Io.Writer, strings: []const []const u8) (Io.Writer.Error || error{StreamTooLong})!void {
    try writer.writeInt(u32, std.math.cast(u32, strings.len) orelse return error.StreamTooLong, .little);
    for (strings) |string| {
        try writer.writeInt(u32, std.math.cast(u32, string.len) orelse return error.StreamTooLong, .little);
        try writer.writeAll(string);
    }
}

/// The returned strings point into `bytes`.
pub fn read(arena: std.mem.Allocator, bytes: []const u8) (Error || std.mem.Allocator.Error)![]const []const u8 {
    var rest = bytes;
    const count = try takeInt(&rest);
    // Every string takes at least four bytes, so a lying count cannot force a big allocation.
    if (count > rest.len / 4) return error.MalformedFrames;
    const strings = try arena.alloc([]const u8, count);
    for (strings) |*string| {
        const len = try takeInt(&rest);
        if (len > rest.len) return error.MalformedFrames;
        string.* = rest[0..len];
        rest = rest[len..];
    }
    if (rest.len != 0) return error.MalformedFrames;
    return strings;
}

fn takeInt(rest: *[]const u8) Error!u32 {
    if (rest.len < 4) return error.MalformedFrames;
    defer rest.* = rest.*[4..];
    return std.mem.readInt(u32, rest.*[0..4], .little);
}

test "round trip and every truncation" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buffer: [128]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    const strings = [_][]const u8{ "", "one", "two\nlines" };
    try write(&writer, &strings);
    const bytes = writer.buffered();
    const got = try read(arena.allocator(), bytes);
    try std.testing.expectEqual(strings.len, got.len);
    for (strings, got) |expected, actual| try std.testing.expectEqualStrings(expected, actual);
    for (0..bytes.len) |len| try std.testing.expectError(error.MalformedFrames, read(arena.allocator(), bytes[0..len]));
    buffer[bytes.len] = 0;
    try std.testing.expectError(error.MalformedFrames, read(arena.allocator(), buffer[0 .. bytes.len + 1]));
    try std.testing.expectError(error.MalformedFrames, read(arena.allocator(), "\xff\xff\xff\xff"));
}
