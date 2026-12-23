//! Remembers what was mirrored, only to avoid fetching unchanged items.
//! Losing or corrupting it is harmless: the next cycle fetches and encrypts everything again.
const std = @import("std");
const store = @import("store.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const file_name = "cache.json";
const current_version = 1;

pub const Entry = struct {
    path: []const u8,
    stamp: store.Stamp,
    recipients: u64,
};

pub const Item = struct {
    share_id: []const u8,
    id: []const u8,
    /// Proton's modification time. Empty when the last attempt failed, so the item is fetched again.
    modified: []const u8,
    entries: []const Entry,
};

pub const Cache = struct {
    version: u32 = current_version,
    /// Seconds since 1970 of the last cycle that reached every vault.
    last_success: ?i64 = null,
    /// Problems found by that cycle.
    skipped: usize = 0,
    deletions_blocked: usize = 0,
    items: []const Item = &.{},

    pub fn find(cache: Cache, share_id: []const u8, id: []const u8) ?Item {
        for (cache.items) |item| {
            if (std.mem.eql(u8, item.id, id) and std.mem.eql(u8, item.share_id, share_id)) return item;
        }
        return null;
    }
};

/// Returns null when there is no usable cache.
pub fn load(arena: Allocator, io: Io, dir: Io.Dir) !?Cache {
    const json = dir.readFileAlloc(io, file_name, arena, .limited(64 << 20)) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => return null,
    };
    const cache = std.json.parseFromSliceLeaky(Cache, arena, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (cache.version == current_version) cache else null;
}

pub fn save(arena: Allocator, io: Io, dir: Io.Dir, cache: Cache) !void {
    try store.replaceFile(io, dir, file_name, try std.json.Stringify.valueAlloc(arena, cache, .{}));
}

test "round trip, and damage counts as missing" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try std.testing.expectEqual(null, try load(a, io, tmp.dir));
    const entry: Entry = .{ .path = "a/b/c.gpg", .stamp = .{ .inode = std.math.maxInt(u64), .size = 2, .mtime = std.math.maxInt(i64) }, .recipients = std.math.maxInt(u64) };
    try save(a, io, tmp.dir, .{ .last_success = 5, .items = &.{.{ .share_id = "s", .id = "i", .modified = "t", .entries = &.{entry} }} });
    const got = (try load(a, io, tmp.dir)).?;
    try std.testing.expectEqual(5, got.last_success);
    try std.testing.expectEqualDeep(entry, got.find("s", "i").?.entries[0]);
    try std.testing.expectEqual(null, got.find("other", "i"));
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = "{\"version\":1,\"items\":" });
    try std.testing.expectEqual(null, try load(a, io, tmp.dir));
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = "{\"version\":2}" });
    try std.testing.expectEqual(null, try load(a, io, tmp.dir));
}
