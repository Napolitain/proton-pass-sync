//! Remembers what was mirrored, only to avoid fetching unchanged items.
//! Losing or corrupting it is harmless: the next cycle fetches and encrypts everything again.
const std = @import("std");
const store = @import("store.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const file_name = "cache.json";
/// Raise it when the same item would be mirrored differently, so that everything is fetched again.
const current_version = 2;

pub const Entry = struct {
    path: []const u8,
    stamp: store.Stamp,
    recipients: u64,
};

pub const Item = struct {
    /// Name of the vault, which is its folder.
    vault: []const u8,
    id: []const u8,
    /// Proton's modification time. Empty when the last attempt failed, so the item is fetched again.
    modified: []const u8,
    entries: []const Entry,

    /// Mirrored, but nothing in it could be: no text or hidden field has a value.
    pub fn empty(item: Item) bool {
        return item.modified.len != 0 and item.entries.len == 0;
    }
};

pub const Cache = struct {
    version: u32 = current_version,
    /// Seconds since 1970 of the last cycle that reached every vault.
    last_success: ?i64 = null,
    /// Problems found by that cycle.
    skipped: usize = 0,
    deletions_blocked: usize = 0,
    items: []const Item = &.{},

    /// The vault may have been renamed since.
    pub fn find(cache: Cache, id: []const u8) ?Item {
        for (cache.items) |item| {
            if (std.mem.eql(u8, item.id, id)) return item;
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
    try save(a, io, tmp.dir, .{ .last_success = 5, .items = &.{.{ .vault = "v", .id = "i", .modified = "t", .entries = &.{entry} }} });
    const got = (try load(a, io, tmp.dir)).?;
    try std.testing.expectEqual(5, got.last_success);
    try std.testing.expectEqualDeep(entry, got.find("i").?.entries[0]);
    try std.testing.expectEqual(null, got.find("other"));
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = "{\"version\":2,\"items\":" });
    try std.testing.expectEqual(null, try load(a, io, tmp.dir));
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = "{\"version\":1}" });
    try std.testing.expectEqual(null, try load(a, io, tmp.dir));
}
