//! File operations on the mirror folder inside the GNU pass store.
//! Nothing outside that folder is ever written, and symbolic links are never followed inside it.
const std = @import("std");
const names = @import("names.zig");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;

/// Identifies one version of a file, to notice local edits without reading it.
pub const Stamp = struct {
    inode: u64,
    size: u64,
    mtime: i64,

    fn of(stat: Io.File.Stat) Stamp {
        return .{ .inode = @intCast(stat.inode), .size = stat.size, .mtime = @truncate(stat.mtime.nanoseconds) };
    }
};

pub const Recipients = struct {
    keys: []const []const u8,
    /// Changes when the applicable .gpg-id changes, which means re-encrypting.
    hash: u64,
};

pub const Listing = struct {
    entries: []const []const u8,
    /// Files this program did not put there, such as leftovers of an interrupted write.
    foreign: []const []const u8,
    /// Deepest first.
    dirs: []const []const u8,
};

const no_follow: Dir.OpenOptions = .{ .follow_symlinks = false, .iterate = true };
const private_dir: Dir.Permissions = .fromMode(0o700);
const private_file: Io.File.Permissions = .fromMode(0o600);

pub const Store = struct {
    io: Io,
    root: Dir,
    mirror: Dir,
    folder: []const u8,

    /// Opens the mirror folder, creating it if needed. A non-empty folder without our marker belongs to the user.
    pub fn open(io: Io, path: []const u8, folder: []const u8) !Store {
        const root = Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return error.StoreNotFound,
            else => return err,
        };
        errdefer root.close(io);
        root.createDir(io, folder, private_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const mirror = root.openDir(io, folder, no_follow) catch |err| switch (err) {
            error.NotDir, error.SymLinkLoop => return error.FolderNotOurs,
            else => return err,
        };
        errdefer mirror.close(io);
        mirror.access(io, names.marker_file, .{}) catch |err| switch (err) {
            error.FileNotFound => {
                var entries = mirror.iterate();
                if (try entries.next(io) != null) return error.FolderNotOurs;
                (try mirror.createFile(io, names.marker_file, .{ .permissions = private_file })).close(io);
                try syncDir(io, mirror);
                try syncDir(io, root);
            },
            else => return err,
        };
        return .{ .io = io, .root = root, .mirror = mirror, .folder = folder };
    }

    pub fn close(store: Store) void {
        store.mirror.close(store.io);
        store.root.close(store.io);
    }

    /// Returns null unless `path` is a regular file.
    pub fn stamp(store: Store, path: []const u8) !?Stamp {
        const parent = store.openParent(path, .existing) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.SymLinkLoop => return null,
            else => return err,
        };
        defer parent.close(store.io);
        const stat = parent.statFile(store.io, std.fs.path.basename(path), .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        return if (stat.kind == .file) .of(stat) else null;
    }

    /// Replaces the whole file or leaves the old one untouched, even across a power loss.
    pub fn write(store: Store, path: []const u8, ciphertext: []const u8) !Stamp {
        const io = store.io;
        const parent = try store.openParent(path, .create);
        defer parent.close(io);
        var file = try parent.createFileAtomic(io, std.fs.path.basename(path), .{ .permissions = private_file, .replace = true });
        defer file.deinit(io);
        try file.file.writeStreamingAll(io, ciphertext);
        try file.file.sync(io);
        const stat = try file.file.stat(io);
        try file.replace(io);
        try syncDir(io, parent);
        return .of(stat);
    }

    pub fn delete(store: Store, path: []const u8) !void {
        const parent = store.openParent(path, .existing) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer parent.close(store.io);
        parent.deleteFile(store.io, std.fs.path.basename(path)) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
    }

    pub fn deleteIfEmpty(store: Store, path: []const u8) void {
        const parent = store.openParent(path, .existing) catch return;
        defer parent.close(store.io);
        // Failing because it still has entries is the normal case.
        parent.deleteDir(store.io, std.fs.path.basename(path)) catch {};
    }

    pub fn list(store: Store, arena: Allocator) !Listing {
        var entries: std.ArrayList([]const u8) = .empty;
        var foreign: std.ArrayList([]const u8) = .empty;
        var dirs: std.ArrayList([]const u8) = .empty;
        // A separate handle, because iterating moves the position of the directory handle.
        const top = try store.root.openDir(store.io, store.folder, no_follow);
        defer top.close(store.io);
        var walker = try top.walk(arena);
        defer walker.deinit();
        while (try walker.next(store.io)) |entry| {
            if (std.mem.eql(u8, entry.path, names.marker_file)) continue;
            if (std.mem.eql(u8, entry.basename, names.recipients_file)) continue;
            const path = try arena.dupe(u8, entry.path);
            if (entry.kind == .directory) {
                try dirs.append(arena, path);
            } else if (entry.kind == .file and std.mem.endsWith(u8, path, names.suffix)) {
                try entries.append(arena, path);
            } else {
                try foreign.append(arena, path);
            }
        }
        std.mem.sort([]const u8, dirs.items, {}, struct {
            fn longer(_: void, a: []const u8, b: []const u8) bool {
                return a.len > b.len;
            }
        }.longer);
        return .{ .entries = entries.items, .foreign = foreign.items, .dirs = dirs.items };
    }

    /// Reads the closest .gpg-id above `path`, up to the root of the store, as GNU pass does.
    pub fn recipients(store: Store, arena: Allocator, path: []const u8) !Recipients {
        const full = try std.fs.path.join(arena, &.{ store.folder, path });
        var dir: ?[]const u8 = std.fs.path.dirname(full);
        while (true) {
            const file = try std.fs.path.join(arena, &.{ dir orelse "", names.recipients_file });
            if (store.root.readFileAlloc(store.io, file, arena, .limited(64 << 10))) |text| {
                return parseRecipients(arena, text);
            } else |err| switch (err) {
                error.FileNotFound, error.NotDir => {},
                else => return err,
            }
            dir = std.fs.path.dirname(dir orelse return error.NoRecipients);
        }
    }

    fn openParent(store: Store, path: []const u8, mode: enum { existing, create }) !Dir {
        const io = store.io;
        var dir = try store.root.openDir(io, store.folder, no_follow);
        errdefer dir.close(io);
        var parts = std.mem.splitScalar(u8, std.fs.path.dirname(path) orelse return dir, '/');
        while (parts.next()) |part| {
            if (mode == .create) create: {
                dir.createDir(io, part, private_dir) catch |err| switch (err) {
                    error.PathAlreadyExists => break :create,
                    else => return err,
                };
                try syncDir(io, dir);
            }
            const next = try dir.openDir(io, part, no_follow);
            dir.close(io);
            dir = next;
        }
        return dir;
    }
};

fn parseRecipients(arena: Allocator, text: []const u8) !Recipients {
    var keys: std.ArrayList([]const u8) = .empty;
    var hash: std.hash.Wyhash = .init(0);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const end = std.mem.indexOfScalar(u8, line, '#') orelse line.len;
        const key = std.mem.trim(u8, line[0..end], " \t\r");
        if (key.len == 0) continue;
        if (key[0] == '-') return error.InvalidRecipient;
        try keys.append(arena, key);
        hash.update(key);
        hash.update("\n");
    }
    if (keys.items.len == 0) return error.NoRecipients;
    return .{ .keys = keys.items, .hash = hash.final() };
}

/// Makes a rename, creation or deletion inside `dir` durable.
pub fn syncDir(io: Io, dir: Dir) !void {
    const file: Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    try file.sync(io);
}

/// Atomically replaces a private file in `dir`.
pub fn replaceFile(io: Io, dir: Dir, name: []const u8, bytes: []const u8) !void {
    var file = try dir.createFileAtomic(io, name, .{ .permissions = private_file, .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, bytes);
    try file.file.sync(io);
    try file.replace(io);
    try syncDir(io, dir);
}

test parseRecipients {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const got = try parseRecipients(a, "alice # main\n\n  bob\r\n# comment\n");
    try std.testing.expectEqual(2, got.keys.len);
    try std.testing.expectEqualStrings("alice", got.keys[0]);
    try std.testing.expectEqualStrings("bob", got.keys[1]);
    try std.testing.expectEqual(got.hash, (try parseRecipients(a, "alice\nbob")).hash);
    try std.testing.expect(got.hash != (try parseRecipients(a, "alice")).hash);
    try std.testing.expectError(error.NoRecipients, parseRecipients(a, "# none\n"));
    try std.testing.expectError(error.InvalidRecipient, parseRecipients(a, "--output=/x"));
}
