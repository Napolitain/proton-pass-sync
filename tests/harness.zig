//! A throwaway pass store, state folder and fake Proton.
const std = @import("std");
const options = @import("options");
const lib = @import("proton_pass_sync");
const fake = @import("fake.zig");
const Io = std.Io;
const T = std.testing;

pub const World = fake.World;

pub const Harness = struct {
    tmp: T.TmpDir,
    arena: std.heap.ArenaAllocator,
    root: []const u8 = "",
    settings: lib.config.Settings = undefined,

    pub fn init(h: *Harness) !void {
        h.* = .{ .tmp = T.tmpDir(.{ .iterate = true }), .arena = .init(T.allocator) };
        errdefer h.deinit();
        const a = h.arena.allocator();
        h.root = try h.tmp.dir.realPathFileAlloc(T.io, ".", a);
        for ([_][]const u8{ "bin", "store" }) |dir| try h.tmp.dir.createDir(T.io, dir, .default_dir);
        for ([_][]const u8{ "state", "state/session", "gnupg" }) |dir| try h.tmp.dir.createDir(T.io, dir, .fromMode(0o700));
        const target = try Io.Dir.cwd().realPathFileAlloc(T.io, options.fake, a);
        for ([_][]const u8{ "bin/pass-cli", "bin/gpg" }) |to| {
            // Not a copy: macOS checks every new executable file before its first run, which is slow.
            // Not a hard link: macOS sometimes kills a program while links to it come and go.
            try h.tmp.dir.symLink(T.io, target, to, .{});
        }
        try h.write("store/.gpg-id", "alice\n");
        try h.write("token", fake.token ++ "\n");
        h.settings = .{
            .vaults = &.{"vault"},
            .pass_cli = try h.path("bin/pass-cli"),
            .gpg = try h.path("bin/gpg"),
            .store = try h.path("store"),
            .folder = "proton",
            .state_dir = try h.path("state"),
            .token_file = try h.path("token"),
            .interval_seconds = 900,
            .home = h.root,
            .gnupg_home = try h.path("gnupg"),
        };
        try h.set(.{});
    }

    pub fn deinit(h: *Harness) void {
        h.arena.deinit();
        h.tmp.cleanup();
    }

    pub fn path(h: *Harness, sub: []const u8) ![]const u8 {
        return std.fs.path.join(h.arena.allocator(), &.{ h.root, sub });
    }

    pub fn write(h: *Harness, sub: []const u8, data: []const u8) !void {
        try h.tmp.dir.writeFile(T.io, .{ .sub_path = sub, .data = data });
    }

    pub fn set(h: *Harness, world: World) !void {
        const json = try std.json.Stringify.valueAlloc(h.arena.allocator(), world, .{});
        try h.write("state/session/world.json", json);
        try h.write("gnupg/world.json", json);
    }

    pub fn syncWith(h: *Harness, io: Io, allow_deletions: bool) !lib.sync.Report {
        return lib.sync.run(h.arena.allocator(), io, h.settings, .{ .self_exe = try h.exe(), .allow_deletions = allow_deletions });
    }

    pub fn sync(h: *Harness) !lib.sync.Report {
        return h.syncWith(T.io, false);
    }

    /// Syncs and requires a clean result.
    pub fn syncOk(h: *Harness) !lib.sync.Report {
        const report = try h.sync();
        for (report.problems) |problem| std.debug.print("problem {s}: {t}\n", .{ problem.id, problem.reason });
        try T.expect(report.healthy());
        return report;
    }

    /// Absolute path of the real program.
    pub fn exe(h: *Harness) ![]const u8 {
        return Io.Dir.cwd().realPathFileAlloc(T.io, options.exe, h.arena.allocator());
    }

    /// Plays the part of `pass show` for the fake encryption. Null when there is no such entry.
    pub fn show(h: *Harness, entry: []const u8) !?[]const u8 {
        const a = h.arena.allocator();
        // Resolved here, because ".." only works on disk while the folder exists.
        const file = try std.fs.path.resolve(a, &.{ "store/proton/vault", try std.mem.concat(a, u8, &.{ entry, ".gpg" }) });
        const bytes = h.tmp.dir.readFileAlloc(T.io, file, a, .unlimited) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return null,
            else => return err,
        };
        if (!std.mem.startsWith(u8, bytes, fake.header)) return error.NotCiphertext;
        const text = bytes[std.mem.indexOfScalar(u8, bytes, '\n').? + 1 ..];
        for (text) |*byte| byte.* = ~byte.*;
        return text;
    }

    pub fn expect(h: *Harness, entry: []const u8, value: ?[]const u8) !void {
        errdefer std.debug.print("entry {s}\n", .{entry});
        const got = try h.show(entry);
        if (value) |v| try T.expectEqualStrings(v, got orelse return error.EntryMissing) else try T.expectEqual(null, got);
    }

    /// Everything under store/proton except the marker, relative to the folder of the vault.
    pub fn files(h: *Harness) ![]const []const u8 {
        const a = h.arena.allocator();
        var dir = try h.tmp.dir.openDir(T.io, "store/proton", .{ .iterate = true });
        defer dir.close(T.io);
        var walker = try dir.walk(a);
        defer walker.deinit();
        var out: std.ArrayList([]const u8) = .empty;
        while (try walker.next(T.io)) |entry| {
            if (std.mem.eql(u8, entry.path, lib.names.marker_file)) continue;
            if (std.mem.eql(u8, entry.path, "vault")) continue;
            try out.append(a, try a.dupe(u8, std.mem.cutPrefix(u8, entry.path, "vault/") orelse entry.path));
        }
        return out.items;
    }

    pub fn entryCount(h: *Harness) !usize {
        var count: usize = 0;
        for (try h.files()) |file| count += @intFromBool(std.mem.endsWith(u8, file, ".gpg"));
        return count;
    }

    /// How often the fake pass-cli was called with this command since the last time this was asked.
    pub fn calls(h: *Harness, command: []const u8) !usize {
        const a = h.arena.allocator();
        var dir = try h.tmp.dir.openDir(T.io, "state/session", .{ .iterate = true });
        defer dir.close(T.io);
        const prefix = try std.mem.concat(a, u8, &.{ "call-", command, "-" });
        var found: std.ArrayList([]const u8) = .empty;
        var it = dir.iterate();
        while (try it.next(T.io)) |entry| {
            if (std.mem.startsWith(u8, entry.name, prefix)) try found.append(a, try a.dupe(u8, entry.name));
        }
        for (found.items) |name| try dir.deleteFile(T.io, name);
        return found.items.len;
    }
};

pub fn item(comptime id: []const u8, comptime title: []const u8, comptime value: []const u8) World.Item {
    return .{ .id = id, .title = title, .fields = &.{.{ .value = value }} };
}

pub fn changed(comptime id: []const u8, comptime title: []const u8, comptime value: []const u8) World.Item {
    var it = item(id, title, value);
    it.modified = "t2";
    return it;
}
