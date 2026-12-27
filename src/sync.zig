//! One sync cycle: makes the mirror folder match Proton.
//!
//! A cycle can be interrupted anywhere. Files are replaced one at a time, and the cache is written last,
//! so anything not recorded there is simply done again.
const std = @import("std");
const cache_file = @import("cache.zig");
const config = @import("config.zig");
const gpg = @import("gpg.zig");
const names = @import("names.zig");
const launcher = @import("launcher.zig");
const proton = @import("proton.zig");
const sandbox = @import("sandbox.zig");
const Store = @import("store.zig").Store;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Options = struct {
    self_exe: []const u8,
    /// Accept that many entries disappeared from Proton.
    allow_deletions: bool = false,
    /// Confine this process for good once the folders exist.
    confine: bool = false,
};

pub const Problem = struct {
    /// Vault name from the configuration, or item ID. Never the title of an item.
    id: []const u8,
    kind: enum { vault, item },
    reason: anyerror,
};

pub const Report = struct {
    items: usize = 0,
    written: usize = 0,
    deleted: usize = 0,
    /// Items with nothing to mirror.
    empty: usize = 0,
    /// Files kept because too many entries disappeared at once.
    deletions_blocked: usize = 0,
    problems: []const Problem = &.{},
    /// Set when confinement was asked for.
    protection: ?sandbox.Status = null,

    pub fn healthy(report: Report) bool {
        return report.problems.len == 0 and report.deletions_blocked == 0;
    }
};

const State = enum { unchanged, changed, failed };

const Work = struct {
    vault: []const u8,
    /// What this login calls the vault.
    share_id: []const u8 = "",
    id: []const u8,
    modified: []const u8,
    old: ?cache_file.Item,
    state: State,
    /// Wanted files. For an unchanged item these come from the cache and have no value.
    fields: []Wanted = &.{},
};

const Wanted = struct { path: []const u8, value: []const u8 = "" };

const Cycle = struct {
    arena: Allocator,
    io: Io,
    settings: config.Settings,
    store: Store,
    client: proton.Client,
    old: cache_file.Cache,
    had_cache: bool,
    work: std.ArrayList(Work) = .empty,
    problems: std.ArrayList(Problem) = .empty,
    vaults_failed: usize = 0,
    /// A vault that had items now lists none.
    vault_emptied: bool = false,

    fn problem(c: *Cycle, kind: @FieldType(Problem, "kind"), id: []const u8, reason: anyerror) !void {
        if (reason == error.OutOfMemory or reason == error.Canceled) return error.Aborted;
        try c.problems.append(c.arena, .{ .kind = kind, .id = id, .reason = reason });
    }

    fn fail(c: *Cycle, work: *Work, reason: anyerror) !void {
        work.state = .failed;
        try c.problem(.item, work.id, reason);
    }

    fn listVaults(c: *Cycle) !void {
        const visible: anyerror![]const proton.Vault = c.client.vaults();
        for (c.settings.vaults) |vault| {
            var share_id: []const u8 = "";
            const listed = c.listVault(vault, visible, &share_id) catch |err| {
                try c.problem(.vault, vault, err);
                c.vaults_failed += 1;
                try c.keepVault(vault);
                continue;
            };
            if (listed.len == 0 and c.cachedCount(vault) > 0) c.vault_emptied = true;
            for (listed) |item| {
                const old = c.old.find(item.id);
                try c.work.append(c.arena, .{
                    .vault = vault,
                    .share_id = share_id,
                    .id = item.id,
                    .modified = item.modified,
                    .old = old,
                    .state = if (try c.upToDate(vault, item, old)) .unchanged else .changed,
                });
            }
        }
    }

    fn listVault(c: *Cycle, vault: []const u8, visible: anyerror![]const proton.Vault, share_id: *[]const u8) ![]const proton.Listed {
        for (try visible) |found| if (std.mem.eql(u8, found.name, vault)) {
            if (share_id.len != 0) return error.AmbiguousVault;
            share_id.* = found.share_id;
        };
        if (share_id.len != 0) return c.client.list(share_id.*);
        return error.VaultNotVisible;
    }

    fn cachedCount(c: *Cycle, vault: []const u8) usize {
        var count: usize = 0;
        for (c.old.items) |item| count += @intFromBool(std.mem.eql(u8, item.vault, vault));
        return count;
    }

    /// Carries over everything known about a vault that could not be listed.
    fn keepVault(c: *Cycle, vault: []const u8) !void {
        for (c.old.items) |item| if (std.mem.eql(u8, item.vault, vault)) {
            try c.work.append(c.arena, .{ .vault = vault, .id = item.id, .modified = "", .old = item, .state = .failed });
        };
    }

    /// True when Proton, the files and the recipients are all as the cache remembers them.
    fn upToDate(c: *Cycle, vault: []const u8, listed: proton.Listed, cached: ?cache_file.Item) !bool {
        const old = cached orelse return false;
        if (!std.mem.eql(u8, old.modified, listed.modified) or !std.mem.eql(u8, old.vault, vault)) return false;
        for (old.entries) |entry| {
            const stamp = try c.store.stamp(entry.path) orelse return false;
            if (!std.meta.eql(stamp, entry.stamp)) return false;
            if ((try c.store.recipients(c.arena, entry.path)).hash != entry.recipients) return false;
        }
        return true;
    }

    fn fetch(c: *Cycle) !void {
        for (c.work.items) |*work| switch (work.state) {
            .failed => {},
            .unchanged => {
                const entries = work.old.?.entries;
                work.fields = try c.arena.alloc(Wanted, entries.len);
                for (work.fields, entries) |*field, entry| field.* = .{ .path = entry.path };
            },
            .changed => c.fetchOne(work) catch |err| try c.fail(work, err),
        };
    }

    fn fetchOne(c: *Cycle, work: *Work) !void {
        const item = try c.client.view(work.share_id, work.id);
        const fields = try c.arena.alloc(Wanted, item.fields.len);
        for (fields, item.fields) |*wanted, field| wanted.* = .{
            .path = try names.entryPath(c.arena, work.vault, item.title, field.section, field.name),
            .value = field.value,
        };
        work.modified = item.modified;
        work.fields = fields;
    }

    /// Two items wanting the same file are both skipped, because neither is more right than the other.
    fn skipCollisions(c: *Cycle) !void {
        var owners: std.StringHashMapUnmanaged(usize) = .empty;
        const clash = try c.arena.alloc(bool, c.work.items.len);
        @memset(clash, false);
        for (c.work.items, 0..) |work, i| {
            if (work.state == .failed) continue;
            for (work.fields) |field| {
                const owner = try owners.getOrPut(c.arena, try names.foldAlloc(c.arena, field.path));
                if (owner.found_existing) {
                    clash[i] = true;
                    clash[owner.value_ptr.*] = true;
                } else owner.value_ptr.* = i;
            }
        }
        for (c.work.items, clash) |*work, clashes| if (clashes) try c.fail(work, error.DuplicatePath);
    }

    fn writeAll(c: *Cycle, report: *Report) ![]const cache_file.Item {
        const items = try c.arena.alloc(cache_file.Item, c.work.items.len);
        for (items, c.work.items) |*item, *work| {
            var entries: std.ArrayList(cache_file.Entry) = .empty;
            if (work.state == .changed) for (work.fields) |field| {
                const entry = c.writeOne(field) catch |err| {
                    try c.fail(work, err);
                    break;
                };
                try entries.append(c.arena, entry);
                report.written += 1;
            };
            // Until an item is fully mirrored, its previous files stay.
            if (work.state != .changed) if (work.old) |old| for (old.entries) |entry| {
                for (entries.items) |new| {
                    if (std.mem.eql(u8, new.path, entry.path)) break;
                } else try entries.append(c.arena, entry);
            };
            item.* = .{
                .vault = work.vault,
                .id = work.id,
                .modified = if (work.state == .failed) "" else work.modified,
                .entries = entries.items,
            };
            report.empty += @intFromBool(item.empty());
        }
        return items;
    }

    fn writeOne(c: *Cycle, field: Wanted) !cache_file.Entry {
        const recipients = try c.store.recipients(c.arena, field.path);
        const ciphertext = try gpg.encrypt(c.arena, c.io, c.client.self_exe, c.settings, recipients.keys, field.value);
        const stamp = try c.store.write(field.path, ciphertext);
        return .{ .path = field.path, .stamp = stamp, .recipients = recipients.hash };
    }

    fn deleteExtra(c: *Cycle, before: @FieldType(Report, "items"), items: []const cache_file.Item, allow: bool, report: *Report) !void {
        // Without a full picture, a file that looks unwanted may only be unknown.
        if (c.vaults_failed > 0) return;
        if (!c.had_cache) for (c.work.items) |work| if (work.state == .failed) return;

        var kept: std.StringHashMapUnmanaged(void) = .empty;
        var kept_inodes: std.AutoHashMapUnmanaged(u64, void) = .empty;
        for (items) |item| for (item.entries) |entry| {
            try kept.put(c.arena, entry.path, {});
            const stamp = try c.store.stamp(entry.path) orelse continue;
            try kept_inodes.put(c.arena, stamp.inode, {});
        };

        const listing = try c.store.list(c.arena);
        var extra: std.ArrayList([]const u8) = .empty;
        var vanished: usize = 0;
        for (listing.entries) |path| {
            if (kept.contains(path)) continue;
            // On a case-insensitive disk, two spellings can name one file.
            if (try c.store.stamp(path)) |stamp| if (kept_inodes.contains(stamp.inode)) continue;
            try extra.append(c.arena, path);
            vanished += @intFromBool(!c.replaced(path));
        }
        if (!allow and vanished > 0 and (c.vault_emptied or items.len == 0 or vanished * 2 > before)) {
            report.deletions_blocked = vanished;
        } else {
            for (extra.items) |path| try c.store.delete(path);
            report.deleted = extra.items.len;
        }
        for (listing.foreign) |path| try c.store.delete(path);
        for (listing.dirs) |path| c.store.deleteIfEmpty(path);
    }

    /// True when the file belonged to an item that still exists, so it was renamed or emptied, not lost.
    fn replaced(c: *Cycle, path: []const u8) bool {
        for (c.work.items) |work| if (work.old) |old| for (old.entries) |entry| {
            if (std.mem.eql(u8, entry.path, path)) return true;
        };
        return false;
    }
};

/// Everything in `arena`, including the report, may hold secrets or point into memory that does.
pub fn run(arena: Allocator, io: Io, settings: config.Settings, options: Options) !Report {
    const private_dir: Io.Dir.Permissions = .fromMode(0o700);
    _ = try Io.Dir.cwd().createDirPathStatus(io, settings.state_dir, private_dir);
    const state = try Io.Dir.openDirAbsolute(io, settings.state_dir, .{ .iterate = true });
    defer state.close(io);
    try state.setPermissions(io, private_dir);
    _ = try state.createDirPathStatus(io, "session", private_dir);
    const lock = state.createFile(io, "lock", .{ .lock = .exclusive, .lock_nonblocking = true, .truncate = false }) catch |err| switch (err) {
        error.WouldBlock => return error.AlreadyRunning,
        else => return err,
    };
    defer lock.close(io);

    const store: Store = try .open(io, settings.store, settings.folder);
    defer store.close();
    try gpg.prepare(arena, io, settings);
    // Everything after this point deals with data from outside.
    const protection = if (!options.confine)
        null
    else if (sandbox.nests)
        sandbox.enter(try policy(arena, settings, options.self_exe))
    else
        sandbox.available();
    const old = try cache_file.load(arena, io, state);
    var cycle: Cycle = .{
        .arena = arena,
        .io = io,
        .settings = settings,
        .store = store,
        .client = .{ .arena = arena, .io = io, .settings = settings, .self_exe = options.self_exe },
        .old = old orelse .{},
        .had_cache = old != null,
    };
    const before = (try store.list(arena)).entries.len;

    try cycle.listVaults();
    if (cycle.vaults_failed == settings.vaults.len) return .{ .problems = cycle.problems.items, .protection = protection };
    try cycle.fetch();
    try cycle.skipCollisions();
    var report: Report = .{ .items = cycle.work.items.len, .protection = protection };
    const items = try cycle.writeAll(&report);
    try cycle.deleteExtra(before, items, options.allow_deletions, &report);
    report.problems = cycle.problems.items;

    try cache_file.save(arena, io, state, .{
        .last_success = if (cycle.vaults_failed == 0) Io.Timestamp.now(io, .real).toSeconds() else cycle.old.last_success,
        .skipped = report.problems.len,
        .deletions_blocked = report.deletions_blocked,
        .items = items,
    });
    return report;
}

/// What this process and all its helpers together may reach. Each helper then gets less.
fn policy(arena: Allocator, settings: config.Settings, self_exe: []const u8) !sandbox.Policy {
    const mirror = try std.fs.path.join(arena, &.{ settings.store, settings.folder });
    const own = [_][]const u8{ settings.store, settings.gnupg_home, settings.token_file orelse "/dev/null" };
    return .{
        .execute = try std.mem.concat(arena, []const u8, &.{ &sandbox.system_programs, &.{ settings.pass_cli, settings.gpg, self_exe } }),
        .read = try std.mem.concat(arena, []const u8, &.{ &sandbox.system_settings, &own }),
        .write = try arena.dupe([]const u8, &.{ settings.state_dir, mirror }),
        .sockets = try std.mem.concat(arena, []const u8, &.{ &sandbox.resolver_sockets, try launcher.gnupgSockets(arena, settings.gnupg_home) }),
        .internet = true,
        .calls = .internet,
    };
}
