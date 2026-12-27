//! Commands and messages.
const std = @import("std");
const builtin = @import("builtin");
const cache_file = @import("cache.zig");
const child = @import("child.zig");
const config = @import("config.zig");
const launcher = @import("launcher.zig");
const memory = @import("memory.zig");
const sandbox = @import("sandbox.zig");
const parser = @import("parser.zig");
const sync = @import("sync.zig");
const token = @import("token.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const usage =
    \\Mirrors Proton Pass custom items into a folder of your GNU pass store.
    \\
    \\Usage: proton-pass-sync [--config FILE] COMMAND
    \\
    \\Commands:
    \\  run                        keep the mirror up to date
    \\  sync [--allow-deletions]   update it once; the option confirms a large cleanup
    \\  status                     show the last successful sync
    \\  set-token                  ask for the Proton token and store it encrypted
    \\
;

const stale_after = 24 * 60 * 60;

const Command = union(enum) { run, sync: struct { allow_deletions: bool }, status, set_token, help, parse: parser.Mode, exec: Exec };

/// Internal: see launcher.zig.
const Exec = struct { role: launcher.Role, folder: []const u8, argv: []const []const u8 };
const Arguments = struct { config: ?[]const u8 = null, command: Command };

fn parseArguments(args: []const []const u8) error{Usage}!Arguments {
    var rest = args;
    var path: ?[]const u8 = null;
    if (rest.len >= 2 and std.mem.eql(u8, rest[0], "--config")) {
        path = rest[1];
        rest = rest[2..];
    }
    if (rest.len == 0) return error.Usage;
    const name = rest[0];
    const options = rest[1..];
    const command: Command = command: {
        if (std.mem.eql(u8, name, "__parse") and options.len == 1) {
            break :command .{ .parse = std.meta.stringToEnum(parser.Mode, options[0]) orelse return error.Usage };
        }
        if (std.mem.eql(u8, name, "__exec") and options.len >= 3) break :command .{ .exec = .{
            .role = std.meta.stringToEnum(launcher.Role, options[0]) orelse return error.Usage,
            .folder = options[1],
            .argv = options[2..],
        } };
        if (std.mem.eql(u8, name, "sync")) {
            if (options.len == 0) break :command .{ .sync = .{ .allow_deletions = false } };
            if (options.len == 1 and std.mem.eql(u8, options[0], "--allow-deletions")) break :command .{ .sync = .{ .allow_deletions = true } };
            return error.Usage;
        }
        if (options.len != 0) return error.Usage;
        if (std.mem.eql(u8, name, "run")) break :command .run;
        if (std.mem.eql(u8, name, "status")) break :command .status;
        if (std.mem.eql(u8, name, "set-token")) break :command .set_token;
        if (std.mem.eql(u8, name, "help") or std.mem.eql(u8, name, "--help") or std.mem.eql(u8, name, "-h")) break :command .help;
        return error.Usage;
    };
    return .{ .config = path, .command = command };
}

/// Returns the exit code.
pub fn main(init: std.process.Init) u8 {
    hideMemory();
    var buffer: [1024]u8 = undefined;
    var stderr: Io.File.Writer = .initStreaming(.stderr(), init.io, &buffer);
    const log = &stderr.interface;
    defer log.flush() catch {};
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 1;
    const arguments = parseArguments(args[1..]) catch {
        log.writeAll(usage) catch {};
        return 2;
    };
    return execute(init, arguments, log) catch |err| {
        log.print("error: {s}\n", .{explain(err)}) catch {};
        return 1;
    };
}

fn execute(init: std.process.Init, arguments: Arguments, log: *Io.Writer) !u8 {
    const io = init.io;
    switch (arguments.command) {
        .help => {
            try log.writeAll(usage);
            return 0;
        },
        .parse => |mode| {
            var wiping: memory.Wiping = .{ .child = std.heap.page_allocator };
            var arena: std.heap.ArenaAllocator = .init(wiping.allocator());
            defer arena.deinit();
            try parser.run(arena.allocator(), io, mode, .limited(child.max_output));
            return 0;
        },
        .exec => |e| try launcher.exec(init.arena.allocator(), io, e.role, e.folder, e.argv),
        .set_token => {
            const directory = try configDirectory(init.arena.allocator(), init.environ_map);
            return setToken(io, try std.fs.path.join(init.arena.allocator(), &.{ directory, "token.cred" }), log);
        },
        else => {},
    }
    const arena = init.arena.allocator();
    const settings = try loadSettings(arena, io, init.environ_map, arguments.config);
    switch (arguments.command) {
        .status => return status(arena, io, settings, log),
        .sync => |options| {
            const self_exe = try std.process.executablePathAlloc(io, arena);
            return @intFromBool(!try cycle(io, settings, .{ .self_exe = self_exe, .allow_deletions = options.allow_deletions, .confine = true }, log));
        },
        .run => {
            // Each cycle is a new process: secrets disappear with it, and it confines itself to the
            // folders as they are now. This one never sees any data.
            const self_exe = try std.process.executablePathAlloc(io, arena);
            const once: []const []const u8 = if (arguments.config) |path| &.{ self_exe, "--config", path, "sync" } else &.{ self_exe, "sync" };
            var failures: u5 = 0;
            while (true) {
                var process = try std.process.spawn(io, .{ .argv = once, .stdin = .ignore, .stdout = .ignore });
                failures = if ((try process.wait(io)).success()) 0 else failures +| 1;
                // The boot clock keeps counting during sleep, so a laptop syncs soon after waking up.
                try io.sleep(.fromSeconds(delay(settings.interval_seconds, failures)), .boot);
            }
        },
        .help, .parse, .exec, .set_token => unreachable,
    }
}

/// Retries after 1, 2, 4... minutes, but never less often than the normal interval.
fn delay(interval: u32, failures: u5) u32 {
    if (failures == 0) return interval;
    return @min(interval, @as(u32, 60) << @min(failures - 1, 10));
}

/// Runs one cycle and logs its result. Returns whether nothing needs attention.
fn cycle(io: Io, settings: config.Settings, options: sync.Options, log: *Io.Writer) !bool {
    var wiping: memory.Wiping = .{ .child = std.heap.page_allocator };
    var arena: std.heap.ArenaAllocator = .init(wiping.allocator());
    defer arena.deinit();
    const report = try sync.run(arena.allocator(), io, settings, options);
    try describe(report, log);
    return report.healthy();
}

fn describe(report: sync.Report, log: *Io.Writer) !void {
    if (report.protection) |protection| try log.print("sandbox: {f}\n", .{protection});
    for (report.problems) |problem| {
        try log.print("skipped {t} {s}: {s}\n", .{ problem.kind, problem.id, explain(problem.reason) });
    }
    if (report.deletions_blocked > 0) {
        try log.print(
            "kept {d} entries that disappeared from Proton; if that is expected, run: proton-pass-sync sync --allow-deletions\n",
            .{report.deletions_blocked},
        );
    }
    if (report.empty > 0) try log.print("nothing to mirror in {d} items: they have no text or hidden fields\n", .{report.empty});
    try log.print("items: {d}, written: {d}, deleted: {d}, skipped: {d}\n", .{ report.items, report.written, report.deleted, report.problems.len });
}

fn status(arena: Allocator, io: Io, settings: config.Settings, log: *Io.Writer) !u8 {
    const state = Io.Dir.openDirAbsolute(io, settings.state_dir, .{}) catch |err| switch (err) {
        error.FileNotFound => {
            try log.writeAll("never synced\n");
            return 1;
        },
        else => return err,
    };
    defer state.close(io);
    const cache = try cache_file.load(arena, io, state) orelse cache_file.Cache{};
    try log.print("sandbox: {f}\n", .{sandbox.available()});
    return describeStatus(cache, Io.Timestamp.now(io, .real).toSeconds(), log);
}

fn describeStatus(cache: cache_file.Cache, now: i64, log: *Io.Writer) !u8 {
    const last = cache.last_success orelse {
        try log.writeAll("never synced\n");
        return 1;
    };
    var entries: usize = 0;
    var empty: usize = 0;
    for (cache.items) |item| {
        entries += item.entries.len;
        empty += @intFromBool(item.empty());
    }
    const age = @max(0, now - last);
    try log.print("last sync: {d} minutes ago, items: {d}, empty: {d}, entries: {d}, skipped: {d}, deletions waiting: {d}\n", .{
        @divFloor(age, 60), cache.items.len, empty, entries, cache.skipped, cache.deletions_blocked,
    });
    return @intFromBool(age > stale_after or cache.skipped > 0 or cache.deletions_blocked > 0);
}

fn setToken(io: Io, path: []const u8, log: *Io.Writer) !u8 {
    var wiping: memory.Wiping = .{ .child = std.heap.page_allocator };
    var arena: std.heap.ArenaAllocator = .init(wiping.allocator());
    defer arena.deinit();
    try token.store(arena.allocator(), io, path, try token.ask(arena.allocator(), io, log));
    if (builtin.os.tag == .macos)
        try log.writeAll("stored in your Keychain\n")
    else
        try log.print("stored in {s}; now run: systemctl --user restart proton-pass-sync\n", .{path});
    return 0;
}

fn configDirectory(arena: Allocator, env: *const std.process.Environ.Map) ![]const u8 {
    if (env.get("XDG_CONFIG_HOME")) |dir| return std.fs.path.join(arena, &.{ dir, "proton-pass-sync" });
    return std.fs.path.join(arena, &.{ env.get("HOME") orelse return error.HomeNotSet, ".config/proton-pass-sync" });
}

fn loadSettings(arena: Allocator, io: Io, env: *const std.process.Environ.Map, given: ?[]const u8) !config.Settings {
    const home = env.get("HOME") orelse return error.HomeNotSet;
    const path = given orelse try std.fs.path.join(arena, &.{ try configDirectory(arena, env), "config.json" });
    const json = Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => return error.ConfigNotFound,
        else => return err,
    };
    return config.parse(arena, json, .{
        .home = home,
        .gnupg_home = env.get("GNUPGHOME"),
        .state_home = env.get("XDG_STATE_HOME"),
        .credentials = env.get("CREDENTIALS_DIRECTORY"),
    });
}

/// No core dumps, and on Linux no reading of our memory by other programs of the same user.
fn hideMemory() void {
    std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch {};
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.prctl(@backingInt(std.os.linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
    }
}

fn explain(err: anyerror) []const u8 {
    return switch (err) {
        error.AmbiguousVault => "the Proton token sees several vaults with this name",
        error.AlreadyRunning => "another sync is running",
        error.ChildFailed => "pass-cli failed; Proton may be unreachable",
        error.ChildTimedOut => "a helper program took too long",
        error.ConfigNotFound => "no configuration file",
        error.CredentialsFailed => "systemd-creds could not encrypt the token",
        error.DuplicatePath => "another item or field uses the same name",
        error.EncryptionFailed => "gpg could not encrypt; check the keys in .gpg-id",
        error.FolderNotOurs => "the mirror folder exists but was not created by proton-pass-sync",
        error.InvalidConfig => "the configuration is not valid JSON of the expected shape",
        error.InvalidName => "the title, a section or a field name cannot be used as a file name",
        error.ItemNotActive => "the item was moved to the trash during the sync",
        error.KeychainFailed => "the Keychain refused access",
        error.LoginFailed => "Proton refused the login or is unreachable",
        error.LoginNeeded => "not logged in, and there is no token; run proton-pass-sync set-token",
        error.MissingConfigKey => "the configuration needs vaults, pass_cli and gpg",
        error.NoRecipients => "no .gpg-id found; run pass init first",
        error.PathMustBeAbsolute => "paths in the configuration must be absolute",
        error.StoreNotFound => "the GNU pass store does not exist; run pass init first",
        error.TokenUnreadable => "the token is missing, empty or damaged",
        error.UnexpectedProtonData => "pass-cli returned data in an unknown format",
        error.UnknownConfigKey => "the configuration has an unknown key",
        error.VaultNotVisible => "the Proton token sees no vault with this name",
        else => @errorName(err),
    };
}

test parseArguments {
    const T = std.testing;
    try T.expectEqual(Command.set_token, (try parseArguments(&.{"set-token"})).command);
    try T.expectEqual(Command.run, (try parseArguments(&.{"run"})).command);
    const with_config = try parseArguments(&.{ "--config", "/c", "sync", "--allow-deletions" });
    try T.expectEqualStrings("/c", with_config.config.?);
    try T.expect(with_config.command.sync.allow_deletions);
    try T.expect(!(try parseArguments(&.{"sync"})).command.sync.allow_deletions);
    try T.expectEqual(parser.Mode.item, (try parseArguments(&.{ "__parse", "item" })).command.parse);
    for ([_][]const []const u8{ &.{}, &.{"--config"}, &.{"nope"}, &.{ "run", "x" }, &.{ "sync", "x" }, &.{"__parse"}, &.{ "__parse", "x" } }) |args| {
        try T.expectError(error.Usage, parseArguments(args));
    }
}

test delay {
    try std.testing.expectEqual(900, delay(900, 0));
    for ([_]u32{ 60, 120, 240, 480, 900, 900 }, 1..) |seconds, failures| try std.testing.expectEqual(seconds, delay(900, @intCast(failures)));
    try std.testing.expectEqual(900, delay(900, 31));
    try std.testing.expectEqual(61440, delay(1 << 30, 31));
}

test describeStatus {
    var buffer: [1024]u8 = undefined;
    var log: Io.Writer = .fixed(&buffer);
    try std.testing.expectEqual(1, try describeStatus(.{}, 0, &log));
    try std.testing.expectEqual(0, try describeStatus(.{ .last_success = 0 }, stale_after, &log));
    try std.testing.expectEqual(1, try describeStatus(.{ .last_success = 0 }, stale_after + 1, &log));
    try std.testing.expectEqual(1, try describeStatus(.{ .last_success = 0, .skipped = 1 }, 0, &log));
    try std.testing.expectEqual(1, try describeStatus(.{ .last_success = 0, .deletions_blocked = 1 }, 0, &log));
}

test describe {
    var buffer: [512]u8 = undefined;
    var log: Io.Writer = .fixed(&buffer);
    try describe(.{ .items = 2, .written = 3, .problems = &.{.{ .kind = .item, .id = "abc", .reason = error.DuplicatePath }}, .deletions_blocked = 4 }, &log);
    try std.testing.expectEqualStrings(
        \\skipped item abc: another item or field uses the same name
        \\kept 4 entries that disappeared from Proton; if that is expected, run: proton-pass-sync sync --allow-deletions
        \\items: 2, written: 3, deleted: 0, skipped: 1
        \\
    , log.buffered());
}
