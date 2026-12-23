//! User configuration: a JSON file with metadata only, never a token or a secret.
const std = @import("std");
const names = @import("names.zig");
const Allocator = std.mem.Allocator;

pub const Vault = struct {
    share_id: []const u8,
    /// Optional subfolder, useful when mirroring several vaults.
    folder: []const u8 = "",
};

/// The file as written by the user.
const File = struct {
    vaults: []const Vault,
    pass_cli: []const u8,
    gpg: []const u8,
    store: ?[]const u8 = null,
    folder: []const u8 = "proton",
    state_dir: ?[]const u8 = null,
    token_file: ?[]const u8 = null,
    interval_seconds: u32 = 15 * 60,
};

/// The variables this program reads from its environment.
pub const Environment = struct {
    home: []const u8,
    gnupg_home: ?[]const u8 = null,
    state_home: ?[]const u8 = null,
    credentials: ?[]const u8 = null,
};

pub const Settings = struct {
    vaults: []const Vault,
    pass_cli: []const u8,
    gpg: []const u8,
    store: []const u8,
    folder: []const u8,
    state_dir: []const u8,
    /// Where the Proton token is read from when a login is needed.
    token_file: ?[]const u8,
    interval_seconds: u32,
    home: []const u8,
    gnupg_home: []const u8,
};

pub fn parse(arena: Allocator, json: []const u8, env: Environment) !Settings {
    // Not reporting which key is wrong would be painful, so unknown keys have their own error name.
    const file = std.json.parseFromSliceLeaky(File, arena, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.UnknownField => return error.UnknownConfigKey,
        error.MissingField => return error.MissingConfigKey,
        else => return error.InvalidConfig,
    };
    const settings: Settings = .{
        .vaults = file.vaults,
        .pass_cli = file.pass_cli,
        .gpg = file.gpg,
        .store = file.store orelse try std.fs.path.join(arena, &.{ env.home, ".password-store" }),
        .folder = file.folder,
        .state_dir = file.state_dir orelse if (env.state_home) |dir|
            try std.fs.path.join(arena, &.{ dir, "proton-pass-sync" })
        else
            try std.fs.path.join(arena, &.{ env.home, ".local/state/proton-pass-sync" }),
        .token_file = file.token_file orelse if (env.credentials) |dir|
            try std.fs.path.join(arena, &.{ dir, "proton-token" })
        else
            null,
        .interval_seconds = file.interval_seconds,
        .home = env.home,
        .gnupg_home = env.gnupg_home orelse try std.fs.path.join(arena, &.{ env.home, ".gnupg" }),
    };
    try validate(settings);
    return settings;
}

fn validate(settings: Settings) !void {
    for ([_]?[]const u8{ settings.pass_cli, settings.gpg, settings.store, settings.state_dir, settings.token_file, settings.gnupg_home }) |path| {
        if (path) |p| if (!std.fs.path.isAbsolute(p)) return error.PathMustBeAbsolute;
    }
    names.check(settings.folder) catch return error.InvalidFolder;
    if (settings.interval_seconds < 60) return error.IntervalTooShort;
    if (settings.vaults.len == 0) return error.NoVaults;
    for (settings.vaults, 0..) |vault, i| {
        // A leading dash could be taken for an option by pass-cli.
        if (vault.share_id.len == 0 or vault.share_id[0] == '-') return error.InvalidShareId;
        if (vault.folder.len != 0) names.check(vault.folder) catch return error.InvalidFolder;
        for (settings.vaults[0..i]) |other| if (std.mem.eql(u8, other.share_id, vault.share_id)) return error.DuplicateVault;
    }
}

const test_env: Environment = .{ .home = "/home/fake" };

test "defaults" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const json =
        \\{"vaults":[{"share_id":"s"}],"pass_cli":"/bin/pass-cli","gpg":"/bin/gpg"}
    ;
    const s = try parse(arena.allocator(), json, test_env);
    try std.testing.expectEqualStrings("/home/fake/.password-store", s.store);
    try std.testing.expectEqualStrings("proton", s.folder);
    try std.testing.expectEqualStrings("/home/fake/.local/state/proton-pass-sync", s.state_dir);
    try std.testing.expectEqualStrings("/home/fake/.gnupg", s.gnupg_home);
    try std.testing.expectEqual(null, s.token_file);
    try std.testing.expectEqual(900, s.interval_seconds);
    const systemd = try parse(arena.allocator(), json, .{ .home = "/h", .state_home = "/state", .credentials = "/run/cred" });
    try std.testing.expectEqualStrings("/state/proton-pass-sync", systemd.state_dir);
    try std.testing.expectEqualStrings("/run/cred/proton-token", systemd.token_file.?);
}

test "rejects unsafe or unknown settings" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_]struct { anyerror, []const u8 }{
        .{ error.InvalidConfig, "{" },
        .{ error.MissingConfigKey, "{}" },
        .{ error.UnknownConfigKey, "{\"token\":\"x\"}" },
        .{ error.NoVaults, "{\"vaults\":[],\"pass_cli\":\"/p\",\"gpg\":\"/g\"}" },
        .{ error.PathMustBeAbsolute, "{\"vaults\":[{\"share_id\":\"s\"}],\"pass_cli\":\"pass-cli\",\"gpg\":\"/g\"}" },
        .{ error.PathMustBeAbsolute, "{\"vaults\":[{\"share_id\":\"s\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\",\"token_file\":\"t\"}" },
        .{ error.InvalidFolder, "{\"vaults\":[{\"share_id\":\"s\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\",\"folder\":\"..\"}" },
        .{ error.InvalidFolder, "{\"vaults\":[{\"share_id\":\"s\",\"folder\":\"a/b\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\"}" },
        .{ error.InvalidShareId, "{\"vaults\":[{\"share_id\":\"--x\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\"}" },
        .{ error.DuplicateVault, "{\"vaults\":[{\"share_id\":\"s\"},{\"share_id\":\"s\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\"}" },
        .{ error.IntervalTooShort, "{\"vaults\":[{\"share_id\":\"s\"}],\"pass_cli\":\"/p\",\"gpg\":\"/g\",\"interval_seconds\":59}" },
    };
    for (cases) |case| try std.testing.expectError(case[0], parse(arena.allocator(), case[1], test_env));
}
