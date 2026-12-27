//! Reads vaults through Proton's own pass-cli, using a login session private to this program.
const std = @import("std");
const child = @import("child.zig");
const config = @import("config.zig");
const frames = @import("frames.zig");
const parser = @import("parser.zig");
const token_store = @import("token.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Vault = struct { name: []const u8, share_id: []const u8 };
pub const Listed = struct { id: []const u8, modified: []const u8 };
pub const Field = struct { section: []const u8, name: []const u8, value: []const u8 };
pub const Item = struct { modified: []const u8, title: []const u8, fields: []const Field };

pub const Client = struct {
    arena: Allocator,
    io: Io,
    settings: config.Settings,
    /// This program's own executable, started again as the parser.
    self_exe: []const u8,
    login_tried: bool = false,

    /// Lists the vaults that this login can see.
    pub fn vaults(client: *Client) ![]const Vault {
        const json = try client.callLoggedIn(&.{ "vault", "list", "--output", "json" });
        return decodeVaults(client.arena, try client.parse(.vaults, json));
    }

    /// Lists active custom items.
    pub fn list(client: *Client, share_id: []const u8) ![]const Listed {
        const json = try client.callLoggedIn(&.{ "item", "list", try client.option("--share-id=", share_id), "--filter-type", "custom", "--filter-state", "active", "--output", "json" });
        return decodeList(client.arena, try client.parse(.list, json), share_id);
    }

    pub fn view(client: *Client, share_id: []const u8, id: []const u8) !Item {
        const json = try client.call(&.{ "item", "view", try client.option("--share-id=", share_id), try client.option("--item-id=", id), "--output", "json" }, null);
        return decodeItem(client.arena, try client.parse(.item, json), share_id, id);
    }

    /// Name and value in one argument, because an ID may start with a dash.
    fn option(client: *Client, name: []const u8, value: []const u8) ![]const u8 {
        return std.mem.concat(client.arena, u8, &.{ name, value });
    }

    /// Logs in and tries again, once, if the session does not work.
    fn callLoggedIn(client: *Client, args: []const []const u8) ![]const u8 {
        return client.call(args, null) catch |err| {
            if (err != error.ChildFailed or client.login_tried) return err;
            client.login_tried = true;
            try client.login();
            return client.call(args, null);
        };
    }

    fn login(client: *Client) !void {
        const token = try token_store.load(client.arena, client.io, client.settings);
        _ = client.call(&.{"login"}, token) catch |err| return if (err == error.ChildFailed) error.LoginFailed else err;
    }

    fn call(client: *Client, args: []const []const u8, token: ?[]const u8) ![]const u8 {
        const arena = client.arena;
        const session = try std.fs.path.join(arena, &.{ client.settings.state_dir, "session" });
        const launch = [_][]const u8{ client.self_exe, "__exec", "internet", session, client.settings.pass_cli };
        const argv = try std.mem.concat(arena, []const u8, &.{ &launch, args });
        var env: std.ArrayList([2][]const u8) = .empty;
        try env.appendSlice(arena, &.{
            // The only folder it can write to.
            .{ "HOME", session },
            .{ "PROTON_PASS_SESSION_DIR", session },
            .{ "PROTON_PASS_KEY_PROVIDER", "fs" },
            .{ "PROTON_PASS_NO_UPDATE_CHECK", "1" },
            .{ "PROTON_PASS_DISABLE_TELEMETRY", "1" },
            .{ "PASS_LOG_LEVEL", "off" },
            .{ "MUON_LOG_LEVEL", "off" },
        });
        if (token) |value| try env.append(arena, .{ "PROTON_PASS_PERSONAL_ACCESS_TOKEN", value });
        return child.run(arena, client.io, .{ .argv = argv, .env = env.items });
    }

    fn parse(client: *Client, mode: parser.Mode, json: []const u8) ![]const []const u8 {
        const bytes = child.run(client.arena, client.io, .{
            .argv = &.{ client.self_exe, "__parse", @tagName(mode) },
            .stdin = json,
        }) catch |err| return if (err == error.ChildFailed) error.UnexpectedProtonData else err;
        return frames.read(client.arena, bytes);
    }
};

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn active(state: []const u8) bool {
    return std.ascii.eqlIgnoreCase(state, "active");
}

fn decodeVaults(arena: Allocator, strings: []const []const u8) ![]const Vault {
    if (strings.len % parser.vault_width != 0) return error.UnexpectedProtonData;
    const found = try arena.alloc(Vault, strings.len / parser.vault_width);
    for (found, 0..) |*vault, i| {
        const name, const share_id = strings[i * parser.vault_width ..][0..parser.vault_width].*;
        if (share_id.len == 0) return error.UnexpectedProtonData;
        vault.* = .{ .name = name, .share_id = share_id };
    }
    return found;
}

/// One unexpected record rejects the whole listing: a listing we do not understand must not cause deletions.
fn decodeList(arena: Allocator, strings: []const []const u8, share_id: []const u8) ![]const Listed {
    if (strings.len % parser.list_width != 0) return error.UnexpectedProtonData;
    const items = try arena.alloc(Listed, strings.len / parser.list_width);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (items, 0..) |*item, i| {
        const id, const share, const state, const modified, const kind = strings[i * parser.list_width ..][0..parser.list_width].*;
        if (id.len == 0 or modified.len == 0) return error.UnexpectedProtonData;
        if (!eql(share, share_id) or !active(state) or !eql(kind, "custom")) return error.UnexpectedProtonData;
        if ((try seen.getOrPut(arena, id)).found_existing) return error.UnexpectedProtonData;
        item.* = .{ .id = id, .modified = modified };
    }
    return items;
}

fn decodeItem(arena: Allocator, strings: []const []const u8, share_id: []const u8, wanted: []const u8) !Item {
    if (strings.len < parser.item_header) return error.UnexpectedProtonData;
    const id, const share, const state, const modified, const title = strings[0..parser.item_header].*;
    if (!eql(id, wanted) or !eql(share, share_id) or modified.len == 0) return error.UnexpectedProtonData;
    // Trashed since it was listed. The next listing will not contain it.
    if (!active(state)) return error.ItemNotActive;
    const rest = strings[parser.item_header..];
    if (rest.len % parser.field_width != 0) return error.UnexpectedProtonData;
    const fields = try arena.alloc(Field, rest.len / parser.field_width);
    for (fields, 0..) |*field, i| {
        const section, const name, const value = rest[i * parser.field_width ..][0..parser.field_width].*;
        field.* = .{ .section = section, .name = name, .value = value };
    }
    return .{ .modified = modified, .title = title, .fields = fields };
}

test decodeVaults {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualDeep(&[_]Vault{.{ .name = "v", .share_id = "-s" }}, try decodeVaults(a, &.{ "v", "-s" }));
    for ([_][]const []const u8{ &.{"v"}, &.{ "v", "" } }) |strings| {
        try std.testing.expectError(error.UnexpectedProtonData, decodeVaults(a, strings));
    }
}

test decodeList {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqual(0, (try decodeList(a, &.{}, "s")).len);
    const good = [_][]const u8{ "i", "s", "Active", "t", "custom" };
    try std.testing.expectEqualStrings("t", (try decodeList(a, &good, "s"))[0].modified);
    const bad = [_][]const []const u8{
        good[0..4],
        &.{ "", "s", "Active", "t", "custom" },
        &.{ "i", "other", "Active", "t", "custom" },
        &.{ "i", "s", "Trashed", "t", "custom" },
        &.{ "i", "s", "Active", "", "custom" },
        &.{ "i", "s", "Active", "t", "login" },
        &(good ++ good),
    };
    for (bad) |strings| try std.testing.expectError(error.UnexpectedProtonData, decodeList(a, strings, "s"));
}

test decodeItem {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const item = try decodeItem(a, &.{ "i", "s", "active", "t", "Svc", "prod", "token", "fake" }, "s", "i");
    try std.testing.expectEqualStrings("Svc", item.title);
    try std.testing.expectEqualDeep(Field{ .section = "prod", .name = "token", .value = "fake" }, item.fields[0]);
    try std.testing.expectError(error.ItemNotActive, decodeItem(a, &.{ "i", "s", "Trashed", "t", "Svc" }, "s", "i"));
    const bad = [_][]const []const u8{
        &.{ "i", "s", "Active", "t" },
        &.{ "j", "s", "Active", "t", "Svc" },
        &.{ "i", "x", "Active", "t", "Svc" },
        &.{ "i", "s", "Active", "", "Svc" },
        &.{ "i", "s", "Active", "t", "Svc", "prod" },
    };
    for (bad) |strings| try std.testing.expectError(error.UnexpectedProtonData, decodeItem(a, strings, "s", "i"));
}
