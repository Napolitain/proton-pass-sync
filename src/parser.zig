//! Reads Proton's JSON and writes plain string frames. Runs in its own process,
//! because it is the only code that interprets data coming from outside.
const std = @import("std");
const frames = @import("frames.zig");
const sandbox = @import("sandbox.zig");
const Allocator = std.mem.Allocator;

pub const Mode = enum { vaults, list, item };

/// Strings per vault: name, share id.
pub const vault_width = 2;
/// Strings per item in a listing: id, share id, state, modification time, type.
pub const list_width = 5;
/// Strings before the fields of one item: id, share id, state, modification time, title.
pub const item_header = 5;
/// Strings per field: section, name, value. The section is empty for a field outside any section.
pub const field_width = 3;

const Vaults = struct { vaults: []const struct { name: []const u8, share_id: []const u8 } };

const List = struct {
    items: []const struct {
        id: []const u8,
        share_id: []const u8,
        state: []const u8,
        modify_time: []const u8,
        item_type: []const u8,
    },
};

const View = struct {
    item: struct {
        id: []const u8,
        share_id: []const u8,
        state: []const u8,
        modify_time: []const u8,
        content: struct {
            title: []const u8,
            content: struct { Custom: struct { sections: []const Section } },
            extra_fields: []const Field = &.{},
        },
    },
};

const Section = struct { section_name: []const u8, section_fields: []const Field };
const Field = struct { name: []const u8, content: std.json.Value };

pub fn parse(arena: Allocator, mode: Mode, json: []const u8) ![]const []const u8 {
    const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true };
    var out: std.ArrayList([]const u8) = .empty;
    switch (mode) {
        .vaults => {
            const listing = try std.json.parseFromSliceLeaky(Vaults, arena, json, options);
            for (listing.vaults) |vault| try out.appendSlice(arena, &.{ vault.name, vault.share_id });
        },
        .list => {
            const list = try std.json.parseFromSliceLeaky(List, arena, json, options);
            for (list.items) |item| {
                try out.appendSlice(arena, &.{ item.id, item.share_id, item.state, item.modify_time, item.item_type });
            }
        },
        .item => {
            const view = try std.json.parseFromSliceLeaky(View, arena, json, options);
            const item = view.item;
            try out.appendSlice(arena, &.{ item.id, item.share_id, item.state, item.modify_time, item.content.title });
            try appendFields(arena, &out, "", item.content.extra_fields);
            for (item.content.content.Custom.sections) |section| {
                try appendFields(arena, &out, section.section_name, section.section_fields);
            }
        },
    }
    return out.items;
}

fn appendFields(arena: Allocator, out: *std.ArrayList([]const u8), section: []const u8, fields: []const Field) !void {
    for (fields) |field| {
        const value = textValue(field.content) orelse continue;
        if (value.len == 0) continue;
        try out.appendSlice(arena, &.{ section, field.name, value });
    }
}

/// Text and hidden fields look like {"Hidden":"value"}. Other kinds (TOTP, dates) are not mirrored.
fn textValue(content: std.json.Value) ?[]const u8 {
    if (content != .object) return null;
    for ([_][]const u8{ "Hidden", "Text" }) |kind| {
        const value = content.object.get(kind) orelse continue;
        if (value == .string) return value.string;
    }
    return null;
}

/// Entry point of the parser process.
pub fn run(arena: Allocator, io: std.Io, mode: Mode, limit: std.Io.Limit) !void {
    // From here on this process can only use memory and its open pipes.
    _ = sandbox.enter(.{ .calls = .compute });
    var in: std.Io.File.Reader = .initStreaming(.stdin(), io, &.{});
    const json = try in.interface.allocRemaining(arena, limit);
    var buffer: [4096]u8 = undefined;
    var out: std.Io.File.Writer = .initStreaming(.stdout(), io, &buffer);
    try frames.write(&out.interface, try parse(arena, mode, json));
    try out.interface.flush();
}

test "Proton CLI fixtures" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vaults = try parse(a, .vaults,
        \\{"vaults":[{"name":"n","vault_id":"v","share_id":"s"}]}
    );
    for ([_][]const u8{ "n", "s" }, vaults) |e, got| try std.testing.expectEqualStrings(e, got);
    const list = try parse(a, .list,
        \\{"items":[{"id":"i","share_id":"s","state":"Active","modify_time":"t","item_type":"custom","title":"x","flags":[]}]}
    );
    for ([_][]const u8{ "i", "s", "Active", "t", "custom" }, list) |expected, got| try std.testing.expectEqualStrings(expected, got);
    const item = try parse(a, .item,
        \\{"item":{"id":"i","share_id":"s","state":"Active","modify_time":"t","content":{"title":"Svc","note":"",
        \\"content":{"Custom":{"sections":[{"section_name":"prod","section_fields":[
        \\{"name":"token","content":{"Hidden":"fake"}},{"name":"url","content":{"Text":"u"}},{"name":"empty","content":{"Text":""}},
        \\{"name":"code","content":{"Totp":"otpauth://x"}},{"name":"when","content":{"Timestamp":1}},{"name":"new","content":"Unknown"}
        \\]}]}},"extra_fields":[{"name":"user","content":{"Text":"me"}},{"name":"none","content":{"Text":""}},
        \\{"name":"day","content":{"Timestamp":1}}]}},"attachments":[]}
    );
    const expected = [_][]const u8{ "i", "s", "Active", "t", "Svc", "", "user", "me", "prod", "token", "fake", "prod", "url", "u" };
    try std.testing.expectEqual(expected.len, item.len);
    for (expected, item) |e, got| try std.testing.expectEqualStrings(e, got);
}

test "rejects other shapes" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{ "", "[]", "{}", "{\"items\":[{}]}", "{\"items\":[]" }) |json| {
        if (parse(arena.allocator(), .vaults, json)) |_| return error.TestUnexpectedResult else |_| {}
        if (parse(arena.allocator(), .list, json)) |_| return error.TestUnexpectedResult else |_| {}
        if (parse(arena.allocator(), .item, json)) |_| return error.TestUnexpectedResult else |_| {}
    }
}
