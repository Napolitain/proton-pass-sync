//! Turns Proton titles, sections and field names into safe relative paths.
const std = @import("std");

pub const suffix = ".gpg";
pub const recipients_file = ".gpg-id";
/// Marks the folder as created by this program.
pub const marker_file = ".proton-pass-sync";

const reserved = [_][]const u8{ ".", "..", ".git", ".gitattributes", ".extensions", recipients_file, marker_file };
const max_component = 255 - suffix.len;

pub const Error = error{InvalidName};

pub fn check(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_component) return error.InvalidName;
    if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidName;
    for (reserved) |word| if (std.ascii.eqlIgnoreCase(name, word)) return error.InvalidName;
    for (name) |byte| switch (byte) {
        '/', '\\', 0...0x1f, 0x7f => return error.InvalidName,
        else => {},
    };
}

/// Path relative to the mirror folder: vault/title/[section/]field.gpg
pub fn entryPath(
    arena: std.mem.Allocator,
    vault: []const u8,
    title: []const u8,
    section: []const u8,
    field: []const u8,
) (Error || std.mem.Allocator.Error)![]u8 {
    var path: std.ArrayList(u8) = .empty;
    for ([_][]const u8{ vault, title, section, field }, 0..) |name, i| {
        if (i == 2 and name.len == 0) continue; // directly in the item
        try check(name);
        if (path.items.len != 0) try path.append(arena, '/');
        try path.appendSlice(arena, name);
    }
    try path.appendSlice(arena, suffix);
    return path.items;
}

/// Key under which names that differ only by ASCII case collide, as they do on macOS.
pub fn foldAlloc(arena: std.mem.Allocator, path: []const u8) std.mem.Allocator.Error![]u8 {
    return std.ascii.allocLowerString(arena, path);
}

test check {
    for ([_][]const u8{ "GitHub", "api token", ".env", "caf\u{e9}", &@as([251]u8, @splat('a')) }) |name| try check(name);
    for ([_][]const u8{
        "", ".", "..", ".git", ".GIT", ".gpg-id", ".proton-pass-sync", "a/b", "a\\b", "line\nbreak", "nul\x00", "del\x7f", "\xff", &@as([252]u8, @splat('a')),
    }) |name| try std.testing.expectError(error.InvalidName, check(name));
}

test entryPath {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("v/svc/prod/token.gpg", try entryPath(a, "v", "svc", "prod", "token"));
    try std.testing.expectEqualStrings("v/svc/token.gpg", try entryPath(a, "v", "svc", "", "token"));
    for ([_][4][]const u8{
        .{ "", "svc", "prod", "token" },
        .{ "../x", "svc", "prod", "token" },
        .{ "v", "", "prod", "token" },
        .{ "v", "svc", "..", "token" },
        .{ "v", "svc", "prod", "" },
    }) |parts| try std.testing.expectError(error.InvalidName, entryPath(a, parts[0], parts[1], parts[2], parts[3]));
    try std.testing.expectEqualStrings("svc/token.gpg", try foldAlloc(a, "SVC/Token.gpg"));
}
