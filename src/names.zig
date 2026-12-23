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

/// Path relative to the mirror folder: [vault folder/]title/section/field.gpg
pub fn entryPath(
    arena: std.mem.Allocator,
    vault_folder: []const u8,
    title: []const u8,
    section: []const u8,
    field: []const u8,
) (Error || std.mem.Allocator.Error)![]u8 {
    for ([_][]const u8{ title, section, field }) |name| try check(name);
    if (vault_folder.len == 0) return std.mem.concat(arena, u8, &.{ title, "/", section, "/", field, suffix });
    try check(vault_folder);
    return std.mem.concat(arena, u8, &.{ vault_folder, "/", title, "/", section, "/", field, suffix });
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
    try std.testing.expectEqualStrings("svc/prod/token.gpg", try entryPath(a, "", "svc", "prod", "token"));
    try std.testing.expectEqualStrings("tokens/svc/prod/token.gpg", try entryPath(a, "tokens", "svc", "prod", "token"));
    try std.testing.expectError(error.InvalidName, entryPath(a, "", "svc", "..", "token"));
    try std.testing.expectError(error.InvalidName, entryPath(a, "../x", "svc", "prod", "token"));
    try std.testing.expectEqualStrings("svc/token.gpg", try foldAlloc(a, "SVC/Token.gpg"));
}
