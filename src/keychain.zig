//! Keeps the Proton token in the macOS Keychain. Only the program that stored it may read it without
//! asking you, so macOS asks once after an update.
const std = @import("std");
const is_mac = @import("builtin").os.tag == .macos;

const service = "proton-pass-sync";
const account = "proton-token";
const not_found = -25300;

const Ref = ?*anyopaque;
const Api = struct {
    find: *const fn (Ref, u32, [*]const u8, u32, [*]const u8, ?*u32, ?*?[*]u8, ?*Ref) callconv(.c) i32,
    add: *const fn (Ref, u32, [*]const u8, u32, [*]const u8, u32, [*]const u8, ?*Ref) callconv(.c) i32,
    modify: *const fn (Ref, ?*const anyopaque, u32, [*]const u8) callconv(.c) i32,
    free: *const fn (?*anyopaque, ?*anyopaque) callconv(.c) i32,

    /// Loaded when needed, so that building does not need Apple's development kit.
    fn load() error{KeychainFailed}!Api {
        const library = std.c.dlopen("/System/Library/Frameworks/Security.framework/Security", .{ .NOW = true }) orelse return error.KeychainFailed;
        var api: Api = undefined;
        inline for (.{
            .{ "find", "SecKeychainFindGenericPassword" },
            .{ "add", "SecKeychainAddGenericPassword" },
            .{ "modify", "SecKeychainItemModifyAttributesAndData" },
            .{ "free", "SecKeychainItemFreeContent" },
        }) |name| @field(api, name[0]) = @ptrCast(@alignCast(std.c.dlsym(library, name[1]) orelse return error.KeychainFailed));
        return api;
    }
};

/// `keychain` is null for the user's own.
pub fn read(arena: std.mem.Allocator, keychain: Ref) error{ LoginNeeded, KeychainFailed, OutOfMemory }![]const u8 {
    if (!is_mac) return error.LoginNeeded;
    const api: Api = try .load();
    var len: u32 = 0;
    var data: ?[*]u8 = null;
    switch (api.find(keychain, service.len, service, account.len, account, &len, &data, null)) {
        0 => {},
        not_found => return error.LoginNeeded,
        else => return error.KeychainFailed,
    }
    const secret = (data orelse return error.KeychainFailed)[0..len];
    defer {
        std.crypto.secureZero(u8, secret);
        _ = api.free(null, secret.ptr);
    }
    return arena.dupe(u8, secret);
}

/// Adds or replaces the token.
pub fn write(keychain: Ref, token: []const u8) error{KeychainFailed}!void {
    const api: Api = try .load();
    var item: Ref = null;
    const len: u32 = @intCast(token.len);
    const result = switch (api.find(keychain, service.len, service, account.len, account, null, null, &item)) {
        0 => api.modify(item, null, len, token.ptr),
        not_found => api.add(keychain, service.len, service, account.len, account, len, token.ptr, null),
        else => |err| err,
    };
    if (result != 0) return error.KeychainFailed;
}

test "a separate keychain: missing, stored, replaced" {
    if (!is_mac) return error.SkipZigTest;
    const T = std.testing;
    var tmp = T.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(T.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try tmp.dir.realPathFileAlloc(T.io, ".", a);
    const path = try std.fmt.allocPrintSentinel(a, "{s}/test.keychain", .{root}, 0);
    const library = std.c.dlopen("/System/Library/Frameworks/Security.framework/Security", .{ .NOW = true }).?;
    const create: *const fn ([*:0]const u8, u32, [*]const u8, u8, Ref, *Ref) callconv(.c) i32 = @ptrCast(@alignCast(std.c.dlsym(library, "SecKeychainCreate").?));
    var keychain: Ref = null;
    try T.expectEqual(0, create(path, 4, "fake", 0, null, &keychain));
    try T.expectError(error.LoginNeeded, read(a, keychain));
    try write(keychain, "fake-one");
    try T.expectEqualStrings("fake-one", try read(a, keychain));
    try write(keychain, "fake-two");
    try T.expectEqualStrings("fake-two", try read(a, keychain));
}
