//! Stops the sync at every single filesystem change, as a crash or power loss would, and checks that
//! the next sync repairs everything.
const std = @import("std");
const options = @import("options");
const harness = @import("harness.zig");
const Harness = harness.Harness;
const Io = std.Io;
const Dir = Io.Dir;
const T = std.testing;

/// Changes still allowed before the simulated crash. The Io callbacks cannot carry this themselves.
var left: usize = 0;
var crashed = false;

fn alive() bool {
    if (left == 0) crashed = true else left -= 1;
    return !crashed;
}

fn wrap(comptime name: []const u8) @FieldType(Io.VTable, name) {
    const Fn = @typeInfo(@FieldType(Io.VTable, name)).pointer.child;
    const params = @typeInfo(Fn).@"fn".param_types;
    const Return = @typeInfo(Fn).@"fn".return_type.?;
    return switch (params.len) {
        2 => &struct {
            fn f(u: ?*anyopaque, a: params[1].?) Return {
                return if (alive()) @field(T.io.vtable, name)(u, a) else error.Unexpected;
            }
        }.f,
        3 => &struct {
            fn f(u: ?*anyopaque, a: params[1].?, b: params[2].?) Return {
                return if (alive()) @field(T.io.vtable, name)(u, a, b) else error.Unexpected;
            }
        }.f,
        4 => &struct {
            fn f(u: ?*anyopaque, a: params[1].?, b: params[2].?, c: params[3].?) Return {
                return if (alive()) @field(T.io.vtable, name)(u, a, b, c) else error.Unexpected;
            }
        }.f,
        5 => &struct {
            fn f(u: ?*anyopaque, a: params[1].?, b: params[2].?, c: params[3].?, d: params[4].?) Return {
                return if (alive()) @field(T.io.vtable, name)(u, a, b, c, d) else error.Unexpected;
            }
        }.f,
        else => @compileError("unsupported"),
    };
}

test "a crash at any step is repaired by the next sync" {
    try crashEverywhere(options.crash_first_sync);
}

fn crashEverywhere(first_sync: bool) !void {
    var vtable = T.io.vtable.*;
    inline for (.{ "dirCreateDir", "dirCreateDirPath", "dirCreateFile", "dirCreateFileAtomic", "dirRename", "dirDeleteFile", "dirDeleteDir", "fileSync" }) |name| {
        @field(vtable, name) = wrap(name);
    }
    const io: Io = .{ .userdata = T.io.userdata, .vtable = &vtable };

    const item = harness.item;
    const changed = harness.changed;
    const before = [_]harness.World.Item{ item("1", "a", "a1"), item("2", "b", "b1"), item("3", "c", "c1"), item("4", "d", "d1") };
    // One change of each kind: new value, rename, deletion, untouched, new item.
    const after = [_]harness.World.Item{ changed("1", "a", "a2"), changed("2", "moved", "b1"), before[3], item("5", "e", "e1") };

    var steps: usize = 0;
    while (true) : (steps += 1) {
        var h: Harness = undefined;
        try h.init();
        defer h.deinit();
        errdefer std.debug.print("crash after {d} changes, first sync: {}\n", .{ steps, first_sync });
        if (!first_sync) {
            try h.set(.{ .items = &before });
            _ = try h.syncOk();
        }
        try h.set(.{ .items = &after });
        left = steps;
        crashed = false;
        if (h.syncWith(io, false)) |_| {} else |_| {}
        if (!first_sync) {
            // Readers see a whole old or new value at all times.
            const a = (try h.show("a/prod/token")) orelse return error.EntryMissing;
            try T.expect(std.mem.eql(u8, a, "a1") or std.mem.eql(u8, a, "a2"));
            try T.expect(try h.show("b/prod/token") != null or try h.show("moved/prod/token") != null);
            try h.expect("d/prod/token", "d1");
        }
        _ = try h.syncOk();
        try h.expect("a/prod/token", "a2");
        try h.expect("moved/prod/token", "b1");
        try h.expect("d/prod/token", "d1");
        try h.expect("e/prod/token", "e1");
        try T.expectEqual(4 * 3, (try h.files()).len); // each entry and its two folders, no leftovers
        if (!crashed) break;
    }
    try T.expect(steps > 15);
}
