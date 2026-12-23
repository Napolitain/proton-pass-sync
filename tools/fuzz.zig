//! Runs the fuzz tests for a limited number of inputs and fails if one crashes.
//! Usage: fuzz <zig-exe> <limit>    (from the project root, normally through `zig build fuzz`)
//!
//! Needed because `zig build test --fuzz=<limit>` (Zig 0.17.1) exits 0 even after finding a crash.
const std = @import("std");

const crash_path = ".zig-cache/f/crash";

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) return error.Usage;

    const cwd = std.Io.Dir.cwd();
    cwd.deleteFile(io, crash_path) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };

    const limit = try std.fmt.allocPrint(arena, "--fuzz={s}", .{args[2]});
    var child = try std.process.spawn(io, .{ .argv = &.{ args[1], "build", "test", limit } });
    const term = try child.wait(io);

    const crashed = if (cwd.access(io, crash_path, .{})) true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    if (crashed) std.debug.print("fuzzing found a failing input, saved to {s}\n", .{crash_path});
    if (crashed or !term.success()) std.process.exit(1);
}
