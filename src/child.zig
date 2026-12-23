//! Runs a helper program with an explicit environment and bounded time and output.
//! Its error output is discarded because it could contain secrets.
const std = @import("std");
const Io = std.Io;

pub const max_output = 64 << 20;
const timeout_seconds = 60;

pub const Options = struct {
    argv: []const []const u8,
    /// The child sees exactly these variables, nothing inherited.
    env: []const [2][]const u8 = &.{},
    stdin: []const u8 = "",
    timeout: Io.Duration = .fromSeconds(timeout_seconds),
};

pub const Error = error{ ChildFailed, ChildTimedOut, OutOfMemory, Canceled };

/// Returns the child's standard output, allocated in `arena`.
pub fn run(arena: std.mem.Allocator, io: Io, options: Options) Error![]const u8 {
    return runInner(arena, io, options) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.Timeout => error.ChildTimedOut,
        else => error.ChildFailed,
    };
}

fn runInner(arena: std.mem.Allocator, io: Io, options: Options) ![]const u8 {
    var env: std.process.Environ.Map = .init(arena);
    for (options.env) |pair| try env.put(pair[0], pair[1]);

    var process = try std.process.spawn(io, .{
        .argv = options.argv,
        .environ_map = &env,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    const stdin = process.stdin.?;
    process.stdin = null; // closed by feed
    // Written concurrently: the child may fill its output pipe before reading all its input.
    var feeder = io.concurrent(feed, .{ io, stdin, options.stdin }) catch |err| {
        stdin.close(io);
        process.kill(io);
        return err;
    };
    defer {
        process.kill(io);
        feeder.cancel(io);
    }

    var buffer: Io.File.MultiReader.Buffer(1) = undefined;
    var streams: Io.File.MultiReader = undefined;
    streams.init(arena, io, buffer.toStreams(), &.{process.stdout.?});
    defer streams.deinit();
    const deadline: Io.Timeout = .{ .deadline = .fromNow(io, .{ .raw = options.timeout, .clock = .awake }) };
    while (streams.fill(4096, deadline)) |_| {
        if (streams.reader(0).buffered().len > max_output) return error.StreamTooLong;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => |e| return e,
    }
    try streams.checkAnyError();
    if (!(try process.wait(io)).success()) return error.ChildFailed;
    return streams.toOwnedSlice(0);
}

fn feed(io: Io, stdin: Io.File, bytes: []const u8) void {
    defer stdin.close(io);
    // A child that exits early is reported through its exit status.
    stdin.writeStreamingAll(io, bytes) catch {};
}

test "passes input, output and only the given environment" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const big = try a.alloc(u8, 1 << 20); // larger than both pipes
    @memset(big, 'x');
    try std.testing.expectEqualStrings(big, try run(a, io, .{ .argv = &.{ "/bin/sh", "-c", "while read -r l || [ -n \"$l\" ]; do printf %s \"$l\"; done" }, .stdin = big }));
    const out = try run(a, io, .{ .argv = &.{ "/bin/sh", "-c", "echo $A-$HOME" }, .env = &.{.{ "A", "1" }} });
    try std.testing.expectEqualStrings("1-\n", out);
}

test "reports failures and timeouts" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    try std.testing.expectError(error.ChildFailed, run(a, io, .{ .argv = &.{ "/bin/sh", "-c", "exit 3" } }));
    try std.testing.expectError(error.ChildFailed, run(a, io, .{ .argv = &.{"/nonexistent/program"} }));
    try std.testing.expectError(error.ChildTimedOut, run(a, io, .{
        .argv = &.{ "/bin/sh", "-c", "while :; do :; done" },
        .timeout = .fromMilliseconds(50),
    }));
}
