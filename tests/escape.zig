//! Runs a hostile program in place of pass-cli, gpg and the parser, and checks what it can reach.
const std = @import("std");
const builtin = @import("builtin");
const lib = @import("proton_pass_sync");
const options = @import("options");
const harness = @import("harness.zig");
const linux = std.os.linux;
const T = std.testing;

const Expect = struct { []const u8, []const []const u8 };

/// Starts the probe through the launcher and compares the result of each attempt.
fn check(h: *harness.Harness, role: []const u8, folder: []const u8, cases: []const Expect) !void {
    const a = h.arena.allocator();
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(a, &.{ try h.exe(), "__exec", role, folder, try std.Io.Dir.cwd().realPathFileAlloc(T.io, options.probe, a) });
    for (cases) |case| try argv.append(a, case[0]);
    const result = try std.process.run(a, T.io, .{ .argv = argv.items });
    errdefer std.debug.print("{any}\n{s}\n", .{ result.term, result.stderr });
    var lines = std.mem.splitScalar(u8, result.stdout, '\n');
    for (cases) |case| {
        const got = lines.next() orelse "";
        for (case[1]) |allowed| {
            if (std.mem.eql(u8, got, allowed)) break;
        } else {
            std.debug.print("{s}: {s} got {s}\n", .{ role, case[0], got });
            return error.TestUnexpectedResult;
        }
    }
}

const is_mac = builtin.os.tag == .macos;
const denied: []const []const u8 = if (is_mac) &.{"PERM"} else &.{"ACCES"};
const refused: []const []const u8 = &.{"PERM"};
/// Nothing listens there, but the attempt left the sandbox.
const reached: []const []const u8 = &.{ "SUCCESS", "CONNREFUSED" };
const no_family: []const []const u8 = if (is_mac) refused else &.{"AFNOSUPPORT"};

const kernel_attacks = if (is_mac) [_]Expect{
    // Keychain, clipboard, starting other apps, controlling other apps.
    .{ "service:com.apple.SecurityServer", refused },           .{ "service:com.apple.securityd.xpc", refused },
    .{ "service:com.apple.pasteboard.1", refused },             .{ "service:com.apple.coreservices.launchservicesd", refused },
    .{ "service:com.apple.coreservices.appleevents", refused }, .{ "listen", refused },
} else [_]Expect{
    .{ "ptrace", refused },     .{ "unshare", refused },    .{ "io_uring", refused }, .{ "bpf", refused },
    .{ "keyctl", refused },     .{ "listen", refused },     .{ "tiocsti", refused },  .{ "packet", no_family },
    .{ "clone3", &.{"NOSYS"} }, .{ "future", &.{"NOSYS"} },
};

test "a hostile pass-cli or gpg stays inside" {
    const abi = if (is_mac) 99 else lib.landlock.version();
    if (is_mac and lib.seatbelt.confined(std.c.getpid())) return error.SkipZigTest;
    if (abi == 0) return if (T.environ.getPosix("CI") != null) error.LandlockMissing else error.SkipZigTest;

    var h: harness.Harness = undefined;
    try h.init();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.tmp.dir.createDirPath(T.io, "state/session");
    try h.tmp.dir.createDirPath(T.io, "gnupg");
    try h.write("state/session/mine", "");
    try h.write("gnupg/pubring.kbx", "");
    const at = struct {
        fn at(arena: std.mem.Allocator, root: []const u8, action: []const u8, sub: []const u8) ![]const u8 {
            return std.fmt.allocPrint(arena, "{s}:{s}/{s}", .{ action, root, sub });
        }
    }.at;

    const net = if (abi >= 4) denied else reached;
    const udp = if (abi >= 10) denied else reached;
    const signals: []const []const u8 = if (abi >= 6) refused else &.{"SUCCESS"};
    // A socket of another program, outside the allowed folders.
    const address: std.Io.net.UnixAddress = try .init(try std.fmt.allocPrint(a, "{s}/s", .{h.root}));
    var server: ?std.Io.net.Server = address.listen(T.io, .{}) catch null; // the path may be too long
    defer if (server) |*s| s.deinit(T.io);
    const unix: []const []const u8 = if (abi >= 9) denied else &.{"SUCCESS"};

    try check(&h, "internet", try h.path("state/session"), &(kernel_attacks ++ [_]Expect{
        .{ try at(a, h.root, "read", "state/session/mine"), &.{"SUCCESS"} },
        .{ try at(a, h.root, "write", "state/session/new"), &.{"SUCCESS"} },
        .{ try at(a, h.root, "read", "token"), denied },
        .{ try at(a, h.root, "read", "store/.gpg-id"), denied },
        .{ try at(a, h.root, "read", "gnupg/pubring.kbx"), denied },
        .{ try at(a, h.root, "write", "state/cache.json"), denied },
        .{ try at(a, h.root, "delete", "token"), denied },
        .{ try at(a, h.root, "mkdir", "x"), denied },
        .{ try at(a, h.root, "exec", "bin/gpg"), denied },
        .{ "read:/etc/passwd", denied },
        .{ if (is_mac) "read:/private/etc/master.passwd" else "read:/proc/self/environ", denied },
        .{ "write:/tmp/pps-escape", denied },
        .{ "tcp:443", reached },
        .{ "tcp:80", net },
        .{ "tcp:22", net },
        .{ "udp:53", reached },
        .{ "udp:4444", udp },
        .{ "signal", signals },
    }));
    try check(&h, "encrypt", try h.path("gnupg"), &(kernel_attacks ++ [_]Expect{
        .{ try at(a, h.root, "read", "gnupg/pubring.kbx"), &.{"SUCCESS"} },
        .{ try at(a, h.root, "write", "gnupg/pubring.kbx"), denied },
        .{ try at(a, h.root, "write", "gnupg/new"), denied },
        .{ try at(a, h.root, "read", "state/session/mine"), denied },
        .{ try at(a, h.root, "read", "token"), denied },
        .{ "tcp:443", no_family },
        .{ "udp:53", no_family },
        .{ "signal", signals },
    }));
    if (server != null) try check(&h, "encrypt", try h.path("gnupg"), &.{.{ try at(a, h.root, "unix", "s"), unix }});
}

fn inParser(comptime attack: fn () void) !u32 {
    const pid = linux.fork();
    if (pid == 0) {
        _ = lib.sandbox.enter(.{ .calls = .compute });
        attack();
        linux.exit_group(0);
    }
    var status: u32 = 0;
    try T.expectEqual(pid, linux.waitpid(@intCast(pid), @ptrCast(&status), 0));
    return status;
}

test "a hostile parser is killed on its first step outside" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const killed: u32 = @backingInt(linux.SIG.SYS);
    const attacks = struct {
        fn nothing() void {
            const memory = std.heap.page_allocator.alloc(u8, 1 << 20) catch linux.exit_group(1);
            std.heap.page_allocator.free(memory);
        }
        fn open() void {
            _ = linux.open("/dev/null", .{}, 0);
        }
        fn socket() void {
            _ = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
        }
        fn exec() void {
            _ = linux.execve("/bin/sh", &.{ "/bin/sh", null }, &.{null});
        }
        fn fork() void {
            _ = linux.fork();
        }
        fn executableMemory() void {
            _ = linux.mmap(null, 4096, .{ .READ = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        }
        fn kill() void {
            _ = linux.kill(1, .TERM);
        }
    };
    try T.expectEqual(0, try inParser(attacks.nothing));
    inline for (.{ attacks.open, attacks.socket, attacks.exec, attacks.fork, attacks.executableMemory, attacks.kill }) |attack| {
        try T.expectEqual(killed, (try inParser(attack)) & 0x7f);
    }
}

test "the real parser confines itself before it reads anything" {
    var arena: std.heap.ArenaAllocator = .init(T.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var parser = try std.process.spawn(T.io, .{ .argv = &.{ options.exe, "__parse", "list" }, .stdin = .pipe, .stdout = .ignore });
    defer parser.kill(T.io);
    const status = try std.fmt.allocPrint(a, "/proc/{d}/status", .{parser.id.?});
    var text: []const u8 = "";
    errdefer std.debug.print("{s}\n", .{text});
    for (0..200) |_| {
        if (is_mac) {
            if (lib.seatbelt.confined(parser.id.?)) return expectNothingAllowed(parser.id.?);
            try T.io.sleep(.fromMilliseconds(10), .awake);
            continue;
        }
        const file = try std.Io.Dir.cwd().openFile(T.io, status, .{});
        defer file.close(T.io);
        // These files claim to be empty, so read until the end instead.
        var reader: std.Io.File.Reader = .initStreaming(file, T.io, &.{});
        text = try reader.interface.allocRemaining(a, .unlimited);
        if (std.mem.indexOf(u8, text, "Seccomp:\t2") != null) return;
        try T.io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.NotConfined;
}

extern "c" fn sandbox_check(pid: c_int, operation: ?[*:0]const u8, kind: c_int, ...) c_int;

/// macOS can be asked what another process may do.
fn expectNothingAllowed(pid: c_int) !void {
    const no_filter = 0;
    for ([_][*:0]const u8{ "file-read-data", "file-write-create", "network-outbound", "network-bind", "process-fork", "process-exec", "mach-lookup", "signal" }) |operation| {
        errdefer std.debug.print("allowed: {s}\n", .{operation});
        try T.expect(sandbox_check(pid, operation, no_filter) != 0);
    }
}
