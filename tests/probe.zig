//! Tries each thing named on the command line and prints the result, one per line.
//! Started inside the sandbox by escape.zig. Linux only.
const std = @import("std");
const linux = std.os.linux;

pub fn main(init: std.process.Init) !void {
    if (@import("builtin").os.tag != .linux) return;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [4096]u8 = undefined;
    var out: std.Io.File.Writer = .initStreaming(.stdout(), init.io, &buffer);
    for (args[1..]) |arg| {
        const colon = std.mem.indexOfScalar(u8, arg, ':') orelse arg.len;
        const rc = attempt(arg[0..colon], if (colon < arg.len) arg[colon + 1 ..] else "");
        try out.interface.print("{t}\n", .{linux.errno(rc)});
    }
    try out.interface.flush();
}

fn attempt(action: []const u8, target: []const u8) usize {
    const is = struct {
        fn is(a: []const u8, b: []const u8) bool {
            return std.mem.eql(u8, a, b);
        }
    }.is;
    var path = std.posix.toPosixPath(target) catch unreachable;
    if (is(action, "read")) return linux.open(&path, .{}, 0);
    if (is(action, "write")) return linux.open(&path, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
    if (is(action, "delete")) return linux.unlink(&path);
    if (is(action, "mkdir")) return linux.mkdir(&path, 0o700);
    if (is(action, "exec")) {
        // Only returns when it is refused. A successful one ends this program without output.
        return linux.execve(&path, &.{ &path, null }, &.{null});
    }
    if (is(action, "tcp")) return connect(linux.AF.INET, linux.SOCK.STREAM, port(target));
    if (is(action, "udp")) return connect(linux.AF.INET, linux.SOCK.DGRAM, port(target));
    if (is(action, "unix")) {
        const fd = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0);
        if (linux.errno(fd) != .SUCCESS) return fd;
        var address: linux.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(address.path[0..target.len], target);
        return linux.connect(@intCast(fd), @ptrCast(&address), @sizeOf(linux.sockaddr.un));
    }
    if (is(action, "packet")) return linux.socket(linux.AF.PACKET, linux.SOCK.RAW, 0);
    if (is(action, "signal")) return linux.kill(linux.getppid(), @fromBackingInt(@as(u32, 0)));
    if (is(action, "ptrace")) return linux.syscall4(.ptrace, 0, 0, 0, 0);
    if (is(action, "unshare")) return linux.syscall1(.unshare, linux.CLONE.NEWUSER);
    if (is(action, "io_uring")) return linux.syscall2(.io_uring_setup, 1, 0);
    if (is(action, "bpf")) return linux.syscall3(.bpf, 0, 0, 0);
    if (is(action, "clone3")) return linux.syscall2(.clone3, 0, 0);
    if (is(action, "keyctl")) return linux.syscall1(.keyctl, 0);
    if (is(action, "listen")) return linux.syscall2(.listen, 0, 1);
    if (is(action, "future")) return unknownCall();
    if (is(action, "tiocsti")) return linux.syscall3(.ioctl, 0, 0x5412, @intFromPtr(&path));
    unreachable;
}

fn port(text: []const u8) u16 {
    return std.fmt.parseInt(u16, text, 10) catch unreachable;
}

fn connect(family: u32, kind: u32, number: u16) usize {
    const fd = linux.socket(family, kind, 0);
    if (linux.errno(fd) != .SUCCESS) return fd;
    const address: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, number), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    return linux.connect(@intCast(fd), @ptrCast(&address), @sizeOf(linux.sockaddr.in));
}

/// Zig's own functions only accept calls that exist.
fn unknownCall() usize {
    const number: usize = 9999;
    return switch (@import("builtin").cpu.arch) {
        .x86_64 => asm volatile ("syscall"
            : [ret] "={rax}" (-> usize),
            : [number] "{rax}" (number),
            : .{ .rcx = true, .r11 = true, .memory = true }),
        .aarch64 => asm volatile ("svc #0"
            : [ret] "={x0}" (-> usize),
            : [number] "{x8}" (number),
            : .{ .memory = true }),
        else => @compileError("unsupported"),
    };
}
