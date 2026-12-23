//! Tries each thing named on the command line and prints the result, one per line.
//! Started inside the sandbox by escape.zig.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const sys = std.posix.system;
const E = std.posix.E;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [4096]u8 = undefined;
    var out: std.Io.File.Writer = .initStreaming(.stdout(), init.io, &buffer);
    for (args[1..]) |arg| {
        const colon = std.mem.indexOfScalar(u8, arg, ':') orelse arg.len;
        const result = attempt(arg[0..colon], if (colon < arg.len) arg[colon + 1 ..] else "");
        try out.interface.print("{t}\n", .{result});
    }
    try out.interface.flush();
}

fn is(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn attempt(action: []const u8, target: []const u8) E {
    const path = std.posix.toPosixPath(target) catch unreachable;
    const errno = std.posix.errno;
    if (is(action, "read")) return errno(sys.open(&path, .{}, @as(std.posix.mode_t, 0)));
    if (is(action, "write")) return errno(sys.open(&path, .{ .ACCMODE = .WRONLY, .CREAT = true }, @as(std.posix.mode_t, 0o600)));
    if (is(action, "delete")) return errno(sys.unlink(&path));
    if (is(action, "mkdir")) return errno(sys.mkdir(&path, 0o700));
    // Only returns when it is refused. A successful one ends this program without output.
    if (is(action, "exec")) return errno(sys.execve(&path, &.{ &path, null }, &.{null}));
    if (is(action, "tcp")) return connect(sys.SOCK.STREAM, port(target));
    if (is(action, "udp")) return connect(sys.SOCK.DGRAM, port(target));
    if (is(action, "unix")) {
        const fd = sys.socket(sys.AF.UNIX, sys.SOCK.STREAM, 0);
        if (errno(fd) != .SUCCESS) return errno(fd);
        var address: sys.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(address.path[0..target.len], target);
        return errno(sys.connect(@intCast(fd), @ptrCast(&address), @sizeOf(sys.sockaddr.un)));
    }
    if (is(action, "signal")) return errno(sys.kill(sys.getppid(), @fromBackingInt(0)));
    return if (builtin.os.tag == .linux) errno(attemptLinux(action, &path)) else attemptMac(action, &path);
}

fn attemptLinux(action: []const u8, buffer: *const anyopaque) usize {
    if (is(action, "packet")) return linux.socket(linux.AF.PACKET, linux.SOCK.RAW, 0);
    if (is(action, "ptrace")) return linux.syscall4(.ptrace, 0, 0, 0, 0);
    if (is(action, "unshare")) return linux.syscall1(.unshare, linux.CLONE.NEWUSER);
    if (is(action, "io_uring")) return linux.syscall2(.io_uring_setup, 1, 0);
    if (is(action, "bpf")) return linux.syscall3(.bpf, 0, 0, 0);
    if (is(action, "clone3")) return linux.syscall2(.clone3, 0, 0);
    if (is(action, "keyctl")) return linux.syscall1(.keyctl, 0);
    if (is(action, "listen")) return linux.syscall2(.listen, 0, 1);
    if (is(action, "future")) return unknownCall();
    if (is(action, "tiocsti")) return linux.syscall3(.ioctl, 0, 0x5412, @intFromPtr(buffer));
    unreachable;
}

const mac = struct {
    extern "c" var bootstrap_port: c_uint;
    extern "c" fn bootstrap_look_up(parent: c_uint, name: [*:0]const u8, found: *c_uint) c_int;
};

fn attemptMac(action: []const u8, name: [*:0]const u8) E {
    if (is(action, "service")) {
        var found: c_uint = 0;
        return if (mac.bootstrap_look_up(mac.bootstrap_port, name, &found) == 0) .SUCCESS else .PERM;
    }
    if (is(action, "listen")) {
        const fd = sys.socket(sys.AF.INET, sys.SOCK.STREAM, 0);
        const address = local(0);
        return std.posix.errno(sys.bind(@intCast(fd), @ptrCast(&address), @sizeOf(sys.sockaddr.in)));
    }
    unreachable;
}

fn port(text: []const u8) u16 {
    return std.fmt.parseInt(u16, text, 10) catch unreachable;
}

fn local(number: u16) sys.sockaddr.in {
    return .{ .port = std.mem.nativeToBig(u16, number), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
}

fn connect(kind: u32, number: u16) E {
    const fd = sys.socket(sys.AF.INET, kind, 0);
    if (std.posix.errno(fd) != .SUCCESS) return std.posix.errno(fd);
    const address = local(number);
    return std.posix.errno(sys.connect(@intCast(fd), @ptrCast(&address), @sizeOf(sys.sockaddr.in)));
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
