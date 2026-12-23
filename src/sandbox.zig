//! Confines this process, and everything it starts: Landlock and seccomp on Linux, Seatbelt on macOS.
//!
//! Protection is best effort: every restriction the kernel knows is applied, and missing ones are
//! reported instead of preventing the sync.
const std = @import("std");
const builtin = @import("builtin");
const landlock = @import("landlock.zig");
const seatbelt = @import("seatbelt.zig");
const seccomp = @import("seccomp.zig");

const is_linux = builtin.os.tag == .linux;
/// False on macOS, where a confined process could not confine its helpers further.
pub const nests = is_linux;

/// What a process may reach. Anything not listed is denied.
pub const Policy = struct {
    /// Programs and libraries: read and execute.
    execute: []const []const u8 = &.{},
    read: []const []const u8 = &.{},
    write: []const []const u8 = &.{},
    /// Files or folders holding sockets of other programs that may be contacted.
    sockets: []const []const u8 = &.{},
    /// HTTPS and DNS.
    internet: bool = false,
    calls: seccomp.Profile,
};

pub const Status = struct {
    /// 0 when Landlock is not available.
    landlock_abi: u32 = 0,
    seccomp: bool = false,
    /// macOS only.
    seatbelt: bool = false,

    pub fn format(status: Status, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (!is_linux) return writer.writeAll(if (status.seatbelt) "Seatbelt for pass-cli, gpg and the parser" else "Seatbelt UNAVAILABLE, already inside another sandbox");
        if (status.landlock_abi == 0) try writer.writeAll("Landlock UNAVAILABLE") else try writer.print("Landlock ABI {d}", .{status.landlock_abi});
        try writer.writeAll(if (status.seccomp) ", seccomp on" else ", seccomp UNAVAILABLE");
        if (status.landlock_abi != 0 and status.landlock_abi < landlock.network_abi) try writer.writeAll(", network NOT restricted by port");
    }
};

/// What this system offers, without confining anything.
pub fn available() Status {
    if (!is_linux) return .{ .seatbelt = !seatbelt.confined(std.c.getpid()) };
    return .{ .landlock_abi = landlock.version(), .seccomp = seccomp.available() };
}

/// Cannot be undone. Must be called before this process starts threads.
pub fn enter(policy: Policy) Status {
    if (!is_linux) return .{ .seatbelt = seatbelt.enter(policy) };
    const linux = std.os.linux;
    _ = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    // Seccomp comes last, because the strictest profile forbids the Landlock calls.
    const abi = landlock.enter(policy);
    return .{ .landlock_abi = abi, .seccomp = seccomp.enter(policy.calls) };
}

/// Where programs and shared libraries live. Missing folders are ignored.
pub const system_programs = [_][]const u8{ "/nix/store", "/usr", "/bin", "/lib", "/lib64", "/run/current-system", "/System" };

/// Files that name resolution, TLS and the C library read.
pub const system_settings = [_][]const u8{
    "/etc/resolv.conf",       "/etc/hosts",  "/etc/nsswitch.conf",   "/etc/host.conf", "/etc/gai.conf",
    "/etc/ssl",               "/etc/pki",    "/etc/ca-certificates", "/etc/localtime", "/etc/ld.so.cache",
    "/etc/ld-nix.so.preload", "/etc/static", "/dev/null",            "/dev/urandom",   "/dev/random",
};

/// Name service daemons, which resolve host names on some systems.
pub const resolver_sockets = [_][]const u8{ "/run/nscd", "/run/systemd/resolve" };
