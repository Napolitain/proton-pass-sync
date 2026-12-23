//! Landlock through raw system calls, for every ABI from 1 to 11 (Linux 7.3).
const std = @import("std");
const Policy = @import("sandbox.zig").Policy;
const linux = std.os.linux;

pub const network_abi = 4;

const Ruleset = extern struct { fs: u64, net: u64, scope: u64 };
/// The kernel's version is packed: 12 bytes.
const PathRule = extern struct { access: u64 align(4), fd: i32 };
const PortRule = extern struct { access: u64, port: u64 };

const rule_path = 1;
const rule_port = 2;
const create_version = 1;
/// Log what programs started later are denied, which makes a policy that is too strict easy to diagnose.
const restrict_log_new_exec = 1 << 1;

pub const Fs = struct {
    pub const execute: u64 = 1 << 0;
    pub const write_file: u64 = 1 << 1;
    pub const read_file: u64 = 1 << 2;
    pub const read_dir: u64 = 1 << 3;
    pub const remove_dir: u64 = 1 << 4;
    pub const remove_file: u64 = 1 << 5;
    pub const make_dir: u64 = 1 << 7;
    pub const make_reg: u64 = 1 << 8;
    pub const truncate: u64 = 1 << 14;
    pub const resolve_unix: u64 = 1 << 16;

    const read = read_file | read_dir;
    const write = read | write_file | truncate | remove_dir | remove_file | make_dir | make_reg;
    /// The rights that make sense for a single file. The kernel rejects others for non-folders.
    const for_files = execute | write_file | read_file | truncate | resolve_unix;
};

const Net = struct {
    const bind_tcp: u64 = 1 << 0;
    const connect_tcp: u64 = 1 << 1;
    const bind_udp: u64 = 1 << 2;
    const send_udp: u64 = 1 << 3;
};

/// Every right the kernel can restrict. Handling a right means denying it unless a rule allows it.
fn handled(abi: u32) Ruleset {
    var fs_bits: u6 = 13;
    if (abi >= 2) fs_bits = 14; // moving files between folders
    if (abi >= 3) fs_bits = 15; // truncation
    if (abi >= 5) fs_bits = 16; // device ioctls
    if (abi >= 9) fs_bits = 17; // connecting to socket files
    var net: u64 = 0;
    if (abi >= network_abi) net |= Net.bind_tcp | Net.connect_tcp;
    if (abi >= 10) net |= Net.bind_udp | Net.send_udp;
    return .{
        .fs = (@as(u64, 1) << fs_bits) - 1,
        .net = net,
        .scope = if (abi >= 6) 0b11 else 0, // abstract sockets and signals
    };
}

pub fn version() u32 {
    const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, create_version);
    return if (linux.errno(rc) == .SUCCESS) @intCast(rc) else 0;
}

/// Returns the kernel's ABI, or 0 if nothing was enforced.
pub fn enter(policy: Policy) u32 {
    const abi = version();
    if (abi == 0) return 0;
    const rights = handled(abi);
    // Older kernels accept the bigger struct as long as the fields they do not know are zero.
    const rc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&rights), @sizeOf(Ruleset), 0);
    if (linux.errno(rc) != .SUCCESS) return 0;
    const ruleset: i32 = @intCast(rc);
    defer _ = linux.close(ruleset);

    for (policy.execute) |path| allowPath(ruleset, rights.fs, path, Fs.read | Fs.execute);
    for (policy.read) |path| allowPath(ruleset, rights.fs, path, Fs.read);
    for (policy.write) |path| allowPath(ruleset, rights.fs, path, Fs.write);
    for (policy.sockets) |path| allowPath(ruleset, rights.fs, path, Fs.resolve_unix);
    allowPath(ruleset, rights.fs, "/dev/null", Fs.write_file);
    if (policy.internet) {
        allowPort(ruleset, rights.net, 443, Net.connect_tcp);
        allowPort(ruleset, rights.net, 53, Net.connect_tcp | Net.send_udp);
        allowPort(ruleset, rights.net, 0, Net.bind_udp); // the local port the kernel picks for DNS queries
    }

    const flags: usize = if (abi >= 7) restrict_log_new_exec else 0;
    const result = linux.syscall2(.landlock_restrict_self, @intCast(ruleset), flags);
    return if (linux.errno(result) == .SUCCESS) abi else 0;
}

/// A path that cannot be opened stays denied, which is the safe outcome.
fn allowPath(ruleset: i32, known: u64, path: []const u8, wanted: u64) void {
    const path_z = std.posix.toPosixPath(path) catch return;
    const rc = linux.open(&path_z, .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const access = wanted & known;
    if (addRule(ruleset, rule_path, &PathRule{ .access = access, .fd = fd }) == .INVAL) {
        _ = addRule(ruleset, rule_path, &PathRule{ .access = access & Fs.for_files, .fd = fd });
    }
}

fn allowPort(ruleset: i32, known: u64, port: u16, wanted: u64) void {
    if (wanted & known == 0) return;
    _ = addRule(ruleset, rule_port, &PortRule{ .access = wanted & known, .port = port });
}

fn addRule(ruleset: i32, kind: u32, rule: *const anyopaque) linux.E {
    return linux.errno(linux.syscall4(.landlock_add_rule, @intCast(ruleset), kind, @intFromPtr(rule), 0));
}

test handled {
    try std.testing.expectEqual(12, @sizeOf(PathRule));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x1fff, .net = 0, .scope = 0 }, handled(1));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x3fff, .net = 0, .scope = 0 }, handled(2));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x7fff, .net = 0, .scope = 0 }, handled(3));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x7fff, .net = 3, .scope = 0 }, handled(4));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0xffff, .net = 3, .scope = 0 }, handled(5));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0xffff, .net = 3, .scope = 3 }, handled(6));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x1ffff, .net = 3, .scope = 3 }, handled(9));
    try std.testing.expectEqualDeep(Ruleset{ .fs = 0x1ffff, .net = 15, .scope = 3 }, handled(11));
}
