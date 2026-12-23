//! System call filters, as classic BPF programs.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const SYS = linux.SYS;
const RET = linux.SECCOMP.RET;

pub const Profile = enum {
    /// Ordinary programs that may use the internet.
    internet,
    /// Ordinary programs that may only use local sockets.
    local,
    /// Reads and writes files that are already open, and nothing else.
    compute,
};

const Instruction = extern struct { code: u16, jt: u8 = 0, jf: u8 = 0, k: u32 };
const Program = extern struct { len: u16, filter: [*]const Instruction };

const load_word = 0x20;
const jump_equal = 0x15;
const jump_at_least = 0x35;
const jump_any_bit = 0x45;
const give = 0x06;

const Data = linux.SECCOMP.data;
/// Offset of the low half of an argument. Both supported architectures are little-endian.
fn argument(comptime n: u8) u32 {
    return @offsetOf(Data, "arg0") + 8 * @as(u32, n);
}

fn fail(comptime err: linux.E) u32 {
    return RET.ERRNO | @as(u32, @backingInt(err));
}

/// AUDIT_ARCH_X86_64 and AUDIT_ARCH_AARCH64. (Zig 0.17.1's own table does not compile.)
const audit_arch: ?u32 = switch (builtin.cpu.arch) {
    .x86_64 => 0xc000003e,
    .aarch64 => 0xc00000b7,
    else => null,
};

/// Kernel features that none of our programs need, and that are common ways to attack the kernel
/// or other processes. Names that an architecture lacks are ignored.
const forbidden = [_][]const u8{
    // other processes
    "ptrace",            "process_vm_readv", "process_vm_writev",
    "process_madvise",   "kcmp",             "pidfd_getfd",
    // large or privileged kernel interfaces
    "bpf",               "perf_event_open",  "userfaultfd",
    "io_uring_setup",    "io_uring_enter",   "io_uring_register",
    "fanotify_init",     "add_key",          "request_key",
    "keyctl",            "syslog",           "lookup_dcookie",
    "personality",       "modify_ldt",       "iopl",
    "ioperm",            "vhangup",          "acct",
    "quotactl",          "quotactl_fd",      "open_by_handle_at",
    "name_to_handle_at",
    // namespaces and mounts
    "unshare",          "setns",
    "mount",             "umount2",          "move_mount",
    "open_tree",         "open_tree_attr",   "fsopen",
    "fsconfig",          "fsmount",          "fspick",
    "mount_setattr",     "pivot_root",       "chroot",
    // the machine itself
    "init_module",       "finit_module",     "delete_module",
    "kexec_load",        "kexec_file_load",  "reboot",
    "swapon",            "swapoff",          "settimeofday",
    "clock_settime",     "clock_adjtime",    "adjtimex",
    "sethostname",       "setdomainname",
    // becoming a server
       "listen",
    "accept",            "accept4",
};

/// All that reading a pipe, using memory, writing a pipe and exiting take.
const compute_calls = [_][]const u8{
    "read",      "readv",  "write",         "writev",       "pread64",      "preadv",         "poll",        "ppoll",
    "munmap",    "mremap", "madvise",       "brk",          "futex",        "close",          "exit",        "exit_group",
    "gettid",    "getpid", "clock_gettime", "rt_sigreturn", "rt_sigaction", "rt_sigprocmask", "sigaltstack", "restart_syscall",
    "getrandom",
};

/// Any system call added to the kernel after this list was reviewed (Linux 7.3) does not exist for us.
const first_unknown = 472;
/// x86-64 programs can also use this second numbering, which would bypass checks by number.
const x32_bit = 0x40000000;

const clone_namespaces = 0x7e020000;
const prot_exec = 4;
const af_unix = 1;
const af_inet = 2;
const af_inet6 = 10;
const af_netlink = 16;
const tty_inject = 0x5412; // TIOCSTI: type into the user's terminal
const tty_console = 0x541c; // TIOCLINUX

fn build(comptime profile: Profile) []const Instruction {
    comptime {
        @setEvalBranchQuota(200_000);
        const arch = audit_arch orelse return &.{};
        var code: []const Instruction = &.{
            .{ .code = load_word, .k = @offsetOf(Data, "arch") },
            .{ .code = jump_equal, .jt = 1, .k = arch },
            .{ .code = give, .k = RET.KILL_PROCESS },
            .{ .code = load_word, .k = @offsetOf(Data, "nr") },
        };
        if (builtin.cpu.arch == .x86_64) code = code ++ [_]Instruction{
            .{ .code = jump_at_least, .jf = 1, .k = x32_bit },
            .{ .code = give, .k = RET.KILL_PROCESS },
        };
        if (profile == .compute) {
            code = code ++ byArgument("mmap", 2, jump_any_bit, &.{prot_exec}, RET.KILL_PROCESS, RET.ALLOW);
            for (compute_calls) |name| code = code ++ answer(name, RET.ALLOW);
            return code ++ [_]Instruction{.{ .code = give, .k = RET.KILL_PROCESS }};
        }
        code = code ++ [_]Instruction{
            .{ .code = jump_at_least, .jf = 1, .k = first_unknown },
            .{ .code = give, .k = fail(.NOSYS) },
        };
        for (forbidden) |name| code = code ++ answer(name, fail(.PERM));
        // Its flags are behind a pointer, which a filter cannot read. The C library falls back to clone.
        code = code ++ answer("clone3", fail(.NOSYS));
        code = code ++ byArgument("clone", 0, jump_any_bit, &.{clone_namespaces}, fail(.PERM), RET.ALLOW);
        code = code ++ byArgument("ioctl", 1, jump_equal, &.{ tty_inject, tty_console }, fail(.PERM), RET.ALLOW);
        const families: []const u32 = if (profile == .internet) &.{ af_unix, af_inet, af_inet6, af_netlink } else &.{af_unix};
        code = code ++ byArgument("socket", 0, jump_equal, families, RET.ALLOW, fail(.AFNOSUPPORT));
        return code ++ [_]Instruction{.{ .code = give, .k = RET.ALLOW }};
    }
}

/// If the call is `name`: return `result`.
fn answer(comptime name: []const u8, comptime result: u32) []const Instruction {
    if (!@hasField(SYS, name)) return &.{};
    return &.{
        .{ .code = jump_equal, .jf = 1, .k = @backingInt(@field(SYS, name)) },
        .{ .code = give, .k = result },
    };
}

/// If the call is `name`: return `matched` when the argument matches any value, otherwise `other`.
fn byArgument(
    comptime name: []const u8,
    comptime index: u8,
    comptime test_code: u16,
    comptime values: []const u32,
    comptime matched: u32,
    comptime other: u32,
) []const Instruction {
    if (!@hasField(SYS, name)) return &.{};
    var body: []const Instruction = &.{.{ .code = load_word, .k = argument(index) }};
    for (values) |value| body = body ++ [_]Instruction{
        .{ .code = test_code, .jf = 1, .k = value },
        .{ .code = give, .k = matched },
    };
    body = body ++ [_]Instruction{.{ .code = give, .k = other }};
    return [_]Instruction{.{ .code = jump_equal, .jf = body.len, .k = @backingInt(@field(SYS, name)) }} ++ body;
}

pub fn available() bool {
    const action: u32 = RET.KILL_PROCESS;
    return audit_arch != null and linux.errno(linux.seccomp(linux.SECCOMP.GET_ACTION_AVAIL, 0, &action)) == .SUCCESS;
}

/// Returns false when the kernel or this architecture has no support.
pub fn enter(profile: Profile) bool {
    const filter = switch (profile) {
        inline else => |p| comptime build(p),
    };
    if (filter.len == 0) return false;
    const program: Program = .{ .len = @intCast(filter.len), .filter = filter.ptr };
    return linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)) == .SUCCESS;
}

/// Runs a filter the way the kernel does, for cases that cannot be tried on a real kernel.
fn simulate(filter: []const Instruction, call: Data) u32 {
    const words: *const [@sizeOf(Data) / 4]u32 = @ptrCast(&call);
    var value: u32 = 0;
    var at: usize = 0;
    while (true) : (at += 1) {
        const i = filter[at];
        const jump = switch (i.code) {
            load_word => {
                value = words[i.k / 4];
                continue;
            },
            give => return i.k,
            jump_equal => value == i.k,
            jump_at_least => value >= i.k,
            jump_any_bit => value & i.k != 0,
            else => unreachable,
        };
        at += if (jump) i.jt else i.jf;
    }
}

test "filters: other architectures, second numbering, future calls, arguments" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const arch = audit_arch orelse return error.SkipZigTest;
    const T = std.testing;
    const call = struct {
        fn call(number: c_int, arg0: u64, arg1: u64, arg2: u64) Data {
            return .{ .nr = number, .arch = arch, .instruction_pointer = 0, .arg0 = arg0, .arg1 = arg1, .arg2 = arg2, .arg3 = 0, .arg4 = 0, .arg5 = 0 };
        }
        fn nr(comptime id: SYS) c_int {
            return @intCast(@backingInt(id));
        }
    };
    inline for (.{ Profile.internet, .local, .compute }) |profile| {
        const filter = comptime build(profile);
        var foreign = call.call(call.nr(.read), 0, 0, 0);
        try T.expectEqual(RET.ALLOW, simulate(filter, foreign));
        foreign.arch = 0x40000003; // 32-bit x86
        try T.expectEqual(RET.KILL_PROCESS, simulate(filter, foreign));
        if (builtin.cpu.arch == .x86_64) {
            try T.expectEqual(RET.KILL_PROCESS, simulate(filter, call.call(x32_bit | call.nr(.read), 0, 0, 0)));
        }
        const future = simulate(filter, call.call(472, 0, 0, 0));
        try T.expectEqual(if (profile == .compute) RET.KILL_PROCESS else fail(.NOSYS), future);
    }
    const local = comptime build(.local);
    try T.expectEqual(RET.ALLOW, simulate(local, call.call(call.nr(.socket), af_unix, 0, 0)));
    try T.expectEqual(fail(.AFNOSUPPORT), simulate(local, call.call(call.nr(.socket), af_inet6, 0, 0)));
    try T.expectEqual(fail(.PERM), simulate(local, call.call(call.nr(.clone), linux.CLONE.NEWUSER, 0, 0)));
    try T.expectEqual(RET.ALLOW, simulate(local, call.call(call.nr(.clone), linux.CLONE.VM, 0, 0)));
    const compute = comptime build(.compute);
    try T.expectEqual(RET.ALLOW, simulate(compute, call.call(call.nr(.mmap), 0, 0, 3)));
    try T.expectEqual(RET.KILL_PROCESS, simulate(compute, call.call(call.nr(.mmap), 0, 0, 7)));
}
