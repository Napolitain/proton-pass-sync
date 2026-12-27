//! Fake pass-cli and gpg. The name it is started under picks the role, and its answers come from
//! world.json in the only folder that role can reach: the session folder or the GnuPG home.
const std = @import("std");
const Io = std.Io;

pub const World = struct {
    offline: bool = false,
    /// Lists whatever this contains instead of the items.
    raw_list: []const u8 = "",
    /// Listing this vault fails.
    broken_share: []const u8 = "",
    /// Viewing this item fails.
    broken_item: []const u8 = "",
    broken_gpg: bool = false,
    /// gpg "succeeds" but returns its input.
    plaintext_gpg: bool = false,
    items: []const Item = &.{},
    vaults: []const Vault = &.{ .{ .name = "vault", .share_id = "share" }, .{ .name = "small", .share_id = "small" }, .{ .name = "title-other", .share_id = "x" } },

    pub const Vault = struct { name: []const u8, share_id: []const u8, vault_id: []const u8 = "id" };
    pub const Item = struct {
        id: []const u8,
        share_id: []const u8 = "share",
        state: []const u8 = "Active",
        modified: []const u8 = "t1",
        title: []const u8,
        fields: []const Field = &.{},
    };
    /// Without a section, the field is directly in the item.
    pub const Field = struct { section: []const u8 = "prod", name: []const u8 = "token", value: []const u8 };
};

pub const token = "fake-token";
pub const header = "\x85fake ciphertext for";

pub fn main(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    // The path it was started with. Asking the system instead returns the file that the link points to.
    const self = args[0];
    const is_gpg = std.mem.eql(u8, std.fs.path.basename(self), "gpg");
    const home = init.environ_map.get(if (is_gpg) "GNUPGHOME" else "PROTON_PASS_SESSION_DIR") orelse return 9;
    var dir = try Io.Dir.openDirAbsolute(io, home, .{});
    defer dir.close(io);
    if (is_gpg and std.mem.eql(u8, args[args.len - 1], "--list-keys")) return 0; // runs unconfined, see gpg.prepare
    if (!confined(is_gpg)) return 9;
    const world = try std.json.parseFromSliceLeaky(World, arena, try dir.readFileAlloc(io, "world.json", arena, .unlimited), .{});

    var buffer: [4096]u8 = undefined;
    var stdout: Io.File.Writer = .initStreaming(.stdout(), io, &buffer);
    const out = &stdout.interface;
    const code = if (is_gpg)
        try gpg(arena, io, world, args[1..], out)
    else
        try passCli(arena, io, dir, world, init.environ_map, args[1..], out);
    try out.flush();
    // The real tool must never repeat this in its own messages.
    if (code != 0) std.debug.print("secret-in-stderr\n", .{});
    return code;
}

extern "c" fn sandbox_check(pid: c_int, operation: ?[*:0]const u8, kind: c_int, ...) c_int;

/// Refuse to work outside the sandbox meant for this role, so that every scenario checks it.
fn confined(is_gpg: bool) bool {
    if (@import("builtin").os.tag != .linux) {
        // Nothing listens there, but only pass-cli is allowed to find out.
        const c = std.c;
        const address: c.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 443), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
        const refused = c.errno(c.connect(c.socket(c.AF.INET, c.SOCK.STREAM, 0), @ptrCast(&address), @sizeOf(c.sockaddr.in))) == .PERM;
        return sandbox_check(c.getpid(), null, 0) != 0 and refused == is_gpg;
    }
    const linux = std.os.linux;
    const filtered = linux.prctl(@backingInt(linux.PR.GET_SECCOMP), 0, 0, 0, 0) == linux.SECCOMP.MODE.FILTER;
    const internet = linux.errno(linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0)) == .SUCCESS;
    return filtered and internet != is_gpg;
}

fn passCli(arena: std.mem.Allocator, io: Io, dir: Io.Dir, world: World, env: *std.process.Environ.Map, args: []const []const u8, out: *Io.Writer) !u8 {
    const log = try dir.createFile(io, try std.mem.join(arena, "-", &.{ "call", args[0], if (args.len > 1) args[1] else "", &std.fmt.hex(random(io)) }), .{});
    log.close(io);
    if (world.offline) return 1;
    if (std.mem.eql(u8, args[0], "login")) {
        if (!std.mem.eql(u8, env.get("PROTON_PASS_PERSONAL_ACCESS_TOKEN") orelse "", token)) return 1;
        try dir.writeFile(io, .{ .sub_path = "session", .data = "" });
        return 0;
    }
    // Only the login may see the token.
    if (env.contains("PROTON_PASS_PERSONAL_ACCESS_TOKEN")) return 9;
    dir.access(io, "session", .{}) catch return 1;

    var json: std.json.Stringify = .{ .writer = out };
    if (std.mem.eql(u8, args[0], "vault")) {
        try json.write(.{ .vaults = world.vaults });
        return 0;
    }
    const share = option(args, "--share-id=") orelse return 9;
    if (std.mem.eql(u8, args[1], "list")) {
        if (std.mem.eql(u8, share, world.broken_share)) return 1;
        if (world.raw_list.len != 0) {
            try out.writeAll(world.raw_list);
            return 0;
        }
        try json.beginObject();
        try json.objectField("items");
        try json.beginArray();
        for (world.items) |item| {
            if (!std.mem.eql(u8, item.share_id, share) or !std.mem.eql(u8, item.state, "Active")) continue;
            try json.write(.{ .id = item.id, .share_id = share, .state = item.state, .modify_time = item.modified, .title = item.title, .item_type = "custom" });
        }
        try json.endArray();
        try json.endObject();
        return 0;
    }
    const id = option(args, "--item-id=") orelse return 9;
    if (std.mem.eql(u8, id, world.broken_item)) return 1;
    const Content = union(enum) { Hidden: []const u8, Totp: []const u8, Timestamp: u32 };
    const Field = struct { name: []const u8, content: Content };
    const Section = struct { section_name: []const u8, section_fields: []const Field };
    for (world.items) |item| {
        if (!std.mem.eql(u8, item.id, id)) continue;
        var sections: std.ArrayList(Section) = .empty;
        var extra: std.ArrayList(Field) = .empty;
        // Not mirrored.
        try sections.append(arena, .{ .section_name = "2fa", .section_fields = &.{.{ .name = "code", .content = .{ .Totp = "otpauth://fake" } }} });
        try extra.append(arena, .{ .name = "expires", .content = .{ .Timestamp = 1 } });
        for (item.fields) |field| {
            const json_field: Field = .{ .name = field.name, .content = .{ .Hidden = field.value } };
            if (field.section.len == 0)
                try extra.append(arena, json_field)
            else
                try sections.append(arena, .{ .section_name = field.section, .section_fields = try arena.dupe(Field, &.{json_field}) });
        }
        try json.write(.{ .item = .{
            .id = id,
            .share_id = share,
            .state = item.state,
            .modify_time = item.modified,
            .content = .{ .title = item.title, .note = "", .content = .{ .Custom = .{ .sections = sections.items } }, .extra_fields = extra.items },
        } });
        return 0;
    }
    return 1;
}

/// "Encrypts" by writing a header, the recipients and the input with every bit flipped.
fn gpg(arena: std.mem.Allocator, io: Io, world: World, args: []const []const u8, out: *Io.Writer) !u8 {
    if (world.broken_gpg) return 2;
    var in: Io.File.Reader = .initStreaming(.stdin(), io, &.{});
    const text = try in.interface.allocRemaining(arena, .unlimited);
    if (world.plaintext_gpg) {
        try out.writeAll(text);
        return 0;
    }
    try out.writeAll(header);
    for (args, 0..) |arg, i| if (std.mem.eql(u8, arg, "--recipient")) try out.print(" {s}", .{args[i + 1]});
    try out.writeAll("\n");
    for (text) |*byte| byte.* = ~byte.*;
    try out.writeAll(text);
    return 0;
}

fn option(args: []const []const u8, name: []const u8) ?[]const u8 {
    for (args) |arg| if (std.mem.startsWith(u8, arg, name)) return arg[name.len..];
    return null;
}

fn random(io: Io) u64 {
    var bytes: [8]u8 = undefined;
    io.random(&bytes);
    return @bitCast(bytes);
}
