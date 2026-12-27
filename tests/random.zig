//! Random histories against a simple model, and fuzzing of everything that reads outside data.
const std = @import("std");
const lib = @import("proton_pass_sync");
const harness = @import("harness.zig");
const World = harness.World;
const T = std.testing;

const titles = [_][]const u8{ "a", "b", "A", "c d", "caf\u{e9}", "..", "x/y" };
const sections = [_][]const u8{ "prod", "" };

test "after any history, the mirror matches Proton" {
    var h: harness.Harness = undefined;
    try h.init();
    defer h.deinit();
    const a = h.arena.allocator();
    var prng: std.Random.DefaultPrng = .init(T.random_seed);
    const random = prng.random();
    errdefer std.debug.print("replay with --seed 0x{x}\n", .{T.random_seed});

    _ = try h.syncOk(); // creates the mirror folder
    var items: std.ArrayList(World.Item) = .empty;
    var clock: usize = 0;
    for (0..40) |_| {
        for (0..random.uintAtMost(usize, 3)) |_| {
            clock += 1;
            const text = try std.fmt.allocPrint(a, "{d}", .{clock});
            const fields = try a.alloc(World.Field, random.uintAtMost(usize, 2));
            for (fields, sections[0..fields.len]) |*field, section| field.* = .{ .section = section, .value = text };
            const title = titles[random.uintLessThan(usize, titles.len)];
            const new: World.Item = .{ .id = text, .modified = text, .title = title, .fields = fields };
            if (items.items.len == 0 or random.boolean()) {
                try items.append(a, new);
            } else {
                const i = random.uintLessThan(usize, items.items.len);
                if (random.boolean()) {
                    _ = items.swapRemove(i);
                } else {
                    const id = items.items[i].id;
                    items.items[i] = new;
                    items.items[i].id = id;
                }
            }
        }
        // Trouble in between: a local change, a lost cache, or an outage.
        switch (random.uintLessThan(u8, 6)) {
            0 => for (try h.files()) |file| if (std.mem.endsWith(u8, file, ".gpg")) {
                try h.write(try std.mem.concat(a, u8, &.{ "store/proton/vault/", file }), "edited");
                break;
            },
            1 => h.tmp.dir.deleteFile(T.io, "state/cache.json") catch {},
            2 => {
                try h.set(.{ .offline = true });
                _ = try h.sync();
            },
            else => {},
        }
        try h.set(.{ .items = items.items });
        const report = try h.syncWith(T.io, true);

        var good: usize = 0;
        var skipped: usize = 0;
        for (items.items, 0..) |item, i| {
            if (!usable(items.items, i)) {
                skipped += 1;
                continue;
            }
            for (item.fields) |field| {
                try h.expect(try std.mem.join(a, "/", &.{ item.title, field.section, field.name }), field.value);
                good += 1;
            }
        }
        try T.expectEqual(skipped, report.problems.len);
        if (skipped == 0) try T.expectEqual(good, try h.entryCount());
    }
}

fn usable(items: []const World.Item, index: usize) bool {
    const item = items[index];
    if (item.fields.len == 0) return true;
    lib.names.check(item.title) catch return false;
    for (items, 0..) |other, i| {
        if (i != index and other.fields.len > 0 and std.ascii.eqlIgnoreCase(other.title, item.title)) return false;
    }
    return true;
}

fn fuzzBytes(_: void, smith: *T.Smith) !void {
    var buffer: [512]u8 = undefined;
    const bytes = buffer[0..smith.slice(&buffer)];
    var arena: std.heap.ArenaAllocator = .init(T.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    if (lib.frames.read(a, bytes)) |strings| {
        // Accepted input has exactly one meaning.
        var out: std.Io.Writer.Allocating = .init(a);
        try lib.frames.write(&out.writer, strings);
        try T.expectEqualSlices(u8, bytes, out.written());
    } else |_| {}
    for ([_]lib.parser.Mode{ .vaults, .list, .item }) |mode| {
        if (lib.parser.parse(a, mode, bytes)) |_| {} else |_| {}
    }
    if (lib.config.parse(a, bytes, .{ .home = "/h" })) |_| {} else |_| {}
    if (lib.names.entryPath(a, "v", bytes, "s", "f")) |path| {
        try T.expectEqual(3, std.mem.countScalar(u8, path, '/'));
        try T.expect(std.mem.indexOf(u8, path, "..") == null or bytes.len > 2);
        try T.expect(!std.fs.path.isAbsolute(path));
    } else |_| {}
}

test "outside data cannot crash the parsers" {
    try T.fuzz({}, fuzzBytes, .{ .corpus = &.{
        "\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00",
        "\x0c\x00\x00\x00{\"items\":[]}",
        "\x02\x00\x00\x00..",
    } });
}
