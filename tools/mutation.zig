//! Minimal mutation testing: changes one thing in src/ at a time and expects `zig build test` to fail.
//! Usage: mutation <zig-exe>    (from the project root, normally through `zig build mutation`)
//!
//! Mutants are built in a copy of the project under .zig-cache/mutation; the worktree is never edited.
//! Skipped: src/main.zig, test blocks, and lines containing `mutation: skip` (for equivalent mutants).
const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const Dir = std.Io.Dir;

const work_path = ".zig-cache/mutation";
const max_file: std.Io.Limit = .limited(1 << 24);

const Mutant = struct {
    start: usize,
    end: usize,
    replacement: []const u8,
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) return error.Usage;
    const zig = args[1];

    try Dir.cwd().deleteTree(io, work_path);
    var work = try Dir.cwd().createDirPathOpen(io, work_path, .{});
    defer work.close(io);
    const sources = try copyProject(arena, io, work);

    if (!try zigBuild(arena, io, work, zig, "test")) {
        std.debug.print("tests fail without mutations; run `zig build test`\n", .{});
        std.process.exit(1);
    }

    var killed: usize = 0;
    var survived: usize = 0;
    var unviable: usize = 0;
    for (sources) |path| {
        const source = try Dir.cwd().readFileAllocOptions(io, path, arena, max_file, .of(u8), 0);
        for (try findMutants(arena, source)) |m| {
            try work.writeFile(io, .{ .sub_path = path, .data = try apply(arena, source, m) });
            if (!try zigBuild(arena, io, work, zig, "check")) {
                unviable += 1; // does not compile, says nothing about the tests
            } else if (!try zigBuild(arena, io, work, zig, "test")) {
                killed += 1;
            } else {
                survived += 1;
                const loc = std.zig.findLineColumn(source, m.start);
                std.debug.print("SURVIVED {s}:{d}:{d}: {s} -> {s}\n", .{
                    path, loc.line + 1, loc.column + 1, source[m.start..m.end], m.replacement,
                });
            }
        }
        try work.writeFile(io, .{ .sub_path = path, .data = source });
    }

    std.debug.print("mutants: {d}/{d} killed, {d} unviable\n", .{ killed, killed + survived, unviable });
    if (survived > 0) std.process.exit(1);
}

/// Copies the project into `work`, without caches and hidden files. Returns the files to mutate.
fn copyProject(arena: Allocator, io: std.Io, work: Dir) ![]const []const u8 {
    var root = try Dir.cwd().openDir(io, ".", .{ .iterate = true });
    defer root.close(io);
    var walker = try root.walkSelectively(arena);
    defer walker.deinit();

    var sources: std.ArrayList([]const u8) = .empty;
    while (try walker.next(io)) |entry| {
        if (entry.basename[0] == '.' or std.mem.startsWith(u8, entry.path, "zig-")) continue;
        switch (entry.kind) {
            .directory => {
                try work.createDirPath(io, entry.path);
                try walker.enter(io, entry);
            },
            .file => {
                try root.copyFile(entry.path, work, entry.path, io, .{});
                if (isMutable(entry.path)) try sources.append(arena, try arena.dupe(u8, entry.path));
            },
            else => {},
        }
    }
    return sources.items;
}

fn isMutable(path: []const u8) bool {
    if (!std.mem.startsWith(u8, path, "src" ++ std.fs.path.sep_str)) return false;
    return std.mem.endsWith(u8, path, ".zig") and !std.mem.eql(u8, path[4..], "main.zig");
}

/// Runs a build step in `work`. The test timeout turns mutants that loop forever into failures.
fn zigBuild(arena: Allocator, io: std.Io, work: Dir, zig: []const u8, step: []const u8) !bool {
    const result = try std.process.run(arena, io, .{
        .argv = &.{ zig, "build", step, "--test-timeout", "30s" },
        .cwd = .{ .dir = work },
    });
    return result.term.success();
}

fn apply(arena: Allocator, source: []const u8, m: Mutant) ![:0]u8 {
    return std.mem.concatWithSentinel(arena, u8, &.{ source[0..m.start], m.replacement, source[m.end..] }, 0);
}

fn findMutants(arena: Allocator, source: [:0]const u8) ![]const Mutant {
    const tree = try Ast.parse(arena, source, .{});
    if (tree.errors.len != 0) return error.InvalidSource;

    var all: std.ArrayList(Mutant) = .empty;
    var tests: std.ArrayList(Mutant) = .empty; // source ranges of test blocks
    for (0..tree.nodes.len) |i| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(i));
        switch (tree.nodeTag(node)) {
            .test_decl => {
                const start, const end = nodeRange(tree, node);
                try tests.append(arena, .{ .start = start, .end = end, .replacement = "" });
            },
            .fn_decl => try bodyMutants(arena, tree, node, &all),
            else => {},
        }
    }
    for (0..tree.tokens.len) |i| {
        const token: Ast.TokenIndex = @intCast(i);
        const text = tree.tokenSlice(token);
        const replacement = switch (tree.tokenTag(token)) {
            .string_literal => if (i >= 2 and std.mem.eql(u8, tree.tokenSlice(token - 2), "@import"))
                continue
            else
                try std.fmt.allocPrint(arena, "\"XX{s}", .{text[1..]}),
            else => operator(text) orelse continue,
        };
        const start = tree.tokenStart(token);
        try all.append(arena, .{ .start = start, .end = start + text.len, .replacement = replacement });
    }

    var kept: std.ArrayList(Mutant) = .empty;
    for (all.items) |m| {
        const in_test = for (tests.items) |t| {
            if (m.start >= t.start and m.end <= t.end) break true;
        } else false;
        if (in_test or std.mem.find(u8, lineAt(source, m.start), "mutation: skip") != null) continue;
        // Cheap filter for replacements that do not parse, such as the `*` of a pointer type.
        const mutated = try Ast.parse(arena, try apply(arena, source, m), .{});
        if (mutated.errors.len == 0) try kept.append(arena, m);
    }
    return kept.items;
}

fn operator(text: []const u8) ?[]const u8 {
    const swaps = std.StaticStringMap([]const u8).initComptime(.{
        .{ "==", "!=" },      .{ "!=", "==" },
        .{ "<", "<=" },       .{ "<=", "<" },
        .{ ">", ">=" },       .{ ">=", ">" },
        .{ "+", "-" },        .{ "-", "+" },
        .{ "*", "/" },        .{ "/", "*" },
        .{ "+=", "-=" },      .{ "-=", "+=" },
        .{ "and", "or" },     .{ "or", "and" },
        .{ "true", "false" }, .{ "false", "true" },
    });
    return swaps.get(text);
}

/// Empties `void` functions and makes `bool` functions constant.
fn bodyMutants(arena: Allocator, tree: Ast, node: Ast.Node.Index, out: *std.ArrayList(Mutant)) !void {
    const body = tree.nodeData(node).node_and_node[1];
    if (tree.firstToken(body) + 1 == tree.lastToken(body)) return; // already empty

    var buf: [1]Ast.Node.Index = undefined;
    const proto = tree.fullFnProto(&buf, node).?;
    const return_type = tree.getNodeSource(proto.ast.return_type.unwrap() orelse return);
    const base = if (std.mem.findScalarLast(u8, return_type, '!')) |i| return_type[i + 1 ..] else return_type;
    const returns: []const []const u8 = if (std.mem.eql(u8, base, "void"))
        &.{""}
    else if (std.mem.eql(u8, base, "bool"))
        &.{ "return true; ", "return false; " }
    else
        return;

    // Zig rejects unused parameters, so discard them.
    var discards: std.ArrayList(u8) = .empty;
    var params = proto.iterate(&tree);
    while (params.next()) |param| {
        const name = tree.tokenSlice(param.name_token orelse continue);
        if (!std.mem.eql(u8, name, "_")) try discards.print(arena, "_ = {s}; ", .{name});
    }

    const start, const end = nodeRange(tree, body);
    for (returns) |ret| {
        const replacement = try std.fmt.allocPrint(arena, "{{ {s}{s}}}", .{ discards.items, ret });
        try out.append(arena, .{ .start = start, .end = end, .replacement = replacement });
    }
}

fn nodeRange(tree: Ast, node: Ast.Node.Index) struct { usize, usize } {
    const last = tree.lastToken(node);
    return .{ tree.tokenStart(tree.firstToken(node)), tree.tokenStart(last) + tree.tokenSlice(last).len };
}

fn lineAt(source: []const u8, index: usize) []const u8 {
    const start = if (std.mem.findScalarLast(u8, source[0..index], '\n')) |i| i + 1 else 0;
    const end = std.mem.findScalarPos(u8, source, index, '\n') orelse source.len;
    return source[start..end];
}

fn expectMutants(source: [:0]const u8, expected: []const []const u8) !void {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mutants = try findMutants(arena, source);
    try std.testing.expectEqual(expected.len, mutants.len);
    for (expected, mutants) |want, m| try std.testing.expectEqualStrings(want, try apply(arena, source, m));
}

test "mutates operators and constant results" {
    try expectMutants("fn f(a: u8) bool { return a < 3; }", &.{
        "fn f(a: u8) bool { _ = a; return true; }",
        "fn f(a: u8) bool { _ = a; return false; }",
        "fn f(a: u8) bool { return a <= 3; }",
    });
}

test "empties void functions, including error unions" {
    try expectMutants("fn f(_: u8, b: *T) E!void { try b.g(); }", &.{"fn f(_: u8, b: *T) E!void { _ = b; }"});
    try expectMutants("fn f() void {}", &.{});
}

test "mutates strings but not imports" {
    try expectMutants(
        \\const s = @import("std");
        \\const t = "a";
    , &.{
        \\const s = @import("std");
        \\const t = "XXa";
    });
}

test "skips test blocks, skip comments and invalid syntax" {
    try expectMutants("test { _ = 1 + 2; }", &.{});
    try expectMutants("const a = 1 + 2; // mutation: skip", &.{});
    try expectMutants("const P = *u8;", &.{});
}

test "rejects invalid source" {
    try std.testing.expectError(error.InvalidSource, expectMutants("fn {", &.{}));
}
