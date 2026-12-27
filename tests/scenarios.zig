const std = @import("std");
const lib = @import("proton_pass_sync");
const harness = @import("harness.zig");
const Harness = harness.Harness;
const item = harness.item;
const changed = harness.changed;
const T = std.testing;

const three = [_]harness.World.Item{ item("1", "a", "va"), item("2", "b", "vb"), item("3", "c", "vc") };

fn start(h: *Harness, items: []const harness.World.Item) !void {
    try h.init();
    errdefer h.deinit();
    try h.set(.{ .items = items });
    _ = try h.syncOk();
}

test "first sync logs in, mirrors fields and keeps files private" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    try h.set(.{ .items = &.{.{ .id = "1", .title = "svc", .fields = &.{
        .{ .value = "line one\nline two" },
        .{ .name = "url", .value = "https://example.invalid" },
        .{ .section = "staging", .value = "vs" },
    } }} });
    const report = try h.syncOk();
    try T.expectEqual(3, report.written);
    try T.expectEqual(1, try h.calls("login"));
    try h.expect("svc/prod/token", "line one\nline two");
    try h.expect("svc/prod/url", "https://example.invalid");
    try h.expect("svc/staging/token", "vs");
    try T.expectEqual(3, try h.entryCount()); // no TOTP
    const stat = try h.tmp.dir.statFile(T.io, "store/proton/vault/svc/prod/token.gpg", .{});
    try T.expectEqual(0o600, stat.permissions.toMode() & 0o777);
    for ([_][]const u8{ "store/proton/vault/svc", "state", "state/session" }) |dir| {
        try T.expectEqual(0o700, (try h.tmp.dir.statFile(T.io, dir, .{})).permissions.toMode() & 0o777);
    }
}

test "an unchanged vault is only listed" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    _ = try h.calls("item-view");
    const report = try h.syncOk();
    try T.expectEqual(0, report.written);
    try T.expectEqual(0, try h.calls("item-view"));
    try h.set(.{ .items = &.{ three[0], changed("2", "b", "new"), three[2] } });
    try T.expectEqual(1, (try h.syncOk()).written);
    try T.expectEqual(1, try h.calls("item-view"));
    try h.expect("b/prod/token", "new");
}

test "regression: fields outside any section are mirrored" {
    var h: Harness = undefined;
    try start(&h, &.{.{ .id = "1", .title = "svc", .fields = &.{
        .{ .section = "", .value = "direct" },
        .{ .value = "in a section" },
    } }});
    defer h.deinit();
    try h.expect("svc/token", "direct");
    try h.expect("svc/prod/token", "in a section");
    try T.expectEqual(2, try h.entryCount());
}

test "an item with nothing to mirror is counted, not skipped" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    try h.set(.{ .items = &.{ three[0], .{ .id = "2", .title = "empty" } } });
    for (0..2) |_| try T.expectEqual(1, (try h.syncOk()).empty);
}

test "a renamed vault: nothing is deleted, and the new name moves everything" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.set(.{ .items = &three, .vaults = &.{.{ .name = "new", .share_id = "share" }} });
    try T.expectEqual(error.VaultNotVisible, (try h.syncWith(T.io, true)).problems[0].reason);
    try T.expectEqual(3, try h.entryCount());
    h.settings.vaults = &.{"new"};
    try T.expectEqual(3, (try h.syncOk()).deleted);
    try h.expect("../new/a/prod/token", "va");
    try h.expect("a/prod/token", null);
    try T.expectEqual(3, try h.entryCount());
}

test "two vaults with the same name are not guessed between" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.set(.{ .items = &three, .vaults = &.{ .{ .name = "vault", .share_id = "small" }, .{ .name = "vault", .share_id = "share" } } });
    try T.expectEqual(error.AmbiguousVault, (try h.syncWith(T.io, true)).problems[0].reason);
    try T.expectEqual(3, try h.entryCount());
}

test "a new token may know the vault under another share ID" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    var items = three;
    for (&items) |*it| it.share_id = "-new";
    try h.set(.{ .items = &items, .vaults = &.{.{ .name = "vault", .share_id = "-new" }} });
    try T.expectEqual(0, (try h.syncOk()).written);
    items[0] = changed("1", "a", "new value");
    items[0].share_id = "-new";
    try h.set(.{ .items = &items, .vaults = &.{.{ .name = "vault", .share_id = "-new" }} });
    try T.expectEqual(1, (try h.syncOk()).written);
    try h.expect("a/prod/token", "new value");
}

// The three ways the previous design got stuck.

test "regression: deleting the local copy of an entry that left Proton" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.set(.{ .items = three[0..2] });
    try h.tmp.dir.deleteFile(T.io, "store/proton/vault/c/prod/token.gpg");
    _ = try h.syncOk();
    try h.set(.{ .items = &.{ three[0], three[1], item("4", "d", "vd") } });
    _ = try h.syncOk();
    try h.expect("d/prod/token", "vd");
    try T.expectEqual(3, try h.entryCount());
}

test "regression: an item recreated under the same title" {
    var h: Harness = undefined;
    try start(&h, three[0..1]);
    defer h.deinit();
    try h.set(.{ .items = &.{item("9", "a", "recreated")} });
    _ = try h.syncOk();
    try h.expect("a/prod/token", "recreated");
    try T.expectEqual(1, try h.entryCount());
}

test "regression: a local edit is overwritten and does not block other items" {
    var h: Harness = undefined;
    try start(&h, three[0..1]);
    defer h.deinit();
    try h.write("store/proton/vault/a/prod/token.gpg", "local edit");
    try h.set(.{ .items = &three });
    _ = try h.syncOk();
    try h.expect("a/prod/token", "va");
    try h.expect("c/prod/token", "vc");
}

test "a renamed item moves, even when it is the only one" {
    var h: Harness = undefined;
    try start(&h, three[0..1]);
    defer h.deinit();
    try h.set(.{ .items = &.{changed("1", "renamed", "va")} });
    const report = try h.syncOk();
    try T.expectEqual(1, report.deleted);
    try h.expect("renamed/prod/token", "va");
    try h.expect("a/prod/token", null);
    try T.expectEqual(3, (try h.files()).len); // renamed, renamed/prod and the entry
}

test "a rename that only changes case" {
    var h: Harness = undefined;
    try start(&h, &.{ item("1", "Svc", "v1"), item("2", "b", "v2") });
    defer h.deinit();
    try h.set(.{ .items = &.{ changed("1", "svc", "v1"), item("2", "b", "v2") } });
    _ = try h.syncOk();
    try h.expect("svc/prod/token", "v1");
    _ = try h.syncOk();
    try h.expect("svc/prod/token", "v1");
    try T.expectEqual(2, try h.entryCount());
}

test "swapped titles" {
    var h: Harness = undefined;
    try start(&h, three[0..2]);
    defer h.deinit();
    try h.set(.{ .items = &.{ changed("1", "b", "va"), changed("2", "a", "vb") } });
    _ = try h.syncOk();
    try h.expect("b/prod/token", "va");
    try h.expect("a/prod/token", "vb");
}

test "deletion follows Proton, up to half of the entries" {
    var h: Harness = undefined;
    try start(&h, &(three ++ .{item("4", "d", "vd")}));
    defer h.deinit();
    try h.set(.{ .items = three[0..2] });
    try T.expectEqual(2, (try h.syncOk()).deleted);
    try T.expectEqual(2, try h.entryCount());
}

test "losing most entries needs confirmation, but other updates continue" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.set(.{ .items = &.{changed("1", "a", "new")} });
    for (0..2) |_| { // the second time the cache no longer knows them
        const report = try h.sync();
        try T.expectEqual(2, report.deletions_blocked);
        try T.expectEqual(0, report.deleted);
        try h.expect("a/prod/token", "new");
        try h.expect("b/prod/token", "vb");
    }
    try T.expectEqual(2, (try h.syncWith(T.io, true)).deleted);
    try T.expectEqual(1, try h.entryCount());
    _ = try h.syncOk();
}

test "an empty listing deletes nothing, and recovery is automatic" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.set(.{});
    try T.expectEqual(3, (try h.sync()).deletions_blocked);
    try T.expectEqual(3, try h.entryCount());
    try h.set(.{ .items = &three });
    _ = try h.syncOk();
    try T.expectEqual(3, try h.entryCount());
}

test "one emptied vault among several is noticed" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    h.settings.vaults = &.{ "vault", "small" };
    var other = item("-9", "a", "other vault");
    other.share_id = "small";
    try h.set(.{ .items = &(three ++ .{other}) });
    _ = try h.syncOk();
    try h.expect("../small/a/prod/token", "other vault");
    try h.expect("a/prod/token", "va");
    try h.set(.{ .items = &three });
    try T.expectEqual(1, (try h.sync()).deletions_blocked);
    try h.expect("../small/a/prod/token", "other vault");
}

test "one unreachable vault: nothing is deleted, and there is only one login attempt" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    h.settings.vaults = &.{ "vault", "small" };
    var other = item("-9", "a", "other vault");
    other.share_id = "small";
    try h.set(.{ .items = &(three ++ .{other}) });
    _ = try h.syncOk();
    // Without the cache, only the failed listing says that this file may still be wanted.
    try h.tmp.dir.deleteFile(T.io, "state/cache.json");
    try h.set(.{ .items = &three, .broken_share = "small" });
    try T.expectEqual(1, (try h.sync()).problems.len);
    try h.expect("../small/a/prod/token", "other vault");

    try h.tmp.dir.deleteFile(T.io, "state/session/session");
    try h.write("token", "wrong");
    _ = try h.calls("login");
    try T.expectEqual(2, (try h.sync()).problems.len);
    try T.expectEqual(1, try h.calls("login"));
}

test "an outage or unknown data changes nothing" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    for ([_]harness.World{
        .{ .offline = true },
        .{ .raw_list = "{\"items\":[" },
        .{ .raw_list = "{\"items\":[{\"id\":\"1\",\"share_id\":\"other\",\"state\":\"Active\",\"modify_time\":\"t\",\"item_type\":\"custom\"}]}" },
    }) |world| {
        try h.set(world);
        const report = try h.sync();
        try T.expectEqual(1, report.problems.len);
        try T.expectEqual(3, try h.entryCount());
    }
    try h.set(.{ .items = &three });
    try T.expectEqual(0, (try h.syncOk()).written);
}

test "an expired session is renewed once" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    _ = try h.calls("login");
    try h.tmp.dir.deleteFile(T.io, "state/session/session");
    _ = try h.syncOk();
    try T.expectEqual(1, try h.calls("login"));
    try h.tmp.dir.deleteFile(T.io, "state/session/session");
    try h.write("token", "wrong");
    const report = try h.sync();
    try T.expectEqual(error.LoginFailed, report.problems[0].reason);
    try T.expectEqual(1, try h.calls("login"));
    h.settings.token_file = null;
    try T.expectEqual(error.LoginNeeded, (try h.sync()).problems[0].reason);
    h.settings.token_file = try h.path("missing");
    try T.expectEqual(error.TokenUnreadable, (try h.sync()).problems[0].reason);
    try T.expectEqual(3, try h.entryCount());
}

test "a failing item keeps its old copy and is retried" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    const items = [_]harness.World.Item{ changed("1", "a", "new a"), changed("2", "b", "new b"), three[2] };
    try h.set(.{ .items = &items, .broken_item = "1" });
    const report = try h.sync();
    try T.expectEqualStrings("1", report.problems[0].id);
    try h.expect("a/prod/token", "va");
    try h.expect("b/prod/token", "new b");
    try h.set(.{ .items = &items });
    _ = try h.syncOk();
    try h.expect("a/prod/token", "new a");
}

test "bad names and duplicate paths only affect the items involved" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    try h.set(.{ .items = &.{
        item("1", "a", "good"),                                                                 item("2", "../escape", "x"), item("3", "same", "x"),
        item("4", "SAME", "x"),                                                                 item("5", ".gpg-id", "x"),   item("6", "", "x"),
        .{ .id = "7", .title = "twice", .fields = &.{ .{ .value = "x" }, .{ .value = "y" } } },
    } });
    const report = try h.sync();
    try T.expectEqual(6, report.problems.len);
    try h.expect("a/prod/token", "good");
    try T.expectEqual(1, try h.entryCount());
}

test "failed encryption never stores anything" {
    var h: Harness = undefined;
    try start(&h, three[0..1]);
    defer h.deinit();
    const items = [_]harness.World.Item{changed("1", "a", "new")};
    for ([_]harness.World{ .{ .items = &items, .broken_gpg = true }, .{ .items = &items, .plaintext_gpg = true } }) |world| {
        try h.set(world);
        try T.expectEqual(error.EncryptionFailed, (try h.sync()).problems[0].reason);
        try h.expect("a/prod/token", "va");
    }
}

test "a new recipient re-encrypts, using the closest .gpg-id" {
    var h: Harness = undefined;
    try start(&h, three[0..2]);
    defer h.deinit();
    try h.write("store/proton/vault/a/.gpg-id", "bob # work\ncarol\n");
    try T.expectEqual(1, (try h.syncOk()).written);
    const bytes = try h.tmp.dir.readFileAlloc(T.io, "store/proton/vault/a/prod/token.gpg", h.arena.allocator(), .unlimited);
    try T.expect(std.mem.indexOf(u8, bytes, " bob carol\n") != null);
    try h.write("store/.gpg-id", "dave\n");
    try T.expectEqual(1, (try h.syncOk()).written);
}

test "the user's other entries are never touched" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    try h.write("store/mine.gpg", "mine");
    try h.set(.{ .items = &three });
    _ = try h.syncOk();
    try h.set(.{});
    _ = try h.syncWith(T.io, true);
    try T.expectEqualStrings("mine", try h.tmp.dir.readFileAlloc(T.io, "store/mine.gpg", h.arena.allocator(), .unlimited));
    try T.expectEqual(0, (try h.files()).len);
}

test "refuses a folder it did not create" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    try h.set(.{ .items = &three });
    try h.tmp.dir.createDir(T.io, "store/proton", .default_dir);
    try h.write("store/proton/mine.gpg", "mine");
    try T.expectError(error.FolderNotOurs, h.sync());
    try h.tmp.dir.deleteTree(T.io, "store/proton");
    try h.tmp.dir.createDir(T.io, "elsewhere", .default_dir);
    try h.tmp.dir.symLink(T.io, "../elsewhere", "store/proton", .{});
    try T.expectError(error.FolderNotOurs, h.sync());
    h.settings.store = try h.path("missing");
    try T.expectError(error.StoreNotFound, h.sync());
}

test "symbolic links inside the mirror are removed, not followed" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.tmp.dir.createDirPath(T.io, "elsewhere/prod");
    try h.write("elsewhere/prod/token.gpg", "outside");
    try h.tmp.dir.deleteTree(T.io, "store/proton/vault/a");
    try h.tmp.dir.symLink(T.io, "../../../elsewhere", "store/proton/vault/a", .{});
    _ = try h.sync();
    _ = try h.syncOk();
    try h.expect("a/prod/token", "va");
    try T.expectEqualStrings("outside", try h.tmp.dir.readFileAlloc(T.io, "elsewhere/prod/token.gpg", h.arena.allocator(), .unlimited));
}

test "a lost cache is rebuilt" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    try h.write("state/cache.json", "damaged");
    try h.set(.{ .items = &three, .broken_item = "1" });
    // Item 1 cannot be read, so its file cannot be told apart from an unwanted one.
    try T.expectEqual(0, (try h.sync()).deleted);
    try T.expectEqual(3, try h.entryCount());
    try h.set(.{ .items = &three });
    _ = try h.syncOk();
}

test "only one sync at a time" {
    var h: Harness = undefined;
    try start(&h, &three);
    defer h.deinit();
    const lock = try h.tmp.dir.openFile(T.io, "state/lock", .{ .mode = .read_write, .lock = .exclusive });
    defer lock.close(T.io);
    try T.expectError(error.AlreadyRunning, h.sync());
}

test "the program itself: exit codes, messages and no secrets" {
    var h: Harness = undefined;
    try h.init();
    defer h.deinit();
    const a = h.arena.allocator();
    try h.write("config.json", try std.fmt.allocPrint(a,
        \\{{"vaults":["vault"],"pass_cli":"{s}","gpg":"{s}","store":"{s}","state_dir":"{s}","token_file":"{s}"}}
    , .{ h.settings.pass_cli, h.settings.gpg, h.settings.store, h.settings.state_dir, h.settings.token_file.? }));
    const Run = struct {
        fn program(harn: *Harness, args: []const []const u8, code: u8, message: []const u8) !void {
            const al = harn.arena.allocator();
            const argv = try std.mem.concat(al, []const u8, &.{ &.{ try harn.exe(), "--config", try harn.path("config.json") }, args });
            // Never the home of whoever runs the tests.
            var env: std.process.Environ.Map = .init(al);
            try env.put("HOME", harn.root);
            try env.put("GNUPGHOME", harn.settings.gnupg_home);
            const result = try std.process.run(al, T.io, .{ .argv = argv, .environ_map = &env });
            errdefer std.debug.print("{s}", .{result.stderr});
            try T.expectEqual(std.process.Child.Term{ .exited = code }, result.term);
            try T.expect(std.mem.indexOf(u8, result.stderr, message) != null);
            for ([_][]const u8{ "secret", "title-", "value-", "fake-token" }) |private| {
                try T.expect(std.mem.indexOf(u8, result.stderr, private) == null);
            }
        }
    };
    try Run.program(&h, &.{"status"}, 1, "never synced");
    try Run.program(&h, &.{"status"}, 1, "sandbox: ");
    try h.set(.{ .items = &.{ item("1", "title-a", "value-a"), item("2", "title-b", "value-b") } });
    try Run.program(&h, &.{"sync"}, 0, "written: 2");
    try Run.program(&h, &.{"sync"}, 0, if (@import("builtin").os.tag == .linux) "seccomp on" else "Seatbelt for");
    try Run.program(&h, &.{"status"}, 0, "entries: 2");
    try h.set(.{});
    try Run.program(&h, &.{"sync"}, 1, "--allow-deletions");
    try Run.program(&h, &.{"status"}, 1, "deletions waiting: 2");
    try Run.program(&h, &.{ "sync", "--allow-deletions" }, 0, "deleted: 2");
    try h.set(.{ .offline = true });
    try Run.program(&h, &.{"sync"}, 1, "Proton");
    try Run.program(&h, &.{"bogus"}, 2, "Usage");
}
