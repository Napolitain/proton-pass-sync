//! Allocator that zeroes memory before returning it to the system.
//! A sync cycle keeps every secret in one arena backed by this.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

pub const Wiping = struct {
    child: Allocator,

    pub fn allocator(self: *Wiping) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret: usize) ?[*]u8 {
        const self: *Wiping = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret);
    }

    // Growing in place moves nothing. Shrinking would hand back unwiped bytes, so refuse it.
    fn resize(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret: usize) bool {
        const self: *Wiping = @ptrCast(@alignCast(ctx));
        return new_len >= memory.len and self.child.rawResize(memory, alignment, new_len, ret);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret: usize) void {
        const self: *Wiping = @ptrCast(@alignCast(ctx));
        std.crypto.secureZero(u8, memory);
        self.child.rawFree(memory, alignment, ret);
    }
};

test "freed memory is zeroed" {
    var backing: [4096]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&backing);
    var wiping: Wiping = .{ .child = fixed.allocator() };
    var arena: std.heap.ArenaAllocator = .init(wiping.allocator());
    _ = try arena.allocator().dupe(u8, "fake-secret-value");
    try std.testing.expect(std.mem.indexOf(u8, &backing, "fake-secret") != null);
    arena.deinit();
    try std.testing.expect(std.mem.indexOf(u8, &backing, "fake-secret") == null);
}

test "shrinking in place is refused" {
    var wiping: Wiping = .{ .child = std.testing.allocator };
    const gpa = wiping.allocator();
    const bytes = try gpa.alloc(u8, 64);
    defer gpa.free(bytes);
    try std.testing.expect(!gpa.resize(bytes, 8));
}
