const std = @import("std");
const app = @import("proton_pass_sync").app;

pub fn main(init: std.process.Init) u8 {
    return app.main(init);
}
