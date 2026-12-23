const std = @import("std");

pub fn build(b: *std.Build) void {
    // Baseline CPU: the binary must also run on machines other than the one that built it.
    const target = b.standardTargetOptions(.{ .default_target = .{ .cpu_model = .baseline } });
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .safe });

    const mod = b.addModule("proton_pass_sync", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const exe = b.addExecutable(.{
        .name = "proton-pass-sync",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = optimize != .debug,
            .imports = &.{.{ .name = "proton_pass_sync", .module = mod }},
        }),
    });
    b.installArtifact(exe);

    // Stands in for pass-cli and gpg in the scenario tests.
    const fake = b.addExecutable(.{
        .name = "fake",
        .root_module = b.createModule(.{ .root_source_file = b.path("tests/fake.zig"), .target = target, .optimize = optimize }),
    });

    // Tries forbidden things from inside the sandbox.
    const probe = b.addExecutable(.{
        .name = "probe",
        .root_module = b.createModule(.{ .root_source_file = b.path("tests/probe.zig"), .target = target, .optimize = optimize }),
    });

    const mutation = b.createModule(.{ .root_source_file = b.path("tools/mutation.zig"), .target = b.graph.host });

    const check_step = b.step("check", "Compile the program and tests without running them");
    const test_step = b.step("test", "Run unit, scenario and fuzz tests (add --fuzz to fuzz continuously)");
    check_step.dependOn(&exe.step);
    const unit_tests = b.addTest(.{ .name = "unit", .root_module = mod, .use_llvm = true });
    for ([_]*std.Build.Step.Compile{
        unit_tests,
        b.addTest(.{ .name = "mutation_tests", .root_module = mutation }),
    }) |tests| {
        check_step.dependOn(&tests.step);
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }

    // Coverage (Linux only): every suite runs under kcov, then the results are merged and checked.
    const coverage_min = b.option([]const u8, "coverage-min", "Minimum line coverage % (default 80)") orelse "80";
    const merge = b.addSystemCommand(&.{ "kcov", "--merge" });
    const merged = merge.addOutputDirectoryArg("coverage");
    addCoverage(b, merge, unit_tests);

    // Separate programs, so that the build system runs them in parallel.
    for ([_]struct { []const u8, []const u8, bool }{
        .{ "scenarios", "tests/scenarios.zig", false },
        .{ "crash_update", "tests/crash.zig", false },
        .{ "crash_first_sync", "tests/crash.zig", true },
        .{ "random", "tests/random.zig", false },
        .{ "real_tools", "tests/real_tools.zig", false },
        .{ "escape", "tests/escape.zig", false },
    }) |suite| {
        const name, const file, const crash_first_sync = suite;
        const options = b.addOptions();
        options.addOptionPath("exe", exe.getEmittedBin());
        options.addOptionPath("fake", fake.getEmittedBin());
        options.addOptionPath("probe", probe.getEmittedBin());
        options.addOption(bool, "crash_first_sync", crash_first_sync);
        const tests = b.addTest(.{
            .name = name,
            .use_llvm = true, // the self-hosted backend has no fuzzing instrumentation
            .root_module = b.createModule(.{
                .root_source_file = b.path(file),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "proton_pass_sync", .module = mod },
                    .{ .name = "options", .module = options.createModule() },
                },
            }),
        });
        check_step.dependOn(&tests.step);
        const run_tests = b.addRunArtifact(tests);
        // These start programs and use the PATH, which the build system cannot track.
        run_tests.has_side_effects = true;
        test_step.dependOn(&run_tests.step);
        // kcov also follows the background services of the real gpg, and fails with their exit code.
        if (!std.mem.eql(u8, name, "real_tools")) addCoverage(b, merge, tests);
    }

    const coverage_check = b.addRunArtifact(tool(b, "coverage_check"));
    coverage_check.addDirectoryArg(merged);
    coverage_check.addArgs(&.{ "kcov-merged", coverage_min });
    const coverage_step = b.step("coverage", "Run tests under kcov and check the coverage minimum");
    coverage_step.dependOn(&b.addInstallDirectory(.{ .source_dir = merged, .install_dir = .prefix, .install_subdir = "coverage" }).step);
    coverage_step.dependOn(&coverage_check.step);

    // Works on a copy in .zig-cache/mutation, fails if any mutant survives.
    const mutate = b.addRunArtifact(tool(b, "mutation"));
    mutate.stdio = .inherit;
    mutate.addFileArg(.zig_exe);
    b.step("mutation", "Run mutation testing on src/ (slow)").dependOn(&mutate.step);

    const fuzz_limit = b.option([]const u8, "fuzz-limit", "Inputs per fuzz test (default 100K)") orelse "100K";
    const fuzz = b.addRunArtifact(tool(b, "fuzz"));
    fuzz.stdio = .inherit;
    fuzz.addFileArg(.zig_exe);
    fuzz.addArg(fuzz_limit);
    b.step("fuzz", "Fuzz for a limited number of inputs").dependOn(&fuzz.step);
}

fn tool(b: *std.Build, comptime name: []const u8) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{ .root_source_file = b.path("tools/" ++ name ++ ".zig"), .target = b.graph.host }),
    });
}

fn addCoverage(b: *std.Build, merge: *std.Build.Step.Run, tests: *std.Build.Step.Compile) void {
    const kcov = b.addSystemCommand(&.{ "kcov", "--clean", "--include-pattern=/src/" });
    kcov.stdio = .inherit; // test output straight through, not reported as a failed command
    merge.addDirectoryArg(kcov.addOutputDirectoryArg(tests.name));
    kcov.addArtifactArg(tests);
}
