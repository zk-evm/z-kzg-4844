const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Create the main KZG static library (primary target)
    const lib = b.addLibrary(.{
        .name = "kzg_4844",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/kzg.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    // Configure the library with C integration
    configureLibrary(b, lib);
    b.installArtifact(lib);

    // Create the KZG module for consumers
    const kzg_module = b.addModule("kzg", .{
        .root_source_file = b.path("src/kzg.zig"),
        .target = target,
    });

    // Configure the module with C integration
    configureModule(b, kzg_module);

    // Create example executable
    const exe = b.addExecutable(.{
        .name = "kzg_example",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/example.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kzg", .module = kzg_module },
            },
        }),
    });
    configureLibrary(b, exe);
    b.installArtifact(exe);

    // Run step for example
    const run_cmd = b.addRunArtifact(exe);
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }
    const run_step = b.step("run", "Run the KZG example");
    run_step.dependOn(&run_cmd.step);

    // Test suite
    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kzg", .module = kzg_module },
            },
        }),
    });
    configureLibrary(b, unit_tests);

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // Benchmarks
    const benchmarks = b.addExecutable(.{
        .name = "kzg_bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kzg", .module = kzg_module },
            },
        }),
    });
    configureLibrary(b, benchmarks);
    b.installArtifact(benchmarks);

    const run_bench = b.addRunArtifact(benchmarks);
    run_bench.step.dependOn(b.getInstallStep());
    const bench_step = b.step("bench", "Run benchmarks");
    bench_step.dependOn(&run_bench.step);
}

fn configureModule(b: *std.Build, module: *std.Build.Module) void {
    // Add include paths for headers
    const vendor_path = "vendor/c-kzg-4844";
    module.addIncludePath(b.path(vendor_path ++ "/src"));
    module.addIncludePath(b.path(vendor_path ++ "/blst/bindings"));
}

fn configureLibrary(b: *std.Build, compile: *std.Build.Step.Compile) void {
    // Link C standard library
    compile.linkLibC();

    // Vendor path for c-kzg-4844 dependency
    const vendor_path = "vendor/c-kzg-4844";

    // Add include paths for headers
    compile.addIncludePath(b.path(vendor_path ++ "/src"));
    compile.addIncludePath(b.path(vendor_path ++ "/blst/bindings"));

    // C compiler flags for performance and security
    const c_flags = [_][]const u8{
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-O2",
        "-fno-omit-frame-pointer",
        // Use portable BLST without assembly optimizations
        "-D__BLST_PORTABLE__",
    };

    // Add the main c-kzg-4844 amalgamation file - this includes everything we need
    compile.addCSourceFile(.{
        .file = b.path(vendor_path ++ "/src/ckzg.c"),
        .flags = &c_flags,
    });

    // Link against the pre-built BLST library
    compile.addLibraryPath(b.path(vendor_path ++ "/blst"));
    compile.linkSystemLibrary("blst");
}
