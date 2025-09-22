//! Benchmarking suite for KZG-4844 library
//!
//! This benchmark suite measures performance of:
//! - EIP-4844 blob operations
//! - EIP-7594 cell operations
//! - Memory allocation patterns
//! - Throughput and latency characteristics

const std = @import("std");

const kzg = @import("kzg");

const BENCHMARK_ITERATIONS = 100;
const WARMUP_ITERATIONS = 10;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("KZG-4844 Performance Benchmark Suite", .{});
    std.log.info("====================================", .{});

    // Initialize trusted setup
    std.log.info("Initializing trusted setup...", .{});
    var trusted_setup = kzg.TrustedSetup.init();
    defer trusted_setup.deinit();

    const setup_path = "vendor/c-kzg-4844/src/trusted_setup.txt";
    trusted_setup.loadFromFile(allocator, setup_path, 0) catch |err| switch (err) {
        kzg.KzgError.FileError => {
            std.log.err("Could not load trusted setup file from '{s}'", .{setup_path});
            std.log.err("Benchmarks require a valid trusted setup file.", .{});
            return;
        },
        else => return err,
    };

    std.log.info("Trusted setup loaded successfully!", .{});

    // Create test data
    const test_blob = createBenchmarkBlob(42);

    // Run benchmarks
    try benchmarkEip4844(&trusted_setup, &test_blob, allocator);
    try benchmarkMemoryUsage(&trusted_setup, allocator);

    std.log.info("\nBenchmark suite completed!", .{});
}

/// Create deterministic blob for benchmarking
fn createBenchmarkBlob(seed: u64) kzg.Blob {
    var blob = kzg.Blob{ .bytes = undefined };

    for (0..kzg.FIELD_ELEMENTS_PER_BLOB) |i| {
        const base = i * 32;
        var field_bytes: [32]u8 = undefined;

        // Create simple valid field elements
        @memset(&field_bytes, 0);
        const small_value = @as(u64, @intCast((seed + i) % 1000)); // Keep values very small
        std.mem.writeInt(u64, field_bytes[24..32], small_value, .little);

        @memcpy(blob.bytes[base .. base + 32], &field_bytes);
    }

    return blob;
}

/// Benchmark timing helper
fn BenchmarkTimer(comptime T: type) type {
    return struct {
        const Self = @This();

        name: []const u8,
        measurements: std.ArrayList(u64),
        allocator: std.mem.Allocator,

        fn init(allocator: std.mem.Allocator, name: []const u8) Self {
            return Self{
                .name = name,
                .measurements = std.ArrayList(u64){},
                .allocator = allocator,
            };
        }

        fn deinit(self: *Self) void {
            self.measurements.deinit(self.allocator);
        }

        fn measure(self: *Self, func: anytype, args: anytype) !T {
            const start = std.time.nanoTimestamp();
            const result = try @call(.auto, func, args);
            const end = std.time.nanoTimestamp();
            try self.measurements.append(self.allocator, @intCast(end - start));
            return result;
        }

        fn report(self: *Self) void {
            if (self.measurements.items.len == 0) return;

            var total: u64 = 0;
            var min: u64 = std.math.maxInt(u64);
            var max: u64 = 0;

            for (self.measurements.items) |measurement| {
                total += measurement;
                min = @min(min, measurement);
                max = @max(max, measurement);
            }

            const count = self.measurements.items.len;
            const mean = total / count;

            // Calculate standard deviation
            var variance_sum: u64 = 0;
            for (self.measurements.items) |measurement| {
                const diff = if (measurement > mean) measurement - mean else mean - measurement;
                variance_sum += diff * diff;
            }
            const variance = variance_sum / count;
            const std_dev = @sqrt(@as(f64, @floatFromInt(variance)));

            std.log.info("Benchmark: {s}", .{self.name});
            std.log.info("  Samples:   {}", .{count});
            std.log.info("  Mean:      {d:.2}ms", .{@as(f64, @floatFromInt(mean)) / 1_000_000});
            std.log.info("  Min:       {d:.2}ms", .{@as(f64, @floatFromInt(min)) / 1_000_000});
            std.log.info("  Max:       {d:.2}ms", .{@as(f64, @floatFromInt(max)) / 1_000_000});
            std.log.info("  Std Dev:   {d:.2}ms", .{std_dev / 1_000_000});

            if (count > 0) {
                const throughput = 1_000_000_000.0 / @as(f64, @floatFromInt(mean));
                std.log.info("  Throughput: {d:.1} ops/sec", .{throughput});
            }
        }
    };
}

/// Benchmark EIP-4844 operations
fn benchmarkEip4844(trusted_setup: *const kzg.TrustedSetup, blob: *const kzg.Blob, allocator: std.mem.Allocator) !void {
    std.log.info("\nEIP-4844 Benchmarks", .{});
    std.log.info("==================", .{});

    var commit_timer = BenchmarkTimer(kzg.Commitment).init(allocator, "blob_to_kzg_commitment");
    defer commit_timer.deinit();

    var proof_timer = BenchmarkTimer(kzg.Proof).init(allocator, "compute_blob_kzg_proof");
    defer proof_timer.deinit();

    var verify_timer = BenchmarkTimer(bool).init(allocator, "verify_blob_kzg_proof");
    defer verify_timer.deinit();

    var eval_timer = BenchmarkTimer(kzg.ProofResult).init(allocator, "compute_kzg_proof");
    defer eval_timer.deinit();

    var eval_verify_timer = BenchmarkTimer(bool).init(allocator, "verify_kzg_proof");
    defer eval_verify_timer.deinit();

    // Warmup
    for (0..WARMUP_ITERATIONS) |_| {
        const commitment = try kzg.Eip4844.blobToKzgCommitment(trusted_setup, blob);
        const proof = try kzg.Eip4844.computeBlobKzgProof(trusted_setup, blob, &commitment);
        _ = try kzg.Eip4844.verifyBlobKzgProof(trusted_setup, blob, &commitment, &proof);
    }

    // Benchmark commitment generation
    for (0..BENCHMARK_ITERATIONS) |_| {
        _ = try commit_timer.measure(kzg.Eip4844.blobToKzgCommitment, .{ trusted_setup, blob });
    }

    // Pre-compute commitment for proof benchmarks
    const benchmark_commitment = try kzg.Eip4844.blobToKzgCommitment(trusted_setup, blob);

    // Benchmark proof generation
    for (0..BENCHMARK_ITERATIONS) |_| {
        _ = try proof_timer.measure(kzg.Eip4844.computeBlobKzgProof, .{ trusted_setup, blob, &benchmark_commitment });
    }

    // Pre-compute proof for verification benchmark
    const benchmark_proof = try kzg.Eip4844.computeBlobKzgProof(trusted_setup, blob, &benchmark_commitment);

    // Benchmark verification
    for (0..BENCHMARK_ITERATIONS) |_| {
        _ = try verify_timer.measure(kzg.Eip4844.verifyBlobKzgProof, .{ trusted_setup, blob, &benchmark_commitment, &benchmark_proof });
    }

    // Benchmark point evaluation
    const z = kzg.FieldElement{ .bytes = [_]u8{0x42} ++ [_]u8{0} ** 31 };
    for (0..BENCHMARK_ITERATIONS) |_| {
        _ = try eval_timer.measure(kzg.Eip4844.computeKzgProof, .{ trusted_setup, blob, &z });
    }

    // Pre-compute evaluation for verification benchmark
    const eval_result = try kzg.Eip4844.computeKzgProof(trusted_setup, blob, &z);

    for (0..BENCHMARK_ITERATIONS) |_| {
        _ = try eval_verify_timer.measure(kzg.Eip4844.verifyKzgProof, .{ trusted_setup, &benchmark_commitment, &z, &eval_result.y, &eval_result.proof });
    }

    // Report results
    commit_timer.report();
    proof_timer.report();
    verify_timer.report();
    eval_timer.report();
    eval_verify_timer.report();
}

/// Benchmark memory usage patterns
fn benchmarkMemoryUsage(_: *const kzg.TrustedSetup, allocator: std.mem.Allocator) !void {
    std.log.info("\nMemory Usage Analysis", .{});
    std.log.info("====================", .{});

    const iterations = 1000;

    // Measure blob creation overhead
    const blob_start = std.time.nanoTimestamp();
    for (0..iterations) |i| {
        const blob = createBenchmarkBlob(@intCast(i));
        std.mem.doNotOptimizeAway(&blob);
    }
    const blob_time = std.time.nanoTimestamp() - blob_start;

    std.log.info("Blob creation: {d:.2}ms total, {d:.3}ms per blob", .{
        @as(f64, @floatFromInt(blob_time)) / 1_000_000,
        @as(f64, @floatFromInt(blob_time)) / @as(f64, @floatFromInt(iterations)) / 1_000_000,
    });

    // Measure field element operations
    const field_iterations = 10000;
    const field_start = std.time.nanoTimestamp();
    for (0..field_iterations) |i| {
        const bytes = [_]u8{@intCast(i & 0xFF)} ++ [_]u8{0} ** 31;
        const field = kzg.FieldElement{ .bytes = bytes };
        std.mem.doNotOptimizeAway(&field);
    }
    const field_time = std.time.nanoTimestamp() - field_start;

    std.log.info("FieldElement creation: {d:.2}ms total, {d:.3}µs per element", .{
        @as(f64, @floatFromInt(field_time)) / 1_000_000,
        @as(f64, @floatFromInt(field_time)) / @as(f64, @floatFromInt(field_iterations)) / 1_000,
    });

    // Measure hex conversion performance
    const hex_iterations = 1000;
    const test_field = kzg.FieldElement{ .bytes = [_]u8{0x42} ++ [_]u8{0} ** 31 };

    const hex_start = std.time.nanoTimestamp();
    for (0..hex_iterations) |_| {
        const hex_string = try test_field.toHex(allocator);
        allocator.free(hex_string);
    }
    const hex_time = std.time.nanoTimestamp() - hex_start;

    std.log.info("Hex conversion: {d:.2}ms total, {d:.3}ms per conversion", .{
        @as(f64, @floatFromInt(hex_time)) / 1_000_000,
        @as(f64, @floatFromInt(hex_time)) / @as(f64, @floatFromInt(hex_iterations)) / 1_000_000,
    });

    // Memory footprint analysis
    std.log.info("\nMemory Footprints:", .{});
    std.log.info("  FieldElement: {} bytes", .{@sizeOf(kzg.FieldElement)});
    std.log.info("  Bytes48:      {} bytes", .{@sizeOf(kzg.Bytes48)});
    std.log.info("  Commitment:   {} bytes", .{@sizeOf(kzg.Commitment)});
    std.log.info("  Proof:        {} bytes", .{@sizeOf(kzg.Proof)});
    std.log.info("  Blob:         {} bytes ({d:.1} KB)", .{ @sizeOf(kzg.Blob), @as(f64, @sizeOf(kzg.Blob)) / 1024.0 });
    std.log.info("  Cell:         {} bytes ({d:.1} KB)", .{ @sizeOf(kzg.Cell), @as(f64, @sizeOf(kzg.Cell)) / 1024.0 });
}
