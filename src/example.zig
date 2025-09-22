//! Example usage of the KZG-4844 library
//!
//! This example demonstrates:
//! - Basic library setup and usage
//! - EIP-4844 blob commitment and proof operations
//! - Error handling patterns
//! - Resource management best practices

const std = @import("std");

const kzg = @import("kzg");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("KZG-4844 Library Example v{any}", .{kzg.VERSION});
    std.log.info("=======================", .{});

    // Initialize trusted setup
    std.log.info("Initializing trusted setup...", .{});
    var trusted_setup = kzg.TrustedSetup.init();
    defer trusted_setup.deinit();

    // Try to load trusted setup from file
    const setup_path = "vendor/c-kzg-4844/src/trusted_setup.txt";
    trusted_setup.loadFromFile(allocator, setup_path, 0) catch |err| switch (err) {
        kzg.KzgError.FileError => {
            std.log.warn("Could not load trusted setup file from '{s}'", .{setup_path});
            std.log.warn("This example requires a valid trusted setup file.", .{});
            std.log.warn("Please ensure the vendor/c-kzg-4844 directory contains trusted_setup.txt.", .{});
            return;
        },
        else => return err,
    };

    std.log.info("Trusted setup loaded successfully!", .{});

    // Create example blob data
    std.log.info("\nCreating example blob...", .{});
    const example_blob = try createExampleBlob(allocator);
    std.log.info("Created blob with {any} field elements ({any} bytes)", .{ kzg.FIELD_ELEMENTS_PER_BLOB, kzg.BYTES_PER_BLOB });

    // Demonstrate EIP-4844 functionality
    try demonstrateEip4844(&trusted_setup, &example_blob, allocator);

    std.log.info("\nExample completed successfully!", .{});
}

/// Create an example blob with valid BLS12-381 field elements
fn createExampleBlob(_: std.mem.Allocator) !kzg.Blob {
    std.log.info("Generating example data...", .{});

    var blob = kzg.Blob{ .bytes = undefined };

    // Fill blob with simple, guaranteed-valid field elements
    // Using mostly zeros with small incremental values to ensure validity
    for (0..kzg.FIELD_ELEMENTS_PER_BLOB) |i| {
        const base = i * 32;
        var field_bytes: [32]u8 = undefined;

        // Create simple valid field elements by using mostly zeros
        // with a small counter value in the least significant bytes
        @memset(&field_bytes, 0);

        // Put a small value (guaranteed < BLS12-381 field modulus) in the last 8 bytes
        const small_value = @as(u64, @intCast(i % 1000)); // Keep values very small
        std.mem.writeInt(u64, field_bytes[24..32], small_value, .little);

        @memcpy(blob.bytes[base .. base + 32], &field_bytes);
    }

    return blob;
}

/// Demonstrate EIP-4844 blob commitment and proof functionality
fn demonstrateEip4844(trusted_setup: *const kzg.TrustedSetup, blob: *const kzg.Blob, allocator: std.mem.Allocator) !void {
    std.log.info("\nEIP-4844 Demonstration", .{});
    std.log.info("======================", .{});

    // Generate commitment
    std.log.info("Computing KZG commitment...", .{});
    const start_time = std.time.nanoTimestamp();
    const commitment = try kzg.Eip4844.blobToKzgCommitment(trusted_setup, blob);
    const commitment_time = std.time.nanoTimestamp() - start_time;

    const commitment_hex = try commitment.toHex(allocator);
    defer allocator.free(commitment_hex);
    std.log.info("Commitment: {s}", .{commitment_hex});
    std.log.info("Commitment computation took: {d:.2}ms", .{@as(f64, @floatFromInt(commitment_time)) / 1_000_000.0});

    // Generate and verify blob proof
    std.log.info("\nComputing blob KZG proof...", .{});
    const proof_start = std.time.nanoTimestamp();
    const proof = try kzg.Eip4844.computeBlobKzgProof(trusted_setup, blob, &commitment);
    const proof_time = std.time.nanoTimestamp() - proof_start;

    const proof_hex = try proof.toHex(allocator);
    defer allocator.free(proof_hex);
    std.log.info("Proof: {s}", .{proof_hex});
    std.log.info("Proof computation took: {d:.2}ms", .{@as(f64, @floatFromInt(proof_time)) / 1_000_000.0});

    // Verify proof
    std.log.info("\nVerifying blob KZG proof...", .{});
    const verify_start = std.time.nanoTimestamp();
    const is_valid = try kzg.Eip4844.verifyBlobKzgProof(trusted_setup, blob, &commitment, &proof);
    const verify_time = std.time.nanoTimestamp() - verify_start;

    std.log.info("Proof verification result: {any}", .{is_valid});
    std.log.info("Verification took: {d:.2}ms", .{@as(f64, @floatFromInt(verify_time)) / 1_000_000.0});

    if (!is_valid) {
        std.log.err("Proof verification failed! This should not happen.", .{});
        return kzg.KzgError.VerificationFailed;
    }

    // Demonstrate point evaluation proof
    std.log.info("\nTesting point evaluation proof...", .{});
    const z = kzg.FieldElement{ .bytes = [_]u8{0x42} ++ [_]u8{0} ** 31 };

    const eval_result = try kzg.Eip4844.computeKzgProof(trusted_setup, blob, &z);

    const z_hex = try z.toHex(allocator);
    defer allocator.free(z_hex);
    const y_hex = try eval_result.y.toHex(allocator);
    defer allocator.free(y_hex);
    const eval_proof_hex = try eval_result.proof.toHex(allocator);
    defer allocator.free(eval_proof_hex);

    std.log.info("Evaluation point z: {s}", .{z_hex});
    std.log.info("Evaluation result y: {s}", .{y_hex});
    std.log.info("Evaluation proof: {s}", .{eval_proof_hex});

    const eval_valid = try kzg.Eip4844.verifyKzgProof(trusted_setup, &commitment, &z, &eval_result.y, &eval_result.proof);
    std.log.info("Point evaluation proof valid: {any}", .{eval_valid});

    if (!eval_valid) {
        std.log.err("Point evaluation proof verification failed!", .{});
        return kzg.KzgError.VerificationFailed;
    }

    // Demonstrate batch verification
    std.log.info("\nTesting batch verification with 3 blobs...", .{});
    const batch_size = 3;
    var blobs: [batch_size]kzg.Blob = undefined;
    var commitments: [batch_size]kzg.Commitment = undefined;
    var proofs: [batch_size]kzg.Proof = undefined;

    const batch_start = std.time.nanoTimestamp();
    for (0..batch_size) |i| {
        blobs[i] = try createExampleBlobWithSeed(@intCast(i + 100));
        commitments[i] = try kzg.Eip4844.blobToKzgCommitment(trusted_setup, &blobs[i]);
        proofs[i] = try kzg.Eip4844.computeBlobKzgProof(trusted_setup, &blobs[i], &commitments[i]);
    }

    const batch_valid = try kzg.Eip4844.verifyBlobKzgProofBatch(trusted_setup, &blobs, &commitments, &proofs);
    const batch_time = std.time.nanoTimestamp() - batch_start;

    std.log.info("Batch verification result: {any}", .{batch_valid});
    std.log.info("Batch operations took: {d:.2}ms", .{@as(f64, @floatFromInt(batch_time)) / 1_000_000.0});

    if (!batch_valid) {
        std.log.err("Batch verification failed!", .{});
        return kzg.KzgError.VerificationFailed;
    }
}

/// Create example blob with specific seed for deterministic testing
fn createExampleBlobWithSeed(seed: u64) !kzg.Blob {
    var blob = kzg.Blob{ .bytes = undefined };

    for (0..kzg.FIELD_ELEMENTS_PER_BLOB) |i| {
        const base = i * 32;
        var field_bytes: [32]u8 = undefined;

        // Create simple valid field elements with seed-based variation
        @memset(&field_bytes, 0);
        const small_value = @as(u64, @intCast((seed + i) % 1000)); // Keep values very small
        std.mem.writeInt(u64, field_bytes[24..32], small_value, .little);

        @memcpy(blob.bytes[base .. base + 32], &field_bytes);
    }

    return blob;
}
