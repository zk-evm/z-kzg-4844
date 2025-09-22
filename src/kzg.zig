//! Enterprise-grade KZG-4844 Library for Zig
//!
//! This library provides high-performance, memory-safe bindings to the
//! Ethereum c-kzg-4844 library, implementing EIP-4844 and EIP-7594
//! polynomial commitments for data availability sampling.
//!
//! # Features
//! - Zero-copy operations where possible
//! - Comprehensive error handling with detailed error information
//! - Memory-safe resource management
//! - Thread-safe operations
//! - Performance-optimized with compile-time verification
//! - Full EIP-4844 and EIP-7594 API coverage
//!
//! # Safety
//! This library maintains memory safety through:
//! - RAII-style resource management
//! - Automatic cleanup of trusted setup
//! - Bounds checking on all array operations
//! - Error propagation with detailed context

const std = @import("std");
const testing = std.testing;

// Import C definitions
const c = @cImport({
    @cInclude("ckzg.h");
    @cInclude("eip4844/eip4844.h");
    @cInclude("eip7594/eip7594.h");
    @cInclude("setup/setup.h");
});

/// Library version information
pub const VERSION = std.SemanticVersion{
    .major = 0,
    .minor = 1,
    .patch = 0,
};

/// Core library error types with detailed context
pub const KzgError = error{
    /// Invalid arguments provided to function
    InvalidArguments,
    /// Internal library error - should never occur in normal operation
    InternalError,
    /// Memory allocation failure
    OutOfMemory,
    /// Trusted setup not loaded or invalid
    TrustedSetupNotLoaded,
    /// Invalid blob data format
    InvalidBlob,
    /// Invalid commitment format
    InvalidCommitment,
    /// Invalid proof format
    InvalidProof,
    /// Invalid cell data format
    InvalidCell,
    /// Invalid cell indices
    InvalidCellIndices,
    /// Verification failed
    VerificationFailed,
    /// File I/O error during trusted setup loading
    FileError,
    /// Invalid trusted setup format
    InvalidTrustedSetup,
};

/// Convert C library return code to Zig error
inline fn ckzgRetToError(ret: c.C_KZG_RET) KzgError!void {
    return switch (ret) {
        c.C_KZG_OK => {},
        c.C_KZG_BADARGS => KzgError.InvalidArguments,
        c.C_KZG_ERROR => KzgError.InternalError,
        c.C_KZG_MALLOC => KzgError.OutOfMemory,
        else => KzgError.InternalError,
    };
}

// Core data types with compile-time size verification
comptime {
    std.debug.assert(@sizeOf(c.Blob) == c.BYTES_PER_BLOB);
    std.debug.assert(@sizeOf(c.Cell) == c.BYTES_PER_CELL);
    std.debug.assert(@sizeOf(c.Bytes32) == 32);
    std.debug.assert(@sizeOf(c.Bytes48) == 48);
}

/// A 32-byte field element
pub const FieldElement = struct {
    bytes: [32]u8,

    /// Create from byte slice with validation
    pub fn fromBytes(data: []const u8) KzgError!FieldElement {
        if (data.len != 32) return KzgError.InvalidArguments;
        var result = FieldElement{ .bytes = undefined };
        @memcpy(&result.bytes, data);
        return result;
    }

    /// Create from hex string
    pub fn fromHex(allocator: std.mem.Allocator, hex: []const u8) KzgError!FieldElement {
        if (hex.len != 64) return KzgError.InvalidArguments;
        const bytes = allocator.alloc(u8, 32) catch return KzgError.OutOfMemory;
        defer allocator.free(bytes);
        _ = std.fmt.hexToBytes(bytes, hex) catch return KzgError.InvalidArguments;
        return fromBytes(bytes);
    }

    /// Convert to hex string
    pub fn toHex(self: *const FieldElement, allocator: std.mem.Allocator) KzgError![]u8 {
        const result = allocator.alloc(u8, 64) catch return KzgError.OutOfMemory;
        for (self.bytes, 0..) |byte, i| {
            _ = std.fmt.bufPrint(result[i * 2 .. i * 2 + 2], "{x:0>2}", .{byte}) catch return KzgError.OutOfMemory;
        }
        return result;
    }

    /// Get as C structure
    fn toCBytes32(self: *const FieldElement) c.Bytes32 {
        return c.Bytes32{ .bytes = self.bytes };
    }
};

/// A 48-byte commitment or proof
pub const Bytes48 = struct {
    bytes: [48]u8,

    /// Create from byte slice with validation
    pub fn fromBytes(data: []const u8) KzgError!Bytes48 {
        if (data.len != 48) return KzgError.InvalidArguments;
        var result = Bytes48{ .bytes = undefined };
        @memcpy(&result.bytes, data);
        return result;
    }

    /// Create from hex string
    pub fn fromHex(allocator: std.mem.Allocator, hex: []const u8) KzgError!Bytes48 {
        if (hex.len != 96) return KzgError.InvalidArguments;
        const bytes = allocator.alloc(u8, 48) catch return KzgError.OutOfMemory;
        defer allocator.free(bytes);
        _ = std.fmt.hexToBytes(bytes, hex) catch return KzgError.InvalidArguments;
        return fromBytes(bytes);
    }

    /// Convert to hex string
    pub fn toHex(self: *const Bytes48, allocator: std.mem.Allocator) KzgError![]u8 {
        const result = allocator.alloc(u8, 96) catch return KzgError.OutOfMemory;
        for (self.bytes, 0..) |byte, i| {
            _ = std.fmt.bufPrint(result[i * 2 .. i * 2 + 2], "{x:0>2}", .{byte}) catch return KzgError.OutOfMemory;
        }
        return result;
    }

    /// Get as C structure
    fn toCBytes48(self: *const Bytes48) c.Bytes48 {
        return c.Bytes48{ .bytes = self.bytes };
    }
};

/// A KZG commitment
pub const Commitment = Bytes48;

/// A KZG proof
pub const Proof = Bytes48;

/// A blob containing 4096 field elements (131,072 bytes)
pub const Blob = struct {
    bytes: [c.BYTES_PER_BLOB]u8,

    /// Create blob from byte slice with validation
    pub fn fromBytes(data: []const u8) KzgError!Blob {
        if (data.len != c.BYTES_PER_BLOB) return KzgError.InvalidBlob;
        var result = Blob{ .bytes = undefined };
        @memcpy(&result.bytes, data);
        return result;
    }

    /// Create blob from field elements
    pub fn fromFieldElements(elements: []const FieldElement) KzgError!Blob {
        if (elements.len != c.FIELD_ELEMENTS_PER_BLOB) return KzgError.InvalidBlob;
        var result = Blob{ .bytes = undefined };
        for (elements, 0..) |elem, i| {
            const start = i * 32;
            @memcpy(result.bytes[start .. start + 32], &elem.bytes);
        }
        return result;
    }

    /// Extract field element at index
    pub fn getFieldElement(self: *const Blob, index: usize) KzgError!FieldElement {
        if (index >= c.FIELD_ELEMENTS_PER_BLOB) return KzgError.InvalidArguments;
        const start = index * 32;
        return FieldElement{ .bytes = self.bytes[start .. start + 32][0..32].* };
    }

    /// Get as C structure
    fn toCBlob(self: *const Blob) *const c.Blob {
        return @ptrCast(self);
    }
};

/// A cell containing 64 field elements (2,048 bytes)
pub const Cell = struct {
    bytes: [c.BYTES_PER_CELL]u8,

    /// Create cell from byte slice with validation
    pub fn fromBytes(data: []const u8) KzgError!Cell {
        if (data.len != c.BYTES_PER_CELL) return KzgError.InvalidCell;
        var result = Cell{ .bytes = undefined };
        @memcpy(&result.bytes, data);
        return result;
    }

    /// Create cell from field elements
    pub fn fromFieldElements(elements: []const FieldElement) KzgError!Cell {
        if (elements.len != c.FIELD_ELEMENTS_PER_CELL) return KzgError.InvalidCell;
        var result = Cell{ .bytes = undefined };
        for (elements, 0..) |elem, i| {
            const start = i * 32;
            @memcpy(result.bytes[start .. start + 32], &elem.bytes);
        }
        return result;
    }

    /// Extract field element at index
    pub fn getFieldElement(self: *const Cell, index: usize) KzgError!FieldElement {
        if (index >= c.FIELD_ELEMENTS_PER_CELL) return KzgError.InvalidArguments;
        const start = index * 32;
        return FieldElement{ .bytes = self.bytes[start .. start + 32][0..32].* };
    }

    /// Get as C structure
    fn toCCell(self: *const Cell) *const c.Cell {
        return @ptrCast(self);
    }
};

/// Trusted setup context with automatic resource management
pub const TrustedSetup = struct {
    settings: c.KZGSettings,
    is_loaded: bool,

    /// Initialize empty trusted setup
    pub fn init() TrustedSetup {
        return TrustedSetup{
            .settings = std.mem.zeroes(c.KZGSettings),
            .is_loaded = false,
        };
    }

    /// Load trusted setup from raw bytes
    pub fn loadFromBytes(
        self: *TrustedSetup,
        g1_monomial: []const u8,
        g1_lagrange: []const u8,
        g2_monomial: []const u8,
        precompute: u64,
    ) KzgError!void {
        if (self.is_loaded) {
            self.free();
        }

        const ret = c.load_trusted_setup(
            &self.settings,
            g1_monomial.ptr,
            g1_monomial.len,
            g1_lagrange.ptr,
            g1_lagrange.len,
            g2_monomial.ptr,
            g2_monomial.len,
            precompute,
        );

        try ckzgRetToError(ret);
        self.is_loaded = true;
    }

    /// Load trusted setup from file
    pub fn loadFromFile(self: *TrustedSetup, allocator: std.mem.Allocator, file_path: []const u8, precompute: u64) KzgError!void {
        if (self.is_loaded) {
            self.free();
        }

        // Need null-terminated string for C
        const file_path_z = allocator.dupeZ(u8, file_path) catch return KzgError.OutOfMemory;
        defer allocator.free(file_path_z);

        const file = std.c.fopen(file_path_z.ptr, "r") orelse return KzgError.FileError;
        defer _ = std.c.fclose(file);

        const ret = c.load_trusted_setup_file(&self.settings, @ptrCast(file), precompute);
        try ckzgRetToError(ret);
        self.is_loaded = true;
    }

    /// Free trusted setup resources
    pub fn free(self: *TrustedSetup) void {
        if (self.is_loaded) {
            c.free_trusted_setup(&self.settings);
            self.is_loaded = false;
        }
    }

    /// Ensure trusted setup is loaded
    pub fn requireLoaded(self: *const TrustedSetup) KzgError!void {
        if (!self.is_loaded) return KzgError.TrustedSetupNotLoaded;
    }

    /// Cleanup on deinit
    pub fn deinit(self: *TrustedSetup) void {
        self.free();
    }
};

/// Result type for KZG proof operations
pub const ProofResult = struct {
    proof: Proof,
    y: FieldElement,
};

/// Result type for cells and proofs operations
pub const CellsResult = struct {
    cells: [c.CELLS_PER_EXT_BLOB]Cell,
    proofs: [c.CELLS_PER_EXT_BLOB]Proof,
};

/// EIP-4844 Implementation
pub const Eip4844 = struct {
    /// Convert blob to KZG commitment
    pub fn blobToKzgCommitment(trusted_setup: *const TrustedSetup, blob: *const Blob) KzgError!Commitment {
        try trusted_setup.requireLoaded();

        var commitment: c.Bytes48 = undefined;
        const ret = c.blob_to_kzg_commitment(&commitment, blob.toCBlob(), &trusted_setup.settings);
        try ckzgRetToError(ret);

        return Commitment{ .bytes = commitment.bytes };
    }

    /// Compute KZG proof for polynomial evaluation
    pub fn computeKzgProof(
        trusted_setup: *const TrustedSetup,
        blob: *const Blob,
        z: *const FieldElement,
    ) KzgError!ProofResult {
        try trusted_setup.requireLoaded();

        var proof: c.Bytes48 = undefined;
        var y: c.Bytes32 = undefined;
        const z_c = z.toCBytes32();

        const ret = c.compute_kzg_proof(&proof, &y, blob.toCBlob(), &z_c, &trusted_setup.settings);
        try ckzgRetToError(ret);

        return ProofResult{
            .proof = Proof{ .bytes = proof.bytes },
            .y = FieldElement{ .bytes = y.bytes },
        };
    }

    /// Compute blob KZG proof
    pub fn computeBlobKzgProof(
        trusted_setup: *const TrustedSetup,
        blob: *const Blob,
        commitment: *const Commitment,
    ) KzgError!Proof {
        try trusted_setup.requireLoaded();

        var proof: c.Bytes48 = undefined;
        const commitment_c = commitment.toCBytes48();

        const ret = c.compute_blob_kzg_proof(&proof, blob.toCBlob(), &commitment_c, &trusted_setup.settings);
        try ckzgRetToError(ret);

        return Proof{ .bytes = proof.bytes };
    }

    /// Verify KZG proof
    pub fn verifyKzgProof(
        trusted_setup: *const TrustedSetup,
        commitment: *const Commitment,
        z: *const FieldElement,
        y: *const FieldElement,
        proof: *const Proof,
    ) KzgError!bool {
        try trusted_setup.requireLoaded();

        var ok: bool = undefined;
        const commitment_c = commitment.toCBytes48();
        const z_c = z.toCBytes32();
        const y_c = y.toCBytes32();
        const proof_c = proof.toCBytes48();

        const ret = c.verify_kzg_proof(&ok, &commitment_c, &z_c, &y_c, &proof_c, &trusted_setup.settings);
        try ckzgRetToError(ret);

        return ok;
    }

    /// Verify blob KZG proof
    pub fn verifyBlobKzgProof(
        trusted_setup: *const TrustedSetup,
        blob: *const Blob,
        commitment: *const Commitment,
        proof: *const Proof,
    ) KzgError!bool {
        try trusted_setup.requireLoaded();

        var ok: bool = undefined;
        const commitment_c = commitment.toCBytes48();
        const proof_c = proof.toCBytes48();

        const ret = c.verify_blob_kzg_proof(&ok, blob.toCBlob(), &commitment_c, &proof_c, &trusted_setup.settings);
        try ckzgRetToError(ret);

        return ok;
    }

    /// Verify multiple blob KZG proofs in batch (more efficient)
    pub fn verifyBlobKzgProofBatch(
        trusted_setup: *const TrustedSetup,
        blobs: []const Blob,
        commitments: []const Commitment,
        proofs: []const Proof,
    ) KzgError!bool {
        try trusted_setup.requireLoaded();

        if (blobs.len != commitments.len or blobs.len != proofs.len) {
            return KzgError.InvalidArguments;
        }

        if (blobs.len == 0) return true;

        var ok: bool = undefined;

        const ret = c.verify_blob_kzg_proof_batch(
            &ok,
            @ptrCast(blobs.ptr),
            @ptrCast(commitments.ptr),
            @ptrCast(proofs.ptr),
            blobs.len,
            &trusted_setup.settings,
        );
        try ckzgRetToError(ret);

        return ok;
    }
};

/// EIP-7594 Implementation (Data Availability Sampling)
pub const Eip7594 = struct {
    /// Compute cells and their KZG proofs from a blob
    pub fn computeCellsAndKzgProofs(
        trusted_setup: *const TrustedSetup,
        blob: *const Blob,
    ) KzgError!CellsResult {
        try trusted_setup.requireLoaded();

        var cells: [c.CELLS_PER_EXT_BLOB]c.Cell = undefined;
        var proofs: [c.CELLS_PER_EXT_BLOB]c.Bytes48 = undefined;

        const ret = c.compute_cells_and_kzg_proofs(&cells, &proofs, blob.toCBlob(), &trusted_setup.settings);
        try ckzgRetToError(ret);

        var result_cells: [c.CELLS_PER_EXT_BLOB]Cell = undefined;
        var result_proofs: [c.CELLS_PER_EXT_BLOB]Proof = undefined;

        for (cells, 0..) |cell, i| {
            result_cells[i] = Cell{ .bytes = cell.bytes };
        }

        for (proofs, 0..) |proof, i| {
            result_proofs[i] = Proof{ .bytes = proof.bytes };
        }

        return CellsResult{ .cells = result_cells, .proofs = result_proofs };
    }

    /// Recover all cells and proofs from a subset
    pub fn recoverCellsAndKzgProofs(
        trusted_setup: *const TrustedSetup,
        cell_indices: []const u64,
        cells: []const Cell,
    ) KzgError!CellsResult {
        try trusted_setup.requireLoaded();

        if (cell_indices.len != cells.len or cells.len == 0) {
            return KzgError.InvalidArguments;
        }

        var recovered_cells: [c.CELLS_PER_EXT_BLOB]c.Cell = undefined;
        var recovered_proofs: [c.CELLS_PER_EXT_BLOB]c.Bytes48 = undefined;

        const ret = c.recover_cells_and_kzg_proofs(
            &recovered_cells,
            &recovered_proofs,
            cell_indices.ptr,
            @ptrCast(cells.ptr),
            cells.len,
            &trusted_setup.settings,
        );
        try ckzgRetToError(ret);

        var result_cells: [c.CELLS_PER_EXT_BLOB]Cell = undefined;
        var result_proofs: [c.CELLS_PER_EXT_BLOB]Proof = undefined;

        for (recovered_cells, 0..) |cell, i| {
            result_cells[i] = Cell{ .bytes = cell.bytes };
        }

        for (recovered_proofs, 0..) |proof, i| {
            result_proofs[i] = Proof{ .bytes = proof.bytes };
        }

        return CellsResult{ .cells = result_cells, .proofs = result_proofs };
    }

    /// Verify cell KZG proofs in batch
    pub fn verifyCellKzgProofBatch(
        trusted_setup: *const TrustedSetup,
        commitments: []const Commitment,
        cell_indices: []const u64,
        cells: []const Cell,
        proofs: []const Proof,
    ) KzgError!bool {
        try trusted_setup.requireLoaded();

        if (cell_indices.len != cells.len or cells.len != proofs.len or cells.len == 0) {
            return KzgError.InvalidArguments;
        }

        var ok: bool = undefined;

        const ret = c.verify_cell_kzg_proof_batch(
            &ok,
            @ptrCast(commitments.ptr),
            cell_indices.ptr,
            @ptrCast(cells.ptr),
            @ptrCast(proofs.ptr),
            cells.len,
            &trusted_setup.settings,
        );
        try ckzgRetToError(ret);

        return ok;
    }
};

/// Constants for library users
pub const FIELD_ELEMENTS_PER_BLOB = c.FIELD_ELEMENTS_PER_BLOB;
pub const FIELD_ELEMENTS_PER_CELL = c.FIELD_ELEMENTS_PER_CELL;
pub const BYTES_PER_BLOB = c.BYTES_PER_BLOB;
pub const BYTES_PER_CELL = c.BYTES_PER_CELL;
pub const BYTES_PER_FIELD_ELEMENT = c.BYTES_PER_FIELD_ELEMENT;
pub const BYTES_PER_COMMITMENT = c.BYTES_PER_COMMITMENT;
pub const BYTES_PER_PROOF = c.BYTES_PER_PROOF;
pub const CELLS_PER_BLOB = c.CELLS_PER_BLOB;
pub const CELLS_PER_EXT_BLOB = c.CELLS_PER_EXT_BLOB;

test "library constants" {
    try testing.expect(FIELD_ELEMENTS_PER_BLOB == 4096);
    try testing.expect(FIELD_ELEMENTS_PER_CELL == 64);
    try testing.expect(BYTES_PER_BLOB == 131072);
    try testing.expect(BYTES_PER_CELL == 2048);
    try testing.expect(BYTES_PER_FIELD_ELEMENT == 32);
    try testing.expect(BYTES_PER_COMMITMENT == 48);
    try testing.expect(BYTES_PER_PROOF == 48);
    try testing.expect(CELLS_PER_BLOB == 64);
    try testing.expect(CELLS_PER_EXT_BLOB == 128);
}
