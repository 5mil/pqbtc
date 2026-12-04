const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;
const gl = @import("goldilocks.zig");
const transcript = @import("transcript.zig");

pub const Fp = gl.Fp;
pub const Fp2 = gl.Fp2;
pub const Transcript = transcript.Transcript;

/// 64-byte (512-bit) digest for ~170-bit post-quantum collision resistance.
pub const Digest = [64]u8;

pub const MAX_FRI_ROUNDS: usize = 24;
pub const NUM_QUERIES: usize = 42; // 42 queries * 3 bits (8x blowup) = 126-bit soundness
pub const TWO_INV: Fp = Fp.fromCanonical(0x7FFF_FFFF_8000_0001); // (p + 1) / 2

pub const FriError = error{
    InvalidRoundCount,
    NonCanonicalFieldElement,
    MalformedProofLength,
    MerkleVerificationFailed,
    FoldingConsistencyFailed,
    RemainderDegreeExceeded,
};

pub const FriParams = struct {
    log_domain_size: u5,
    num_rounds: u5,
    coset_offset: Fp,
    domain_generator: Fp,
};

pub fn hashLeafPair(y0: Fp2, y1: Fp2) Digest {
    var hasher = Shake256.init(.{});
    hasher.update(&[_]u8{0x00});

    var buf: [32]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], y0.c0.val, .little);
    std.mem.writeInt(u64, buf[8..16], y0.c1.val, .little);
    std.mem.writeInt(u64, buf[16..24], y1.c0.val, .little);
    std.mem.writeInt(u64, buf[24..32], y1.c1.val, .little);
    hasher.update(&buf);

    var out: Digest = undefined;
    hasher.squeeze(&out);
    return out;
}

pub fn hashMerkleNode(left: *const Digest, right: *const Digest) Digest {
    var hasher = Shake256.init(.{});
    hasher.update(&[_]u8{0x01});
    hasher.update(left);
    hasher.update(right);

    var out: Digest = undefined;
    hasher.squeeze(&out);
    return out;
}

pub fn verifyMerklePath(
    expected_root: *const Digest,
    leaf_hash: Digest,
    leaf_index: usize,
    path: []const Digest,
) bool {
    var current = leaf_hash;
    var idx = leaf_index;

    for (path) |sibling| {
        if ((idx & 1) == 0) {
            current = hashMerkleNode(&current, &sibling);
        } else {
            current = hashMerkleNode(&sibling, &current);
        }
        idx >>= 1;
    }

    return std.crypto.timing_safe.eql(Digest, current, expected_root.*);
}

pub inline fn foldFp2(
    fx: Fp2,
    f_neg_x: Fp2,
    x_inv: Fp,
    beta: Fp2,
) Fp2 {
    const f_even = fx.add(f_neg_x).scale(TWO_INV);
    const two_x_inv = TWO_INV.mul(x_inv);
    const f_odd = fx.sub(f_neg_x).scale(two_x_inv);
    return f_even.add(beta.mul(f_odd));
}

pub fn evalRemainderPoly(coeffs: []const Fp2, z: Fp) Fp2 {
    var acc = Fp2.ZERO;
    var i: usize = coeffs.len;
    while (i > 0) {
        i -= 1;
        acc = acc.scale(z).add(coeffs[i]);
    }
    return acc;
}

pub const ProofReader = struct {
    bytes: []const u8,
    offset: usize = 0,

    pub fn readDigest(self: *ProofReader) FriError!Digest {
        if (self.offset + 64 > self.bytes.len) return FriError.MalformedProofLength;
        var out: Digest = undefined;
        @memcpy(&out, self.bytes[self.offset .. self.offset + 64]);
        self.offset += 64;
        return out;
    }

    pub fn readDigestSlice(self: *ProofReader, count: usize) FriError![]const Digest {
        const byte_len = count * 64;
        if (self.offset + byte_len > self.bytes.len) return FriError.MalformedProofLength;
        const ptr: [*]const Digest = @ptrCast(@alignCast(self.bytes[self.offset..].ptr));
        self.offset += byte_len;
        return ptr[0..count];
    }

    pub fn readFp2Canonical(self: *ProofReader) FriError!Fp2 {
        if (self.offset + 16 > self.bytes.len) return FriError.MalformedProofLength;
        const raw0 = std.mem.readInt(u64, self.bytes[self.offset..][0..8], .little);
        const raw1 = std.mem.readInt(u64, self.bytes[self.offset + 8 ..][0..8], .little);
        self.offset += 16;

        if (raw0 >= gl.MODULUS or raw1 >= gl.MODULUS) {
            return FriError.NonCanonicalFieldElement;
        }
        return .{
            .c0 = .{ .val = raw0 },
            .c1 = .{ .val = raw1 },
        };
    }
};

pub fn verifyFri(
    params: FriParams,
    channel: *Transcript,
    proof_reader: *ProofReader,
) FriError!void {
    if (params.num_rounds == 0 or params.num_rounds > MAX_FRI_ROUNDS) {
        return FriError.InvalidRoundCount;
    }
    if (params.log_domain_size <= params.num_rounds) {
        return FriError.InvalidRoundCount;
    }

    var layer_roots: [MAX_FRI_ROUNDS]Digest = undefined;
    var betas: [MAX_FRI_ROUNDS]Fp2 = undefined;

    for (0..params.num_rounds) |r| {
        layer_roots[r] = try proof_reader.readDigest();
        channel.absorbBytes(&layer_roots[r]);
        betas[r] = channel.squeezeFp2();
    }

    const remainder_len: usize = @as(usize, 1) << (params.log_domain_size - params.num_rounds);
    var remainder_buf: [64]Fp2 = undefined;
    if (remainder_len > remainder_buf.len) return FriError.RemainderDegreeExceeded;

    for (0..remainder_len) |i| {
        remainder_buf[i] = try proof_reader.readFp2Canonical();
        channel.absorbFp2(remainder_buf[i]);
    }

    const initial_domain_size: usize = @as(usize, 1) << params.log_domain_size;
    const half_domain_mask: usize = (initial_domain_size >> 1) - 1;

    for (0..NUM_QUERIES) |_| {
        const raw_idx = channel.squeezeU64();
        var pair_idx: usize = @intCast(raw_idx & half_domain_mask);

        const omega_pow = params.domain_generator.pow(@intCast(pair_idx));
        var x = params.coset_offset.mul(omega_pow);
        var x_inv = x.inv();

        var expected_folded: ?Fp2 = null;
        var pair_idx_prev_bit: u1 = 0;
        var current_tree_depth: usize = params.log_domain_size - 1;

        for (0..params.num_rounds) |r| {
            const y0 = try proof_reader.readFp2Canonical();
            const y1 = try proof_reader.readFp2Canonical();

            const leaf_hash = hashLeafPair(y0, y1);
            const path = try proof_reader.readDigestSlice(current_tree_depth);
            if (!verifyMerklePath(&layer_roots[r], leaf_hash, pair_idx, path)) {
                return FriError.MerkleVerificationFailed;
            }

            if (expected_folded) |prev_val| {
                const claimed_val = if (pair_idx_prev_bit == 0) y0 else y1;
                if (!prev_val.eql(claimed_val)) {
                    return FriError.FoldingConsistencyFailed;
                }
            }

            expected_folded = foldFp2(y0, y1, x_inv, betas[r]);

            x = x.square();
            x_inv = x_inv.square();
            current_tree_depth -= 1;
            const next_half_size = @as(usize, 1) << @intCast(current_tree_depth);
            pair_idx_prev_bit = @intCast(pair_idx / next_half_size);
            pair_idx %= next_half_size;
        }

        const final_eval = evalRemainderPoly(remainder_buf[0..remainder_len], x);
        if (!expected_folded.?.eql(final_eval)) {
            return FriError.FoldingConsistencyFailed;
        }
    }
}
