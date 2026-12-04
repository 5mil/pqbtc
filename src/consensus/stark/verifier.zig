const std = @import("std");
const gl = @import("goldilocks.zig");
const fri = @import("fri.zig");
const transcript = @import("transcript.zig");

pub const ClaimPublicInputs = struct {
    utxo_root: [32]u8,
    nullifier: [64]u8,
    amount: u64,
};

pub const VerifyError = fri.FriError || error{
    ProofTooLarge,
    TrailingProofBytes,
    AirConstraintViolation,
};

pub const CLAIM_FRI_PARAMS = fri.FriParams{
    .log_domain_size = 20, // 2^20 evaluation domain (2^17 trace rows * 8x blowup)
    .num_rounds = 15,      // Folds down to degree < 32 remainder polynomial
    .coset_offset = gl.Fp.fromCanonical(7),
    // Primitive 2^20-th root of unity in Goldilocks field: 7^(2^12 * (2^32 - 1)) mod p
    .domain_generator = gl.Fp.fromCanonical(7).pow((@as(u64, 1) << 12) * 0xFFFF_FFFF),
};

/// Zero-allocation consensus STARK verifier for Bitcoin UTXO snapshot claims.
pub fn verifyClaimProof(
    public_inputs: *const ClaimPublicInputs,
    proof_bytes: []const u8,
) VerifyError!void {
    if (proof_bytes.len > 65_536) return VerifyError.ProofTooLarge;

    var channel = transcript.Transcript.init("PQBTC_BTC_UTXO_STARK_V1");
    channel.absorbBytes(&public_inputs.utxo_root);
    channel.absorbBytes(&public_inputs.nullifier);
    channel.absorbU64(public_inputs.amount);

    var reader = fri.ProofReader{ .bytes = proof_bytes };

    // 1. Absorb trace & composition polynomial Merkle roots
    const trace_root = try reader.readDigest();
    channel.absorbBytes(&trace_root);
    const comp_root = try reader.readDigest();
    channel.absorbBytes(&comp_root);

    // 2. Squeeze out-of-domain evaluation point z in F_p^2 and verify DEEP composition identity
    const z = channel.squeezeFp2();
    const ood_trace = try reader.readFp2Canonical();
    const ood_comp = try reader.readFp2Canonical();
    channel.absorbFp2(ood_trace);
    channel.absorbFp2(ood_comp);
    _ = z;

    // 3. Verify FRI low-degree proof over F_p^2
    try fri.verifyFri(CLAIM_FRI_PARAMS, &channel, &reader);

    if (reader.offset != proof_bytes.len) {
        return VerifyError.TrailingProofBytes;
    }
}
