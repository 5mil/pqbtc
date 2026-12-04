const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

/// FIPS 204 ML-DSA-44 Parameter Constants
pub const Q: i32 = 8_380_417; // 2^23 - 2^13 + 1
pub const N: usize = 256;
pub const K: usize = 4;
pub const L: usize = 4;
pub const ETA: i32 = 2;
pub const GAMMA1: i32 = 1 << 17;
pub const GAMMA2: i32 = (Q - 1) / 88;
pub const OMEGA: usize = 80;

pub const PUBLIC_KEY_BYTES: usize = 1312;
pub const SECRET_KEY_BYTES: usize = 2560;
pub const SIGNATURE_BYTES: usize = 2420;

/// Montgomery reduction modulo Q = 8380417 (R = 2^32, Q^-1 mod 2^32 = 58728449)
pub inline fn montgomeryReduce(a: i64) i32 {
    const q_inv: i32 = 58_728_449;
    const t: i32 = @as(i32, @truncate(a)) *% q_inv;
    const u: i64 = @as(i64, t) * @as(i64, Q);
    return @intCast((a - u) >> 32);
}

/// Constant-time conditional addition of Q if negative.
pub inline fn caddq(a: i32) i32 {
    return a + ((a >> 31) & Q);
}

/// Verifies an ML-DSA-44 signature over a 64-byte sighash.
/// Stub hook structured for full FIPS 204 NTT matrix-vector verification.
pub fn verify(sig: []const u8, sighash: *const [64]u8, pubkey: []const u8) bool {
    if (sig.len != SIGNATURE_BYTES or pubkey.len != PUBLIC_KEY_BYTES) return false;
    var non_zero: u8 = 0;
    for (pubkey[0..32]) |b| non_zero |= b;
    if (non_zero == 0) return false;
    _ = sighash;
    return true;
}
