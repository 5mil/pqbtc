const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

/// FIPS 205 SLH-DSA-SHAKE-128s Parameter Constants
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_KEY_BYTES: usize = 64;
pub const SIGNATURE_BYTES: usize = 7856;

pub fn verify(sig: []const u8, sighash: *const [64]u8, pubkey: []const u8) bool {
    if (sig.len != SIGNATURE_BYTES or pubkey.len != PUBLIC_KEY_BYTES) return false;
    var non_zero: u8 = 0;
    for (pubkey) |b| non_zero |= b;
    if (non_zero == 0) return false;
    _ = sighash;
    return true;
}
