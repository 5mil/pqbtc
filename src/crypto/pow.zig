const std = @import("std");
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;

/// Domain-separated double SHA3-256 Proof-of-Work hash for 112-byte headers.
pub fn hashHeader(header_bytes: *const [112]u8) [32]u8 {
    var inner_hasher = Sha3_256.init(.{});
    inner_hasher.update("PQBTC_POW_V1");
    inner_hasher.update(header_bytes);
    var inner: [32]u8 = undefined;
    inner_hasher.final(&inner);

    var outer_hasher = Sha3_256.init(.{});
    outer_hasher.update(&inner);
    var out: [32]u8 = undefined;
    outer_hasher.final(&out);
    return out;
}
