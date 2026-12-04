const std = @import("std");
const SipHash = std.crypto.auth.siphash.SipHash64(2, 4);

/// Computes an 8-byte SipHash short transaction ID for low-bandwidth 1-minute block relay.
pub fn computeShortTxId(header_hash: *const [32]u8, nonce: u64, wtxid: *const [32]u8) u64 {
    var key: [16]u8 = undefined;
    @memcpy(key[0..8], header_hash[0..8]);
    std.mem.writeInt(u64, key[8..16], nonce, .little);
    return SipHash.toInt(wtxid, &key);
}
