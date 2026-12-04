const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const OutPoint = extern struct {
    txid: [32]u8,
    vout: u32,
};

pub const UtxoEntry = struct {
    amount: u64,
    height: u32,
    is_coinbase: bool,
    p2mr_root: [32]u8,
};

pub fn hashUtxoLeaf(outpoint: OutPoint, entry: UtxoEntry) [32]u8 {
    var hasher = Shake256.init(.{});
    hasher.update("PQBTC_UTXO_LEAF_V1");
    hasher.update(&outpoint.txid);

    var meta: [17]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], outpoint.vout, .little);
    std.mem.writeInt(u64, meta[4..12], entry.amount, .little);
    std.mem.writeInt(u32, meta[12..16], entry.height, .little);
    meta[16] = @intFromBool(entry.is_coinbase);
    hasher.update(&meta);
    hasher.update(&entry.p2mr_root);

    var out: [32]u8 = undefined;
    hasher.squeeze(&out);
    return out;
}

/// Incremental XOR-homomorphic + SHAKE256-256 multiset UTXO state accumulator
/// (O(1) insert/remove with 32-byte light-client commitment root).
pub const UtxoAccumulator = struct {
    state: [32]u8 = @splat(0),

    pub fn insert(self: *UtxoAccumulator, outpoint: OutPoint, entry: UtxoEntry) void {
        const leaf = hashUtxoLeaf(outpoint, entry);
        for (0..32) |i| {
            self.state[i] ^= leaf[i];
        }
    }

    pub fn remove(self: *UtxoAccumulator, outpoint: OutPoint, entry: UtxoEntry) void {
        // Symmetric XOR removal (order-independent multiset commitment)
        self.insert(outpoint, entry);
    }

    pub fn root(self: *const UtxoAccumulator) [32]u8 {
        var hasher = Shake256.init(.{});
        hasher.update("PQBTC_UTXO_ROOT_V1");
        hasher.update(&self.state);
        var out: [32]u8 = undefined;
        hasher.squeeze(&out);
        return out;
    }
};
