const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const TX_VERSION: u32 = 2;

pub const TxType = enum(u8) {
    standard = 0x00,
    claim_commit = 0x01,
    claim_prove = 0x02,
};

pub const TxIn = struct {
    prev_txid: [32]u8,
    prev_vout: u32,
    sequence: u32,
    witness_items: []const []const u8,
};

pub const TxOut = struct {
    amount: u64,
    p2mr_root: [32]u8,
};

pub const ClaimCommitData = struct {
    fee_prev_txid: [32]u8,
    fee_prev_vout: u32,
    commit_hash: [64]u8,
    change_amount: u64,
    change_p2mr_root: [32]u8,
    fee_witness: []const []const u8,
};

pub const ClaimProveData = struct {
    commit_hash: [64]u8,
    nullifier: [64]u8,
    mint_amount: u64,
    dest_p2mr_root: [32]u8,
    miner_fee: u64,
    salt: [32]u8,
    stark_proof: []const u8,
};

pub const Transaction = struct {
    version: u32 = TX_VERSION,
    tx_type: TxType,
    inputs: []const TxIn = &.{},
    outputs: []const TxOut = &.{},
    claim_commit: ?ClaimCommitData = null,
    claim_prove: ?ClaimProveData = null,
    locktime: u32 = 0,

    pub fn weight(self: *const Transaction) u64 {
        return switch (self.tx_type) {
            .standard => blk: {
                // Base bytes at 4 WU/byte; PQ witness bytes discounted at 1 WU/byte (0.25x ratio)
                const base_bytes: u64 = 10 + (self.inputs.len * 40) + (self.outputs.len * 42);
                var witness_bytes: u64 = 0;
                for (self.inputs) |in_tx| {
                    for (in_tx.witness_items) |item| {
                        witness_bytes += item.len + 2;
                    }
                }
                break :blk (base_bytes * 4) + witness_bytes;
            },
            .claim_commit => 150 * 4 + 3800,
            .claim_prove => blk: {
                const proof_len: u64 = if (self.claim_prove) |cp| cp.stark_proof.len else 0;
                // STARK proof bytes are unweighted (1.0 WU per byte) to bound verification load
                break :blk (186 * 4) + 36 + proof_len;
            },
        };
    }

    pub fn txid(self: *const Transaction) [32]u8 {
        var hasher = Shake256.init(.{});
        hasher.update("PQBTC_TXID_V2");

        var hdr: [6]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], self.version, .little);
        hdr[4] = @intFromEnum(self.tx_type);
        hdr[5] = 0x00;
        hasher.update(&hdr);

        switch (self.tx_type) {
            .standard => {
                for (self.inputs) |inp| {
                    hasher.update(&inp.prev_txid);
                    var b: [8]u8 = undefined;
                    std.mem.writeInt(u32, b[0..4], inp.prev_vout, .little);
                    std.mem.writeInt(u32, b[4..8], inp.sequence, .little);
                    hasher.update(&b);
                }
                for (self.outputs) |outp| {
                    var b: [8]u8 = undefined;
                    std.mem.writeInt(u64, b[0..8], outp.amount, .little);
                    hasher.update(&b);
                    hasher.update(&outp.p2mr_root);
                }
            },
            .claim_commit => if (self.claim_commit) |cc| {
                hasher.update(&cc.fee_prev_txid);
                var b: [12]u8 = undefined;
                std.mem.writeInt(u32, b[0..4], cc.fee_prev_vout, .little);
                std.mem.writeInt(u64, b[4..12], cc.change_amount, .little);
                hasher.update(&b);
                hasher.update(&cc.commit_hash);
                hasher.update(&cc.change_p2mr_root);
            },
            .claim_prove => if (self.claim_prove) |cp| {
                hasher.update(&cp.commit_hash);
                hasher.update(&cp.nullifier);
                var b: [16]u8 = undefined;
                std.mem.writeInt(u64, b[0..8], cp.mint_amount, .little);
                std.mem.writeInt(u64, b[8..16], cp.miner_fee, .little);
                hasher.update(&b);
                hasher.update(&cp.dest_p2mr_root);
            },
        }

        var lt: [4]u8 = undefined;
        std.mem.writeInt(u32, &lt, self.locktime, .little);
        hasher.update(&lt);

        var out: [32]u8 = undefined;
        hasher.squeeze(&out);
        return out;
    }
};
