const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;
const params = @import("../params.zig");
const header_mod = @import("../header.zig");
const tx_mod = @import("../tx.zig");
const acc = @import("accumulator.zig");
const verifier = @import("../stark/verifier.zig");

pub const ConsensusError = error{
    EmptyBlock,
    BlockWeightExceeded,
    InvalidMerkleRoot,
    InvalidUtxoRoot,
    CoinbaseRewardExceeded,
    ClaimWindowExpired,
    TooManyClaimsInBlock,
    InvalidClaimBounds,
    CommitNotFound,
    CommitAlreadySpent,
    CommitNotMature,
    CommitPreimageMismatch,
    NullifierAlreadySpent,
    DuplicateCommitHash,
    InsufficientCommitFee,
    UtxoNotFound,
} || verifier.VerifyError;

pub const CommitEntry = struct {
    height: u64,
    spent: bool,
};

pub fn computeCommitHash(nullifier: *const [64]u8, dest_p2mr_root: *const [32]u8, salt: *const [32]u8) [64]u8 {
    var hasher = Shake256.init(.{});
    hasher.update("PQBTC_CLAIM_COMMIT_V1");
    hasher.update(nullifier);
    hasher.update(dest_p2mr_root);
    hasher.update(salt);
    var out: [64]u8 = undefined;
    hasher.squeeze(&out);
    return out;
}

pub fn computeTxMerkleRoot(txs: []const tx_mod.Transaction) [32]u8 {
    var hasher = Shake256.init(.{});
    hasher.update("PQBTC_TX_MERKLE_V1");
    for (txs) |*t| {
        const id = t.txid();
        hasher.update(&id);
    }
    var out: [32]u8 = undefined;
    hasher.squeeze(&out);
    return out;
}

/// Deterministic in-memory chain state used for consensus execution and vector testing.
pub const ChainState = struct {
    utxos: std.AutoHashMap(acc.OutPoint, acc.UtxoEntry),
    commits: std.AutoHashMap([64]u8, CommitEntry),
    nullifiers: std.AutoHashMap([64]u8, void),
    accumulator: acc.UtxoAccumulator = .{},
    genesis_btc_utxo_root: [32]u8,

    pub fn init(allocator: std.mem.Allocator, genesis_btc_utxo_root: [32]u8) ChainState {
        return .{
            .utxos = std.AutoHashMap(acc.OutPoint, acc.UtxoEntry).init(allocator),
            .commits = std.AutoHashMap([64]u8, CommitEntry).init(allocator),
            .nullifiers = std.AutoHashMap([64]u8, void).init(allocator),
            .genesis_btc_utxo_root = genesis_btc_utxo_root,
        };
    }

    pub fn deinit(self: *ChainState) void {
        self.utxos.deinit();
        self.commits.deinit();
        self.nullifiers.deinit();
    }

    pub fn applyBlock(
        self: *ChainState,
        hdr: *const header_mod.BlockHeader,
        txs: []const tx_mod.Transaction,
        height: u64,
    ) ConsensusError![32]u8 {
        if (txs.len == 0) return ConsensusError.EmptyBlock;

        const merkle = computeTxMerkleRoot(txs);
        if (!std.crypto.timing_safe.eql([32]u8, merkle, hdr.merkle_root)) {
            return ConsensusError.InvalidMerkleRoot;
        }

        var block_weight: u64 = txs[0].weight();
        var total_fees: u64 = 0;
        var claim_prove_count: usize = 0;

        for (txs[1..]) |*tx| {
            block_weight += tx.weight();
            if (block_weight > params.MAX_BLOCK_WEIGHT) return ConsensusError.BlockWeightExceeded;

            switch (tx.tx_type) {
                .standard => {
                    var in_sum: u64 = 0;
                    for (tx.inputs) |inp| {
                        const op = acc.OutPoint{ .txid = inp.prev_txid, .vout = inp.prev_vout };
                        const prev = self.utxos.fetchRemove(op) orelse return ConsensusError.UtxoNotFound;
                        self.accumulator.remove(op, prev.value);
                        in_sum += prev.value.amount;
                    }
                    const id = tx.txid();
                    var out_sum: u64 = 0;
                    for (tx.outputs, 0..) |outp, idx| {
                        out_sum += outp.amount;
                        const op = acc.OutPoint{ .txid = id, .vout = @intCast(idx) };
                        const entry = acc.UtxoEntry{
                            .amount = outp.amount,
                            .height = @intCast(height),
                            .is_coinbase = false,
                            .p2mr_root = outp.p2mr_root,
                        };
                        self.utxos.put(op, entry) catch unreachable;
                        self.accumulator.insert(op, entry);
                    }
                    total_fees += in_sum - out_sum;
                },
                .claim_commit => {
                    if (height >= params.CLAIM_SUNSET_HEIGHT) return ConsensusError.ClaimWindowExpired;
                    const cc = tx.claim_commit orelse return ConsensusError.InvalidClaimBounds;
                    if (self.commits.contains(cc.commit_hash)) return ConsensusError.DuplicateCommitHash;

                    const fee_op = acc.OutPoint{ .txid = cc.fee_prev_txid, .vout = cc.fee_prev_vout };
                    const prev = self.utxos.fetchRemove(fee_op) orelse return ConsensusError.UtxoNotFound;
                    if (prev.value.amount < cc.change_amount + params.MIN_CLAIM_COMMIT_FEE) {
                        return ConsensusError.InsufficientCommitFee;
                    }
                    self.accumulator.remove(fee_op, prev.value);
                    total_fees += prev.value.amount - cc.change_amount;

                    if (cc.change_amount > 0) {
                        const change_op = acc.OutPoint{ .txid = tx.txid(), .vout = 0 };
                        const change_entry = acc.UtxoEntry{
                            .amount = cc.change_amount,
                            .height = @intCast(height),
                            .is_coinbase = false,
                            .p2mr_root = cc.change_p2mr_root,
                        };
                        self.utxos.put(change_op, change_entry) catch unreachable;
                        self.accumulator.insert(change_op, change_entry);
                    }

                    self.commits.put(cc.commit_hash, .{ .height = height, .spent = false }) catch unreachable;
                },
                .claim_prove => {
                    if (height >= params.CLAIM_SUNSET_HEIGHT) return ConsensusError.ClaimWindowExpired;
                    claim_prove_count += 1;
                    if (claim_prove_count > params.MAX_CLAIMS_PER_BLOCK) return ConsensusError.TooManyClaimsInBlock;

                    const cp = tx.claim_prove orelse return ConsensusError.InvalidClaimBounds;
                    if (cp.mint_amount < params.MIN_SNAPSHOT_DUST or cp.miner_fee >= cp.mint_amount) {
                        return ConsensusError.InvalidClaimBounds;
                    }

                    const commit_ptr = self.commits.getPtr(cp.commit_hash) orelse return ConsensusError.CommitNotFound;
                    if (commit_ptr.spent) return ConsensusError.CommitAlreadySpent;
                    if (height < commit_ptr.height + params.CLAIM_COMMIT_MATURITY) {
                        return ConsensusError.CommitNotMature;
                    }

                    const expected_commit = computeCommitHash(&cp.nullifier, &cp.dest_p2mr_root, &cp.salt);
                    if (!std.crypto.timing_safe.eql([64]u8, expected_commit, cp.commit_hash)) {
                        return ConsensusError.CommitPreimageMismatch;
                    }

                    if (self.nullifiers.contains(cp.nullifier)) return ConsensusError.NullifierAlreadySpent;

                    const pub_in = verifier.ClaimPublicInputs{
                        .utxo_root = self.genesis_btc_utxo_root,
                        .nullifier = cp.nullifier,
                        .amount = cp.mint_amount,
                    };
                    try verifier.verifyClaimProof(&pub_in, cp.stark_proof);

                    commit_ptr.spent = true;
                    self.nullifiers.put(cp.nullifier, {}) catch unreachable;
                    total_fees += cp.miner_fee;

                    const minted_op = acc.OutPoint{ .txid = tx.txid(), .vout = 0 };
                    const minted_entry = acc.UtxoEntry{
                        .amount = cp.mint_amount - cp.miner_fee,
                        .height = @intCast(height),
                        .is_coinbase = false,
                        .p2mr_root = cp.dest_p2mr_root,
                    };
                    self.utxos.put(minted_op, minted_entry) catch unreachable;
                    self.accumulator.insert(minted_op, minted_entry);
                },
            }
        }

        // Validate and apply coinbase transaction
        const max_reward = params.getBlockSubsidy(height) + total_fees;
        var cb_out_sum: u64 = 0;
        const cb_id = txs[0].txid();
        for (txs[0].outputs, 0..) |outp, idx| {
            cb_out_sum += outp.amount;
            const op = acc.OutPoint{ .txid = cb_id, .vout = @intCast(idx) };
            const entry = acc.UtxoEntry{
                .amount = outp.amount,
                .height = @intCast(height),
                .is_coinbase = true,
                .p2mr_root = outp.p2mr_root,
            };
            self.utxos.put(op, entry) catch unreachable;
            self.accumulator.insert(op, entry);
        }
        if (cb_out_sum > max_reward) return ConsensusError.CoinbaseRewardExceeded;

        if (height == params.CLAIM_SUNSET_HEIGHT) {
            self.commits.clearRetainingCapacity();
            self.nullifiers.clearRetainingCapacity();
        }

        const new_root = self.accumulator.root();
        if (!std.crypto.timing_safe.eql([32]u8, new_root, hdr.utxo_root)) {
            return ConsensusError.InvalidUtxoRoot;
        }
        return new_root;
    }
};
