const std = @import("std");
const pow = @import("../crypto/pow.zig");
const difficulty = @import("difficulty.zig");
const params = @import("params.zig");

pub const HEADER_BYTE_LEN: usize = 112;

pub const HeaderError = error{
    InvalidCompactBits,
    InsufficientProofOfWork,
    TimestampBelowMedian,
    TimestampTooFarInFuture,
};

pub const BlockHeader = struct {
    version: u32,
    prev_block_hash: [32]u8,
    merkle_root: [32]u8,
    utxo_root: [32]u8,
    timestamp: u32,
    bits: u32,
    nonce: u32,

    pub fn serialize(self: *const BlockHeader) [HEADER_BYTE_LEN]u8 {
        var out: [HEADER_BYTE_LEN]u8 = undefined;
        std.mem.writeInt(u32, out[0..4], self.version, .little);
        @memcpy(out[4..36], &self.prev_block_hash);
        @memcpy(out[36..68], &self.merkle_root);
        @memcpy(out[68..100], &self.utxo_root);
        std.mem.writeInt(u32, out[100..104], self.timestamp, .little);
        std.mem.writeInt(u32, out[104..108], self.bits, .little);
        std.mem.writeInt(u32, out[108..112], self.nonce, .little);
        return out;
    }

    pub fn deserialize(buf: *const [HEADER_BYTE_LEN]u8) BlockHeader {
        var hdr: BlockHeader = undefined;
        hdr.version = std.mem.readInt(u32, buf[0..4], .little);
        @memcpy(&hdr.prev_block_hash, buf[4..36]);
        @memcpy(&hdr.merkle_root, buf[36..68]);
        @memcpy(&hdr.utxo_root, buf[68..100]);
        hdr.timestamp = std.mem.readInt(u32, buf[100..104], .little);
        hdr.bits = std.mem.readInt(u32, buf[104..108], .little);
        hdr.nonce = std.mem.readInt(u32, buf[108..112], .little);
        return hdr;
    }

    pub fn powHash(self: *const BlockHeader) [32]u8 {
        const raw = self.serialize();
        return pow.hashHeader(&raw);
    }

    pub fn validateContextFree(self: *const BlockHeader, network_time: u32, median_time_past: u32) HeaderError!void {
        if (self.timestamp <= median_time_past) return HeaderError.TimestampBelowMedian;
        if (self.timestamp > network_time + params.MAX_FUTURE_BLOCK_TIME_SEC) {
            return HeaderError.TimestampTooFarInFuture;
        }
        const target = difficulty.compactToTarget(self.bits) orelse return HeaderError.InvalidCompactBits;
        const hash_bytes = self.powHash();
        const hash_int = std.mem.readInt(u256, &hash_bytes, .little);
        if (hash_int > target) return HeaderError.InsufficientProofOfWork;
    }
};
