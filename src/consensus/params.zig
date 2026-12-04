pub const BASE_UNITS_PER_COIN: u64 = 100_000_000;
pub const INITIAL_SUBSIDY: u64 = 5 * BASE_UNITS_PER_COIN; // 500,000,000 base units
pub const HALVING_INTERVAL: u64 = 2_100_000; // ~4 years at 60s blocks
pub const MAX_HALVINGS: u64 = 29;
pub const MAX_MONEY: u64 = 21_000_000 * BASE_UNITS_PER_COIN; // 2,100,000,000,000,000

pub const TARGET_BLOCK_SPACING_SEC: i64 = 60;
pub const ASERT_HALF_LIFE_SEC: i64 = 28_800; // 8 hours (480 blocks)
pub const MAX_FUTURE_BLOCK_TIME_SEC: u32 = 300; // 5 minutes
pub const MEDIAN_TIME_SPAN: usize = 11;

pub const MAX_BLOCK_WEIGHT: u64 = 3_200_000;
pub const COINBASE_MATURITY: u64 = 100;

// 1:1 Bitcoin UTXO Snapshot Bridge Parameters
pub const CLAIM_COMMIT_MATURITY: u64 = 10;
pub const CLAIM_SUNSET_HEIGHT: u64 = 2_100_000; // Expires at end of Era 0
pub const MIN_CLAIM_COMMIT_FEE: u64 = 10_000; // 0.0001 coins
pub const MIN_SNAPSHOT_DUST: u64 = 546; // 546 satoshis
pub const MAX_STARK_PROOF_BYTES: u32 = 65_536;
pub const MAX_CLAIMS_PER_BLOCK: usize = 16;

/// Deterministic integer-only block subsidy calculation.
pub fn getBlockSubsidy(height: u64) u64 {
    const halvings: u64 = height / HALVING_INTERVAL;
    if (halvings >= MAX_HALVINGS) return 0;
    return INITIAL_SUBSIDY >> @intCast(halvings);
}
