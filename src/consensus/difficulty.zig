const std = @import("std");
const params = @import("params.zig");

pub const MAX_TARGET: u256 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000;

/// Fixed-point integer ASERT (aserti3-2d) difficulty target calculation.
/// Zero floating-point operations; bit-exact across all architectures.
pub fn computeNextAsertTarget(
    anchor_height: u64,
    anchor_timestamp: i64,
    anchor_target: u256,
    eval_height: u64,
    eval_timestamp: i64,
) u256 {
    const height_diff: i64 = @as(i64, @intCast(eval_height)) - @as(i64, @intCast(anchor_height));
    const time_diff: i64 = eval_timestamp - anchor_timestamp;
    const drift: i64 = time_diff - (params.TARGET_BLOCK_SPACING_SEC * height_diff);

    // Fixed-point 16.16 exponent: (drift * 65536) / 28800
    const exponent: i64 = @divTrunc(drift * 65536, params.ASERT_HALF_LIFE_SEC);
    const shifts: i64 = exponent >> 16;
    const frac: u16 = @intCast(exponent & 0xFFFF);

    // Cubic polynomial approximation of 2^(frac / 65536) * 65536
    const f: u128 = frac;
    const poly: u128 = (195_766_423_245_049 * f) +
        (971_821_376 * f * f) +
        (5_127 * f * f * f) +
        (@as(u128, 1) << 47);
    const factor: u256 = 65536 + @as(u256, @intCast(poly >> 48));

    var next_target: u256 = anchor_target * factor;
    const total_shift: i64 = shifts - 16;

    if (total_shift < 0) {
        const rshift: u64 = @intCast(-total_shift);
        if (rshift >= 256) return 1;
        next_target >>= @intCast(rshift);
    } else if (total_shift > 0) {
        const lshift: u64 = @intCast(total_shift);
        if (lshift >= 256) return MAX_TARGET;
        const max_before_shift = MAX_TARGET >> @intCast(lshift);
        if (next_target > max_before_shift) return MAX_TARGET;
        next_target <<= @intCast(lshift);
    }

    if (next_target == 0) return 1;
    if (next_target > MAX_TARGET) return MAX_TARGET;
    return next_target;
}

/// Decodes Bitcoin-style 32-bit compact `bits` into a 256-bit unsigned target.
pub fn compactToTarget(bits: u32) ?u256 {
    const size: u32 = bits >> 24;
    const word: u32 = bits & 0x007F_FFFF;
    if ((bits & 0x0080_0000) != 0 and word != 0) return null; // Negative target forbidden
    if (size <= 3) {
        const shift: u5 = @intCast(8 * (3 - size));
        return @as(u256, word >> shift);
    }
    if (size > 32) return null;
    const shift: u8 = @intCast(8 * (size - 3));
    return @as(u256, word) << shift;
}
