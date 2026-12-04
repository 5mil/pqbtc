const std = @import("std");
const pqbtc = @import("pqbtc");

pub fn main(init: std.process.Init) !void {
    const stdout = init.io.getStdOut().writer();
    try stdout.print(
        "pqbtc node v0.1.0 | 1:1 Bitcoin Post-Quantum Protocol\n" ++
            "  Max Supply:      {d} base units (21,000,000 coins)\n" ++
            "  Block Interval:  {d}s | Initial Subsidy: {d} base units (5.0 coins)\n" ++
            "  Halving Period:  {d} blocks | ASERT Half-Life: {d}s\n" ++
            "  PQ Signatures:   ML-DSA-44 ({d}B sig) + SLH-DSA-SHAKE-128s ({d}B sig)\n",
        .{
            pqbtc.params.MAX_MONEY,
            pqbtc.params.TARGET_BLOCK_SPACING_SEC,
            pqbtc.params.INITIAL_SUBSIDY,
            pqbtc.params.HALVING_INTERVAL,
            pqbtc.params.ASERT_HALF_LIFE_SEC,
            pqbtc.mldsa.SIGNATURE_BYTES,
            pqbtc.slhdsa.SIGNATURE_BYTES,
        },
    );
}
