const std = @import("std");
const pqbtc = @import("pqbtc");

pub fn main(init: std.process.Init) !void {
    const stdout = init.io.getStdOut().writer();
    try stdout.print(
        "pqbtc-claim | Offline Bitcoin UTXO Snapshot STARK Prover\n" ++
            "  Commit Maturity: {d} blocks | Claim Sunset: block {d}\n" ++
            "  Field: Goldilocks p = 0x{X} | FRI Queries: {d}\n",
        .{
            pqbtc.params.CLAIM_COMMIT_MATURITY,
            pqbtc.params.CLAIM_SUNSET_HEIGHT,
            pqbtc.goldilocks.MODULUS,
            pqbtc.fri.NUM_QUERIES,
        },
    );
}
