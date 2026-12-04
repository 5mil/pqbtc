const std = @import("std");
const pqbtc = @import("pqbtc");

test "1:1 monetary emission schedule and 21M cap" {
    try std.testing.expectEqual(@as(u64, 500_000_000), pqbtc.params.getBlockSubsidy(0));
    try std.testing.expectEqual(@as(u64, 500_000_000), pqbtc.params.getBlockSubsidy(2_099_999));
    try std.testing.expectEqual(@as(u64, 250_000_000), pqbtc.params.getBlockSubsidy(2_100_000));
    try std.testing.expectEqual(@as(u64, 1), pqbtc.params.getBlockSubsidy(58_800_000));
    try std.testing.expectEqual(@as(u64, 0), pqbtc.params.getBlockSubsidy(60_900_000));

    var total: u64 = 0;
    for (0..30) |era| {
        const h = era * pqbtc.params.HALVING_INTERVAL;
        total += pqbtc.params.HALVING_INTERVAL * pqbtc.params.getBlockSubsidy(h);
    }
    try std.testing.expectEqual(@as(u64, 2_099_999_997_900_000), total);
}

test "ASERT difficulty target halving and doubling on 60s schedule" {
    const anchor_target: u256 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000 >> 8;

    // On-schedule block (10 blocks * 60s = 600s) keeps target unchanged
    const same = pqbtc.difficulty.computeNextAsertTarget(0, 1_700_000_000, anchor_target, 10, 1_700_000_600);
    try std.testing.expectEqual(anchor_target, same);

    // 28,800s behind schedule doubles target (halves difficulty)
    const doubled = pqbtc.difficulty.computeNextAsertTarget(0, 1_700_000_000, anchor_target, 10, 1_700_000_600 + 28_800);
    try std.testing.expectEqual(anchor_target * 2, doubled);

    // 28,800s ahead of schedule halves target (doubles difficulty)
    const halved = pqbtc.difficulty.computeNextAsertTarget(0, 1_700_000_000, anchor_target, 10, 1_700_000_600 - 28_800);
    try std.testing.expectEqual(anchor_target / 2, halved);
}

test "Goldilocks F_p and F_p^2 field arithmetic identities" {
    const gl = pqbtc.goldilocks;
    const a = gl.Fp.fromCanonical(gl.MODULUS - 1); // -1 mod p
    const b = gl.Fp.fromCanonical(2);

    try std.testing.expectEqual(@as(u64, 1), a.add(b).val);
    try std.testing.expectEqual(gl.MODULUS - 2, a.mul(b).val);

    // Multiplicative inverse check: x * x^-1 == 1 mod p
    const x = gl.Fp.fromCanonical(0x1234_5678_9ABC_DEF0);
    try std.testing.expectEqual(@as(u64, 1), x.mul(x.inv()).val);

    // Fp2 folding round-trip check on a constant polynomial f(x) = c
    const c = gl.Fp2{ .c0 = gl.Fp.fromCanonical(42), .c1 = gl.Fp.fromCanonical(99) };
    const x_pt = gl.Fp.fromCanonical(7);
    const beta = gl.Fp2{ .c0 = gl.Fp.fromCanonical(13), .c1 = gl.Fp.fromCanonical(5) };
    const folded = pqbtc.fri.foldFp2(c, c, x_pt.inv(), beta);
    try std.testing.expect(folded.eql(c));
}

test "P2MR Merkle leaf and branch authentication" {
    const leaf_script = [_]u8{ 0x51 }; // OP_1
    const sibling = [_]u8{0xAB} ** 32;
    const leaf_hash = pqbtc.vm.computeP2mrLeafHash(pqbtc.vm.P2MR_LEAF_VERSION, &leaf_script);
    const root = pqbtc.vm.hashP2mrBranch(leaf_hash, sibling);

    var control_block: [33]u8 = undefined;
    control_block[0] = pqbtc.vm.P2MR_LEAF_VERSION;
    @memcpy(control_block[1..33], &sibling);

    const witness = [_][]const u8{ &leaf_script, &control_block };
    const dummy_sighash = [_]u8{0} ** 64;
    try pqbtc.vm.executeP2mrWitness(&root, &witness, &dummy_sighash);
}
