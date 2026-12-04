# pqbtc — Post-Quantum 1:1 Bitcoin Protocol (Zig)

Zero-dependency, single-binary Zig implementation of a 1:1 monetary-parity cryptocurrency with native post-quantum security:

- **Monetary Parity:** 21,000,000 coin hard cap ($2.1 \times 10^{15}$ base units), 1-minute (60s) block interval, 5-coin initial subsidy, 2,100,000-block (~4-year) halving cadence, and fixed-point `u64`/`u256` ASERT difficulty adjustment (`tau = 28,800s`).
- **Post-Quantum Outputs (P2MR):** 34-byte Pay-to-Merkle-Root outputs (`0x51 0x20 <32B root>`) with zero exposed public keys until spend time.
- **Dual PQ Signatures:** Primary **ML-DSA-44** (FIPS 204, 1,312B pubkey / 2,420B sig) and hash-only cold-vault fallback **SLH-DSA-SHAKE-128s** (FIPS 205, 32B pubkey / 7,856B sig).
- **Trustless 1:1 BTC UTXO Bridge:** Two-phase `OP_CLAIM_COMMIT` + `OP_CLAIM_PROVE` verified via a zero-allocation Goldilocks ($p = 2^{64} - 2^{32} + 1$) / SHAKE256-512 STARK verifier, with a 4-year (`2,100,000`-block) claim sunset.
- **112-Byte Block Header:** Includes a 32-byte SHAKE256-256 live UTXO accumulator root for light-client and pruned-node verification.

## Build & Test (Zig 0.17.1+)

```bash
zig build
zig build test
```
