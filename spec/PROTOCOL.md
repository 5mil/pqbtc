# PQBTC Protocol Specification v0.1

## 1. Monetary & Consensus Parameters
- **Max Supply:** `21,000,000` coins (`2,100,000,000,000,000` base units; `1 coin = 100,000,000 base units`)
- **Target Block Spacing ($T$):** `60` seconds (1 minute)
- **Initial Subsidy:** `5.00000000` coins (`500,000,000` base units)
- **Halving Interval:** `2,100,000` blocks (~3.995 years; terminates after Era 28 at block `60,900,000`)
- **Difficulty Adjustment:** Per-block fixed-point ASERT (`tau = 28,800` seconds / 8 hours)
- **Max Block Weight:** `3,200,000` weight units (`3.2 MB` max raw serialized size)
- **Timestamp Bounds:** `header.timestamp > MTP_11` and `header.timestamp <= network_adjusted_time + 300`

## 2. 112-Byte Block Header (Little-Endian)
| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `4` | `version` | Block version (`1`) |
| `4` | `32` | `prev_block_hash` | Domain-separated SHA3-256 PoW hash of parent header |
| `36` | `32` | `merkle_root` | SHAKE256-256 Merkle root of transaction `txid`s |
| `68` | `32` | `utxo_root` | Post-block SHAKE256-256 live UTXO accumulator root |
| `100` | `4` | `timestamp` | Unix timestamp (seconds) |
| `104` | `4` | `bits` | Compact 256-bit difficulty target |
| `108` | `4` | `nonce` | 32-bit PoW nonce |

## 3. Pay-to-Merkle-Root (P2MR) Outputs & PQ Signatures
- **ScriptPubKey (34 bytes):** `0x51 0x20 <32-byte SHAKE256-256 Merkle root>`
- **Primary Signature (`OP_CHECKSIG_MLDSA = 0xac`):** FIPS 204 `ML-DSA-44` (`1,312B` pubkey, `2,420B` sig; `10` sigop weight)
- **Fallback Signature (`OP_CHECKSIG_SLH = 0xad`):** FIPS 205 `SLH-DSA-SHAKE-128s` (`32B` pubkey, `7,856B` sig; `40` sigop weight)
- **Witness Discount:** Standard witness bytes count at `0.25 WU/byte`; STARK claim proofs count at `1.0 WU/byte`.

## 4. Trustless 1:1 Bitcoin UTXO Snapshot Bridge
- **Phase 1 (`OP_CLAIM_COMMIT`, `tx_type = 0x01`, `150B` base):** Publishes `commit_hash = SHAKE256-512("PQBTC_CLAIM_COMMIT_V1" || nullifier || dest_p2mr_root || salt)` with `>= 10,000` base-unit fee burn.
- **Maturation Delay:** Minimum `10` blocks between commit and prove.
- **Phase 2 (`OP_CLAIM_PROVE`, `tx_type = 0x02`, `186B` base + `<= 65,536B` STARK witness):** Verifies Goldilocks ($p = 2^{64} - 2^{32} + 1$) / SHAKE256-512 STARK proof (`42` FRI queries over $\mathbb{F}_{p^2}$, `8x` blowup) proving knowledge of legacy `secp256k1` preimage in `GENESIS_BTC_UTXO_ROOT` without revealing public keys.
- **Claim Sunset:** Unclaimed snapshot UTXOs expire permanently at height `2,100,000` (~4 years).
