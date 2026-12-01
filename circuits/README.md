# Circuits

Noir 1.0.0 sources of the circuits behind `SottoVault`, proved with Barretenberg's UltraHonk (bb.js 6.0.0).

| Package | What it proves |
|---|---|
| `vault/` | One vault transaction: a multi-asset JoinSplit with 2 main inputs / outputs and 1 gas note. |
| `aggregate/` | One proof that N vault proofs are valid (the batch lane, `SottoVault.transactBatch`). |
| `lib/poseidon/` | Vendored, unmodified `noir-lang/poseidon` v0.4.0 (Apache-2.0): circomlib Poseidon and Poseidon2. |

## The vault circuit

A note is `{ amount, pubkey, blinding, asset }`.

```
pubkey     = Poseidon(privKey)                         (circomlib Poseidon)
commitment = P2(amount, pubkey, P2(blinding, asset))
signature  = P2(privKey, commitment, pathIndex)
nullifier  = P2(commitment, pathIndex, signature)
tree node  = P2(left, right),   zero leaf = keccak256("tornado") % p
```

`P2` is the Poseidon2 sponge (t = 4) of Barretenberg / Noir; the contracts use the same hash (`contracts/vault/Poseidon2.sol`).

The circuit enforces:

- each non-zero input note is in the tree under `root` (depth 32), and its nullifier is computed correctly;
- the three nullifiers are distinct;
- each output commitment is computed correctly and each output amount fits in 248 bits;
- **main group:** `sum(inputs) + public_amount = sum(outputs)`, all in one private `asset`. If value enters or leaves (`public_amount != 0`), that asset must equal the public `public_asset`;
- **gas group:** `gas input = gas_fee + gas change`, in `gas_asset`, with the change range-checked so the fee never exceeds the gas note.

Size: 2^14 rows (about 13,000 gates). The proof uses a keccak transcript and is zero-knowledge.

## Public inputs

12 field elements, in this order. `SottoVault.verifyProof` builds the same array and passes it to the verifier.

| # | Input | Meaning |
|---|---|---|
| 0 | `root` | A recent Merkle root of the vault tree (one of the last 4,096). |
| 1 | `public_amount` | `extAmount - fee`, field-encoded: positive for a deposit, negative (`p - x`) for a withdrawal, 0 for a private transfer. |
| 2 | `public_asset` | The token of `extAmount` / `fee`; `0` for a hidden-asset transfer. |
| 3 | `gas_fee` | Relayer fee paid from the gas note. |
| 4 | `gas_asset` | Token of the gas note (usually WHYPE). |
| 5 | `ext_data_hash` | `keccak256(abi.encode(ExtData)) % p`: binds recipient, relayer, fees, encrypted outputs and adapter instructions to the proof. |
| 6–8 | `input_nullifier[3]` | Nullifiers of the two main inputs and the gas input. |
| 9–11 | `output_commitment[3]` | Commitments of the two main outputs and the gas change. |

The on-chain verifier reports 20 public inputs: these 12 plus the 8 limbs of the pairing-point accumulator that bb appends to every UltraHonk proof.

Zero-amount inputs are dummies: they need no Merkle proof, so a transaction can spend one real note or two.

## The aggregate circuit

`aggregate/` verifies N vault proofs (recursive UltraHonk, `std::verify_proof_with_type`) against the vault circuit's verification key, which is a compile-time constant (`src/vault_vk.nr`). Its public inputs are the N × 12 vault public inputs in batch order; `SottoVault.verifyBatch` rebuilds them. The aggregator only sees public data (proofs and public inputs), never notes or keys. The batch lane is disabled in the current deployment (`batchVerifier` is the zero address).
