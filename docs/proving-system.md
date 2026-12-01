# Proving system

## Circuit

The vault circuit (`circuits/vault`) is a multi-asset JoinSplit built on the Tornado Nova transaction circuit and written in Noir 1.0.0. One transaction spends up to two main notes and one gas note and creates two main outputs and one gas change note. Its rules and its 12 public inputs are listed in [`circuits/README.md`](../circuits/README.md).

Hashes:

- **Poseidon2** (Barretenberg's native permutation, t = 4) for commitments, nullifiers and the Merkle tree. It is about 10x cheaper in UltraHonk than circomlib Poseidon and keeps the circuit at 2^14 rows.
- **circomlib Poseidon** only for the note key, `pubkey = Poseidon(privKey)`, so shielded addresses (`sotto1…`, @username) stay stable.

The contracts compute the same Poseidon2 (`contracts/vault/Poseidon2.sol`, a wrapper around the `poseidon2-evm` Yul implementation, deployed as a linked library), so `shield` can create a note commitment on-chain and the tree in the contract matches the tree in the circuit.

## Proofs

- **UltraHonk** (Barretenberg / bb.js 6.0.0), keccak transcript, zero-knowledge. There is no per-circuit trusted setup; the prover uses the universal BN254 reference string.
- The proof is generated on the user's device. A proof is 8,000 bytes.
- `SottoVault.verifyProof` rebuilds the public inputs from the transaction (root, public amount, public asset, gas fee, gas asset, `extDataHash`, nullifiers, commitments), rejects any input that is not a canonical field element, and calls the verifier. An invalid proof returns false; the transaction reverts.

## Verifiers

Two verifiers of the same verification key are fixed in the vault at deployment (immutable):

- `VaultHonkVerifierOpt`: the generated verifier with its field inversions batched into one modular exponentiation (Montgomery batch inversion). It accepts and rejects exactly the same proofs and costs less gas. It is the active verifier.
- `VaultHonkVerifier`: the verifier exactly as bb generates it, kept as a fallback.

The admin can switch to the stock verifier at once (the conservative direction). Switching back to the optimized one must be announced and takes effect only 7 days later (`VERIFIER_SWITCH_DELAY`), so anyone can see it coming. No function can set any other verifier.

## Binding the transaction to the proof

`extDataHash = keccak256(abi.encode(ExtData)) % p` is a public input. `ExtData` carries the recipient, the external amount and token, the relayer and both fees, the encrypted outputs and the adapter instructions. Because the proof commits to this hash, a relayer can only submit the transaction exactly as the user built it.

## Merkle tree and roots

- Depth 32 (2^32 leaves). Filling the tree would take about 2^31 shields.
- Each transaction appends its three outputs plus one unspendable padding leaf in one update, so it creates one new root.
- The vault remembers the last 4,096 roots; a proof against any of them is accepted (O(1) lookup). Proofs made in advance, such as trade tickets, stay valid while others transact.

## Batch lane

`circuits/aggregate` verifies N vault proofs recursively in one proof, and `SottoVault.transactBatch` executes the N transactions after one verification. Each transaction in the batch gets the same checks as a single one; one that fails is skipped without blocking the others. The batch lane is disabled in the current deployment.
