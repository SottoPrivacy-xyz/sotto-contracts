# Sotto: privacy layer contracts and circuits

**Sotto is the quantum-resistant privacy layer of Elysium.** Your balance sits in one shielded pool with every other token, and what you do inside it is proven, not shown. It covers private balances, transfers and swaps, plus private perps on Hyperliquid. *Trade sotto voce.*

This repository publishes the on-chain side of Sotto's privacy layer: the shielded vault, its Merkle tree, the zero-knowledge circuit and its verifiers, the adapters that let shielded funds act on-chain, and the bridge to Hyperliquid.

Site: https://sottoprivacy.xyz · X: https://x.com/Sotto_Privacy · Contact: support@sottoprivacy.xyz

## Architecture

- **Quantum resistance.** Spend keys are hash-based (`pubkey = Poseidon(privKey)`, no curve signature), and commitments, nullifiers and the tree are Poseidon2. The encrypted note published with each commitment is opaque bytes to the vault; since 2026-12-03 clients write 1,224-byte post-quantum outputs (hybrid X25519 + ML-KEM-768 to others, a 256-bit seed key for your own), with no contract change. The UltraHonk proofs on BN254 are not quantum-resistant yet. Evidence and an on-chain verifier: https://github.com/SottoPrivacy-xyz/sotto-tests/blob/main/results/quantum-notes.md
- **One shielded pool for every token.** `SottoVault` holds all deposited tokens. Value inside it exists only as *notes*: `commitment = Poseidon2(amount, pubkey, Poseidon2(blinding, asset))`. The token is part of the hidden note, so every user hides among every other user, whatever they hold.
- **Notes and nullifiers.** Spending a note publishes its *nullifier*, a hash only the note's owner can compute. The vault stores spent nullifiers, so a note cannot be spent twice, and nobody can tell which note a nullifier belongs to.
- **Poseidon2 Merkle tree, depth 32, with root history.** Every new commitment is a leaf of one append-only tree (2^32 leaves). A proof may be built against any of the last 4,096 roots, so proofs prepared in advance stay valid while others transact.
- **UltraHonk proofs.** Every spend is a JoinSplit proof (2 main inputs and outputs, plus 1 gas note) written in Noir and proved with Barretenberg's UltraHonk: no per-circuit trusted setup. The proof is generated on the user's device; the vault checks it with an on-chain verifier.
- **Relayer submission.** Users do not send their own spend transactions. A relayer submits them and is paid from a separate *gas note*, so the user's wallet never appears and the token being moved stays hidden.
- **Adapters.** A proof can hand value to an adapter contract inside the same transaction: swaps and pre-proved "trade tickets" shield their output straight back into the vault under a fresh note key; session funding turns WHYPE into native HYPE for a fresh session address. The adapter's instructions are bound by the proof, so a relayer cannot change them.
- **Bridge to Hyperliquid via one-time forwarders.** `ElysiumBridge` funds a fresh account on the other side through Relay. Each transfer gets its own CREATE2 address whose salt is the hash of the transfer's parameters; what the parameters do not allow, nobody can do.
- **Compliance.** Deposits are screened against a denylist and an on-chain copy of the OFAC sanctions list. Withdrawals are never blocked by screening.

```mermaid
flowchart LR
    U[User wallet] -- "1. deposit (public)<br/>shield / transact" --> V[(SottoVault<br/>shielded pool)]
    V -- "note commitment" --> T[Poseidon2 Merkle tree<br/>depth 32]
    U -. "proof made on device" .-> R[Relayer]
    R -- "2. private transfer<br/>proof + nullifiers" --> V
    R -- "3. swap: proof names the adapter" --> V
    V -- "unshield to adapter" --> A[VaultSwapAdapter]
    A -- "swap on whitelisted DEX" --> D[DEX / launchpad]
    D -- "output token" --> A
    A -- "shield output under a fresh note key" --> V
    R -- "4. withdraw: proof + recipient" --> V
    V -- "tokens (public)" --> W[Any address]
    V -- "every proof is checked by" --> P[UltraHonk verifier]
```

## Repository layout

```
contracts/
  vault/        SottoVault, its Merkle tree, Poseidon2, large-exit delay, the adapters
  verifiers/    UltraHonk verifiers of the vault circuit (generated)
  bridge/       one-time forwarder bridge to Hyperliquid through Relay
  interfaces/   interfaces the contracts use
  periphery/    quoters and the token probe (read-only helpers)
circuits/
  vault/        the JoinSplit circuit (Noir)
  aggregate/    the batch circuit: one proof for several vault proofs
  lib/poseidon/ vendored Noir Poseidon / Poseidon2 library
docs/
  privacy-model.md    what is hidden and what is public
  proving-system.md   circuit, proof system, verifiers
  adapters.md         how adapters and the bridge interact with the vault
```

## Contracts

| Contract | Purpose |
|---|---|
| `vault/SottoVault.sol` | The multi-asset shielded pool: deposits, private transfers, withdrawals and adapter calls, each checked by a ZK proof. |
| `vault/VaultMerkleTree.sol` | Append-only Poseidon2 Merkle tree (depth 32) with an O(1) lookup over a long root history. |
| `vault/Poseidon2.sol` | Poseidon2 hash over BN254, the same sponge the circuit uses (linked library). |
| `vault/VaultExits.sol`, `vault/VaultExitsLib.sol` | Large-exit delay: normal withdrawals are paid at once; very large ones wait a fixed delay and can be held once by a guardian. |
| `vault/VaultSwapAdapter.sol` | Private swaps: unshield, swap on a whitelisted router, shield the output back under a one-time note key, all in one transaction. |
| `vault/TicketSwapAdapter.sol` | Pre-proved "trade tickets": the proof is made in advance; at click time a one-time key signs what to buy. |
| `vault/SwapLeg2.sol` | Second leg of two-leg swap routes (e.g. WHYPE → KNTQ → launch token). |
| `vault/SessionFundingAdapter.sol` | Withdraws WHYPE as native HYPE to a fresh session address, so it can pay gas without a public top-up. |
| `vault/VaultPerpEscrow.sol` | Solver-model escrow for funding Hyperliquid accounts from the vault (not part of the current deployment). |
| `verifiers/VaultHonkVerifierOpt.sol` | UltraHonk verifier of the vault circuit with batched inversions (active). |
| `verifiers/VaultHonkVerifier.sol` | The same verifier as generated by bb (fallback; same verification key). |
| `bridge/BridgeBase.sol` | One-time CREATE2 forwarder addresses for cross-chain transfers through Relay (forward, refund, complete, rescue). |
| `bridge/ElysiumBridge.sol` | The vault side of the bridge: funds Out forwarders from shielded notes and shields arrivals into notes. |
| `bridge/OneTimeForwarder.sol` | The code behind each one-time address; only the bridge can make it act. |
| `bridge/RelayWithdrawal.sol` | Strict parser for Relay's stuck-deposit withdrawal message (ERC-1271 approvals). |
| `bridge/BridgeConstants.sol`, `ProductNames.sol` | Domain-separation strings (EIP-712 names, CREATE2 salt tags). |
| `MerkleTreeWithHistory.sol` | Tornado Nova–derived Merkle tree with root history (circomlib Poseidon); the base the vault tree follows. |
| `SottoRegistry.sol` | Username → shielded address (note key and encryption key). |
| `ComplianceGuard.sol` | Deposit screening: denylist, sanctions oracle, optional allowlist. Never blocks withdrawals. |
| `SanctionsList.sol` | On-chain copy of OFAC-sanctioned crypto addresses (Chainalysis-compatible interface). |
| `HubAdmin.sol` | Admin access for the compliance contracts, read from the protocol hub. |
| `interfaces/*` | `ISottoHub` (read-only configuration getters), `ISottoAdapter`, `ISottoVault`, `IVerifierVault`, external interfaces. |
| `periphery/SottoV3Quoter.sol` | Exact-input quotes for Uniswap v3–style pools (eth_call only). |
| `periphery/MontraRouteQuoter.sol` | Two-hop route quotes for Montra launches (run with eth_call, never deployed). |
| `periphery/TokenProbe.sol` | Simulated buy / transfer / sell to detect taxed or honeypot tokens (run with eth_call, never deployed). |

## Live contracts (Elysium, chain id 99901)

| Contract | Address |
|---|---|
| SottoVault | [`0x1529da6884eF79aA8C585D91170c289931371aFc`](https://elysium.kinetiq.xyz/address/0x1529da6884eF79aA8C585D91170c289931371aFc) |
| VaultHonkVerifierOpt (active verifier) | [`0xb76e951bce8a238CC8aCc4AAda834c42cd9caC10`](https://elysium.kinetiq.xyz/address/0xb76e951bce8a238CC8aCc4AAda834c42cd9caC10) |
| VaultHonkVerifier (fallback verifier) | [`0x4c8f3A59F3a39Eb0e7a56374275d8F24DCDBDf25`](https://elysium.kinetiq.xyz/address/0x4c8f3A59F3a39Eb0e7a56374275d8F24DCDBDf25) |
| VaultSwapAdapter | [`0x1F7BA985Ea8Cc75c99Ea44b39c96e40216B705f3`](https://elysium.kinetiq.xyz/address/0x1F7BA985Ea8Cc75c99Ea44b39c96e40216B705f3) |
| TicketSwapAdapter | [`0x3dF230EF0F7A5E15EBd84d20743912bac79bf834`](https://elysium.kinetiq.xyz/address/0x3dF230EF0F7A5E15EBd84d20743912bac79bf834) |
| SessionFundingAdapter | [`0xfC5D0c866F90ca185c7ef14a60e1aD409D8fb227`](https://elysium.kinetiq.xyz/address/0xfC5D0c866F90ca185c7ef14a60e1aD409D8fb227) |
| ElysiumBridge | [`0x561D7c06069cc069cfd10D9C15D014CbCE0396A5`](https://elysium.kinetiq.xyz/address/0x561D7c06069cc069cfd10D9C15D014CbCE0396A5) |

The vault was deployed with a tree depth of 32 and a root history of 4,096 roots. Both verifiers are immutable in the vault; no function can set any other verifier.

## Building

The contracts target Solidity 0.8.28 (EVM `cancun`, optimizer 200 runs; the two verifiers 10,000 runs) and import OpenZeppelin Contracts 5.4.0, `poseidon-solidity` 0.0.5 and `poseidon2-evm` 2.0.0. The circuits compile with Noir 1.0.0 (`nargo compile` in `circuits/vault`) and are proved with Barretenberg / bb.js 6.0.0.

## License

Each source file declares its license in its SPDX header: the Sotto contracts are MIT; the generated UltraHonk verifiers are Apache-2.0 (Aztec); the vendored Noir Poseidon library in `circuits/lib/poseidon` is Apache-2.0 (see its `LICENSE`).
