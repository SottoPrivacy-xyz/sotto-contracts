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
- **Compliance.** Deposits are screened against a denylist and an on-chain copy of the OFAC sanctions list. Withdrawals are never blocked by screening. The screening contracts are admin tools and are not part of this repository (see [Live contracts](#live-contracts-elysium-chain-id-99901)).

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
test/           Foundry tests (see "Running the tests"), fixtures with real proofs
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
| `SottoRegistry.sol` | Username → shielded address (note key and encryption key). No admin. |
| `SottoRegistryV2.sol` | Post-quantum extension of the registry: the hash of a name's ML-KEM-768 key, settable only by the name's controller in `SottoRegistry`. No admin. |
| `AnyTokenVerifier.sol` | Token check the vault consults for tokens that are not listed one by one: any ERC-20 with code, a non-zero supply and 18 decimals. No admin. |
| `interfaces/*` | `ISottoHub` (read-only configuration getters of the protocol hub; the hub's source is not in this repository), `ISottoAdapter`, `ISottoVault`, `IVerifierVault`, external interfaces. |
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
| AnyTokenVerifier | [`0xC388279c7698b92E1cdEc25d9D9a6A23D210F17F`](https://elysium.kinetiq.xyz/address/0xC388279c7698b92E1cdEc25d9D9a6A23D210F17F) |
| SottoRegistry | [`0xeB75b348fb9576AEF25f9e05A955494Dd8142063`](https://elysium.kinetiq.xyz/address/0xeB75b348fb9576AEF25f9e05A955494Dd8142063) |
| SottoRegistryV2 | [`0x70665Fb06E2c38aF8F137C0e5E18516a26B67C7C`](https://elysium.kinetiq.xyz/address/0x70665Fb06E2c38aF8F137C0e5E18516a26B67C7C) |
| SottoV3Quoter | [`0xf17149318E6e1A99A7b4e6aaea1836f4155c03b4`](https://elysium.kinetiq.xyz/address/0xf17149318E6e1A99A7b4e6aaea1836f4155c03b4) |

The vault was deployed with a tree depth of 32 and a root history of 4,096 roots. Both verifiers are immutable in the vault; no function can set any other verifier.

Every contract above, and every library they link (Poseidon2, VaultExitsLib and the verifiers' RelationsLib and ZKTranscriptLib), is verified on the Elysium explorer from this repository's source. The list with addresses is in [`deployments/99901.json`](deployments/99901.json).

The deposit screening contracts, ComplianceGuard ([`0x0b367183e29073e1b2188E05E3E442E04Ca4e19b`](https://elysium.kinetiq.xyz/address/0x0b367183e29073e1b2188E05E3E442E04Ca4e19b)) and SanctionsList ([`0x839F2aDCba857c0f933fA2bd618Deb3676fFcFEf`](https://elysium.kinetiq.xyz/address/0x839F2aDCba857c0f933fA2bd618Deb3676fFcFEf)), are admin screening tools and are not included in this repository; their verified source is on the explorer (https://elysium.kinetiq.xyz). They can only refuse new deposits, never withdrawals. The protocol hub (configuration and fees, read by the vault through `ISottoHub`) is not included either.

## Building and checking the deployment

The contracts target Solidity 0.8.28 (EVM `cancun`, optimizer 200 runs; the two verifiers 10,000 runs) and import OpenZeppelin Contracts 5.4.0, `poseidon-solidity` 0.0.5 and `poseidon2-evm` 2.0.0. The circuits compile with Noir 1.0.0 (`nargo compile` in `circuits/vault`) and are proved with Barretenberg / bb.js 6.0.0.

Requirements: [Foundry](https://getfoundry.sh) and Node.js 20 or later.

```sh
npm ci                          # the Solidity dependencies, at the versions above (and forge-std for the tests)
forge build                     # settings in foundry.toml are the ones the deployment was built with
npm run check-deployed          # compares the build with the code on Elysium
```

`check-deployed` reads every contract in `deployments/99901.json`, fetches its code from Elysium (`eth_getCode`) and compares it with the build, byte by byte. It masks three things the source does not decide: constructor arguments written into the code (immutables), linked library addresses (each of those is checked the same way against its own library), and the CBOR metadata hash at the end of the code. The metadata hash covers comments and file paths: the deployment was built from the development repository, so it differs, and the explorer shows these contracts as partially verified for the same reason. Every opcode must match. The same check runs in CI on every push.

`node scripts/verify-explorer.mjs` publishes the sources on the explorer; it was used for the verification above.

## Running the tests

```sh
npm ci                          # also installs forge-std 1.9.7 (pinned in package-lock.json)
forge test                      # or: npm test
```

The tests run offline against the contracts in `contracts/`, compiled with the deployment settings:

- `SottoVault.t.sol`, `TicketSwapAdapter.t.sol`: the vault with both real UltraHonk verifiers and real proofs from `test/fixtures/` (deposits, hidden-asset transfers, withdrawals, swaps, trade tickets, session funding, tampered proofs and inputs, gas).
- `VaultVerifierDiff.t.sol`: the optimized and the stock verifier accept and reject exactly the same proofs.
- `Poseidon2Diff.t.sol`, `VaultMerkleTree.t.sol`: the on-chain Poseidon2 against 30,000 vectors from the circuit's Noir code and against the plain-Solidity poseidon2-evm; the tree's batched insert against pair-by-pair inserts.
- `TwoLegSwap.t.sol`, `TokenProbe.t.sol`, `PqNoteGas.t.sol`: two-leg swap routes, the token probe, the gas of post-quantum note sizes.
- `bridge/`: the Elysium bridge (one-time forwarders, refunds into notes, returns, the perps funding round trip) and the salt / EIP-712 vectors the wallet uses.
- `regression/`: regression tests from the first security review.

The vault, its adapters and the bridge read their configuration from the protocol hub, which is not in this repository. The tests use `test/mocks/TestHub.sol`, a test-only stand-in that answers those read-only getters (`ISottoHub`); the shared setup is in `test/utils/SottoTestBase.sol`.

The fork tests in `test/fork/` (quoters and two-hop routes against live Elysium pools) are skipped unless `FORK_RPC` is set:

```sh
FORK_RPC=https://rpc.elysium.kinetiq.xyz forge test --match-path "test/fork/*" -vv
```

## License

The repository is MIT-licensed (see [`LICENSE`](LICENSE)), except where a file's SPDX header says otherwise: the Sotto contracts are MIT; the generated UltraHonk verifiers are Apache-2.0 (Aztec); the vendored Noir Poseidon library in `circuits/lib/poseidon` is Apache-2.0 (see its `LICENSE`).
