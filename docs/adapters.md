# How adapters interact with the vault

An adapter is a contract that receives unshielded funds from the vault **inside the same transaction as the proof** and acts on them. It implements one hook:

```solidity
interface ISottoAdapter {
    function onUnshield(IERC20 token, uint256 amount, bytes calldata data) external;
}
```

## The common flow

1. The user's proof withdraws `amount` of a token with `ExtData.recipient = adapter` and `ExtData.adapterData = instructions`. The instructions are part of `extDataHash`, so they are fixed by the proof.
2. `SottoVault.transact` checks the proof, marks the nullifiers spent and inserts the new commitments (all state first).
3. The vault transfers `amount` to the adapter and calls `onUnshield(token, amount, adapterData)`. Only contracts registered as adapters in the hub get this call; an address without code is always paid as a normal withdrawal.
4. The adapter acts. If its output belongs back in the pool, it calls `vault.shield(...)` once, during that same call: the vault allows exactly one re-entrant `shield`, from the adapter it is currently calling, and computes the new note commitment on-chain, so the note can hold an amount that is only known at execution time (e.g. a swap's output).

Adapters hold no funds between transactions.

## Swaps: `VaultSwapAdapter`

`adapterData` is an order: target router, calldata, output token, minimum output, the one-time note key and blinding for the output, and its encrypted note.

- The target must be whitelisted. Swaps are exact-input: all of `amountIn` must be spent, and the output must reach `minOut`.
- The output is shielded back under the user's one-time note key in the same transaction. On-chain the trade belongs to the adapter.
- Two-leg routes (`SwapLeg2`) swap everything leg 1 delivered on a second whitelisted target, and require the intermediate balance to be back where it was, so nothing stays behind.

## Trade tickets: `TicketSwapAdapter`

Proving takes seconds; a click should not. A ticket is a vault proof made in advance that unshields a standard amount (e.g. 1 WHYPE) to this adapter. Its proof-bound `adapterData` fixes who gets the output (note key and blinding), until when the ticket is valid, optionally which token it may buy, and a one-time **order key**.

At click time the wallet signs the order (target, calldata, output token, minimum output, deadline) with the order key (EIP-712, domain name `sotto ticket`). Any relayer calls `execute(proof, extData, order, signature)`; the adapter checks the signature, runs the vault transaction, swaps, and shields the output under the note key fixed by the proof. A ticket submitted without a signed order reverts, and even with the order key the output can only go back into the vault under that note key.

## Session funding: `SessionFundingAdapter`

A fresh session address that holds only WHYPE cannot pay gas for its first transaction. Withdrawing through this adapter (`adapterData = abi.encode(to)`) unwraps the WHYPE and sends native HYPE to `to`, so the session works at once without a public top-up from the user's wallet. Its output leaves the pool, so it obeys the vault's exit limits.

## Bridge to Hyperliquid: `ElysiumBridge`

Each cross-chain transfer through Relay gets its own **one-time forwarder** address: a CREATE2 address whose salt is the hash of the transfer's parameters (`BridgeBase.Out` / `In`).

- **Out (funding a Hyperliquid account).** The proof unshields `amount + keeperFee + bridge fee` to the bridge with `adapterData = abi.encode(Out)`. The bridge sends `amount + keeperFee` to the Out address. A keeper then calls `forward` with the Relay calldata signed by a one-time key derived from the user's seed (EIP-712, domain `Sotto Bridge`): exactly `amount` goes into an allowlisted Relay contract. If the deadline passes, or Relay refunds, anyone can `refund`: the money is shielded back into the note bound by `sinkHash`.
- **In (money coming back).** Relay pays an In address; anyone can `complete` it before `openUntil`, and the balance is shielded into the bound note.
- **Rescue.** Funds on the wrong chain, in another token, or stuck past a long delay go to the transfer's fallback address, also fixed by its parameters.

What the parameters do not allow, nobody can do: not the keeper, not the admin. `OneTimeForwarder` has no logic of its own; only the bridge that deployed it can make it call anything, and only within those parameters. For Relay's stuck-deposit withdrawal, the forwarder answers ERC-1271 only for a Relay withdrawal message whose owner and recipient are the forwarder itself (`RelayWithdrawal.check`), so the money can only come back to the same forwarder.

## Limits that apply to adapters

- Deposits from outside go through compliance screening, the deposit pause and per-token limits. Adapter outputs shielded back are internal flows and are not screened again.
- Adapters whose output leaves the pool (session funding, the bridge) are flagged as exit adapters: what a proof unshields to them obeys the same exit threshold and window as a withdrawal, and reverts above them instead of being queued.
- A withdrawal to an address that is not an adapter must carry empty `adapterData`.
