# Privacy model

Sotto hides the **link** between what goes into the pool and what comes out, and everything that happens inside it. It does not hide that value entered or left, and it cannot make public venues private. This page says exactly which is which.

## Hidden

- **Transfers inside the pool.** A private transfer reveals no sender, no recipient, no amount and no token. On-chain it is a proof, three nullifiers, three new commitments and three encrypted outputs; its calldata is the same size as a withdrawal's. This was verified on mainnet.
- **Which note is spent.** A nullifier cannot be linked to the commitment it spends. The Merkle proof is checked inside the circuit, so the transaction does not say which leaf it uses.
- **The token of a transfer.** All tokens share one tree, and the asset is a private field of the note. The relayer is paid from a separate gas note (usually WHYPE), so the main token stays hidden.
- **Who submitted it.** A relayer sends the transaction; the user's address does not appear.
- **Who traded.** A swap is executed by the adapter contract, and its output goes back into the pool under a one-time note key. On-chain it reads "the Sotto adapter bought X", not who bought.
- **Whose Hyperliquid account it is.** Each perps session is a new Hyperliquid account funded from the pool through a one-time forwarder, not from the user's wallet.
- **Keys and notes.** Notes and keys never leave the user's device. Proofs are generated on the device; the wallet finds its own notes by scanning the whole pool (encrypted outputs) itself.

## Public

- **Deposits and withdrawals.** Who deposited, which token and how much is public; so is the recipient, token and amount of a withdrawal. Only the link between a deposit and a withdrawal is hidden, and only among other users of the pool. While the pool is small, that set is small.
- **Swap amounts.** Swaps and meme trades are public trades by the adapter: the input and output tokens, the amounts and the route are visible. Who traded is hidden, but exact amounts can link trades: selling exactly what you bought links the two. The wallet rounds amounts to help.
- **Perps activity.** Hyperliquid positions, sizes and profit are public on Hyperliquid. The account is visibly funded from the Sotto pool. Sotto hides whose account it is, not what it does.
- **Session addresses.** A session address funded by `SessionFundingAdapter` is public and visibly funded by Sotto.
- **Fees in the main token.** If a relayer fee is paid from the main notes instead of the gas note, the token of that transaction becomes public (`ExtData.token`).
- **Timing.** Transaction times are public. Acting right after a deposit, or in a recognisable rhythm, narrows the set of candidates.

## What the contracts guarantee

- A note can be spent once (nullifiers), only by the holder of its private key, and only against a root the vault actually produced.
- Value is conserved inside the main asset and the gas asset; amounts are range-checked to 248 bits.
- Every external field of a transaction (recipient, relayer, fees, encrypted outputs, adapter instructions) is bound to the proof through `extDataHash`, so a relayer cannot redirect funds or change an adapter order.
- Normal withdrawals cannot be stopped or redirected by anyone. Screening applies to deposits only.

## What to keep in mind

- Privacy grows with the number of users and deposits of the same token. Waiting between deposit and withdrawal, and using round amounts, both help.
- Withdraw to a fresh address, not to the address you deposited from.
- Sotto's services do not store your IP address or your addresses. That is a policy of the services, not something the contracts can enforce.
