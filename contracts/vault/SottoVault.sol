// SPDX-License-Identifier: MIT
// One shielded pool for every token. Transaction logic adapted from Tornado Nova TornadoPool.sol
// (MIT, https://github.com/tornadocash/tornado-nova): same JoinSplit proof checks, nullifiers and extDataHash binding.
// Sotto changes vs Nova:
//   * multi-asset notes: commitment = Poseidon2(amount, pubkey, Poseidon2(blinding, asset)), one Merkle tree for all tokens,
//     so every user hides among every other user, whatever they hold
//   * the asset of a private transfer is hidden; it is only revealed when value enters or leaves (deposit,
//     withdrawal, adapter) or when the relayer fee is paid in the same token
//   * a separate gas note pays the relayer (usually in WHYPE), see circuits/vault
//   * proofs are UltraHonk (no per-circuit trusted setup), see docs/proving-system.md; two verifiers of the same key are
//     fixed at deploy (optimized active, stock as emergency fallback), see "Verifiers" below
//   * compliance screening, per-token TVL limits, adapters, proofless `shield` (used by adapters)
//   * fees only on exits: deposits are free; withdrawals pay the hub's unshield fee (capped at 1% here)
//   * large-exit delay with a guardian (VaultExits): normal withdrawals are paid at once and cannot be stopped
//   * tokens admitted by the token verifier (not enabled by the admin) must have finite deposit limits
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Poseidon2} from "./Poseidon2.sol";
import {VaultMerkleTree} from "./VaultMerkleTree.sol";
import {IVerifierVault} from "../interfaces/IVerifier.sol";
import {ISottoAdapter, ISottoVault, ITokenVerifier} from "../interfaces/ISotto.sol";
import {ISottoHub} from "../interfaces/ISottoHub.sol";
import {VaultExits} from "./VaultExits.sol";

contract SottoVault is ISottoVault, VaultMerkleTree, ReentrancyGuard, VaultExits {
    using SafeERC20 for IERC20;

    int256 public constant MAX_EXT_AMOUNT = 2 ** 248;
    uint256 public constant MAX_FEE = 2 ** 248;
    uint256 public constant MAX_UNSHIELD_FEE_BPS = 100; // hard cap enforced by the vault itself: 1%
    uint256 internal constant FEE_QUERY_GAS = 300_000;

    /// @notice the two UltraHonk verifiers of the vault circuit, fixed forever at deploy (same verification key,
    ///         checked by a differential test): the batch-inversion optimized one and the stock bb-generated one.
    ///         No function can set any other verifier.
    IVerifierVault public immutable optimizedVerifier;
    IVerifierVault public immutable stockVerifier;
    /// @notice delay before a switch back to the optimized verifier takes effect (the switch to stock is instant)
    uint256 public constant VERIFIER_SWITCH_DELAY = 7 days;
    ISottoHub public immutable hub;
    /// @notice Economy lane: verifier of the aggregation circuit (circuits/aggregate), one proof for up
    ///         to BATCH_SIZE vault transactions. address(0) = Economy lane off.
    IVerifierVault public immutable batchVerifier;
    uint256 public immutable BATCH_SIZE;

    mapping(bytes32 => bool) public nullifierHashes;
    /// @notice tokens the admin enabled (WHYPE, USDC, ...)
    mapping(address => bool) public tokenEnabled;
    /// @notice tokens the admin blocked for new deposits (withdrawals always stay open)
    mapping(address => bool) public tokenBlocked;
    /// @notice decides which other tokens may enter without the admin (e.g. genuine Montra launches)
    ITokenVerifier public tokenVerifier;
    /// @notice smallest public deposit per token (0 = any amount): an extra cost on filling the tree with dust
    ///         (security review MEDIUM-3). Applies to deposits from outside, not to adapter outputs (swaps).
    mapping(address => uint256) public minShield;
    /// @dev the adapter currently executing inside transact (may shield its output back once)
    address private _activeAdapter;
    /// @notice the optimized verifier is active from this time on, the stock one before it. 0 (deploy) = optimized;
    ///         type(uint64).max = stock; anything else = stock until then (a switch back announced by the admin).
    uint64 public optimizedVerifierFrom;

    struct ExtData {
        address recipient; // withdrawal recipient (or an adapter)
        int256 extAmount; // >0 deposit, <0 withdrawal, 0 private transfer
        address token; // asset of extAmount and fee; address(0) for a hidden-asset transfer
        address relayer;
        uint256 fee; // relayer fee paid in `token` from the main notes (reveals the token)
        address gasToken; // asset of the gas note
        uint256 gasFee; // relayer fee paid from the gas note (keeps the main asset hidden)
        bytes encryptedOutput1;
        bytes encryptedOutput2;
        bytes encryptedGasOutput;
        bytes adapterData; // instructions for the adapter, bound by the proof
    }

    struct Proof {
        bytes proof; // UltraHonk proof (keccak transcript, zero knowledge), 8,000 bytes
        bytes32 root;
        bytes32[3] inputNullifiers; // main, main, gas
        bytes32[3] outputCommitments; // main, main, gas change
        uint256 publicAmount;
        bytes32 extDataHash;
    }

    event NewCommitment(bytes32 commitment, uint256 index, bytes encryptedOutput);
    event NewNullifier(bytes32 nullifier);
    event Shielded(address indexed token, address indexed from, uint256 amount, uint256 protocolFee);
    event Unshielded(address indexed token, address indexed to, uint256 amount, uint256 protocolFee, bool viaAdapter);
    event TokenSet(address indexed token, bool enabled, bool blocked);
    event TokenVerifierSet(address verifier);
    event MinShieldSet(address indexed token, uint256 amount);
    /// @notice an Economy-lane transaction that failed its own checks or calls and was skipped (state untouched)
    event BatchItemSkipped(uint256 indexed index, bytes reason);
    /// @notice the admin switched to the stock verifier (instant; any announced switch back is cancelled)
    event VerifierSwitched(address indexed verifier);
    /// @notice the admin announced the switch back to the optimized verifier; it takes effect at `effectiveAt`
    event VerifierSwitchAnnounced(address indexed verifier, uint64 effectiveAt);
    /// @notice the admin cancelled the announced switch back to the optimized verifier (the stock one stays)
    event VerifierSwitchCancelled(address indexed verifier);

    /// @notice one transaction of a batch: the public values of its vault proof (the proof itself is aggregated)
    struct BatchItem {
        bytes32 root;
        bytes32[3] inputNullifiers;
        bytes32[3] outputCommitments;
        uint256 publicAmount;
        bytes32 extDataHash;
    }

    /// @param _optimizedVerifier VaultHonkVerifierOpt (active from deploy)
    /// @param _stockVerifier VaultHonkVerifier as generated by bb (the admin's instant fallback)
    /// @param _rootHistorySize how many recent roots a proof may be built against (the deployment uses 4096)
    /// @param _batchVerifier aggregation-circuit verifier for transactBatch (address(0): Economy lane disabled)
    /// @param _batchSize the N the aggregation circuit was built for
    constructor(
        IVerifierVault _optimizedVerifier,
        IVerifierVault _stockVerifier,
        uint32 _levels,
        uint32 _rootHistorySize,
        ISottoHub _hub,
        IVerifierVault _batchVerifier,
        uint256 _batchSize
    ) VaultMerkleTree(_levels, _rootHistorySize) {
        require(address(_batchVerifier) == address(0) || _batchSize > 0, "bad batch size");
        require(
            address(_optimizedVerifier).code.length > 0 && address(_stockVerifier).code.length > 0
                && _optimizedVerifier != _stockVerifier,
            "bad verifiers"
        );
        optimizedVerifier = _optimizedVerifier;
        stockVerifier = _stockVerifier;
        hub = _hub;
        batchVerifier = _batchVerifier;
        BATCH_SIZE = _batchSize;
    }

    modifier onlyAdmin() {
        _onlyAdmin();
        _;
    }

    function _exitAdmin() internal view override returns (address) {
        return hub.owner();
    }

    function _exitLimitsFresh(address token) internal view override returns (bool) {
        if (nextIndex == 0) return true; // nothing was ever deposited
        if (token == address(0)) return false;
        try IERC20(token).balanceOf(address(this)) returns (uint256 b) {
            return b == 0;
        } catch {
            return false;
        }
    }

    // ------------------------------------------------------------------ entry points

    /// @notice Deposit, private transfer, withdrawal and adapter actions (multi-asset JoinSplit + UltraHonk proof)
    function transact(Proof calldata _args, ExtData calldata _extData) external nonReentrant {
        if (_extData.extAmount > 0) {
            _pullDeposit(IERC20(_extData.token), msg.sender, uint256(_extData.extAmount), true);
        }
        _transact(_args, _extData);
    }

    /// @notice Economy lane: up to BATCH_SIZE private transfers / withdrawals / adapter calls under ONE aggregated
    ///         proof (relayer-side aggregator, circuits/aggregate).
    /// Rules:
    ///   * the aggregate proof covers BATCH_SIZE slots; slots past items.length repeat item 0 (the aggregator pads
    ///     with item 0's proof); only items.length transactions execute
    ///   * every transaction gets the same checks as transact (known root, unspent nullifiers, extDataHash, public
    ///     amount, fees), in order; deposits are not allowed (they need the depositor as msg.sender)
    ///   * a transaction that fails any check or call is SKIPPED (its state changes are rolled back, BatchItemSkipped
    ///     is emitted) and the rest of the batch goes on: one bad transaction cannot block the others
    ///   * the outputs of every executed transaction enter the tree together at the end (one tree update and one new
    ///     root for the whole batch); a note created in a batch is spendable from the next root on
    function transactBatch(bytes calldata aggregateProof, BatchItem[] calldata items, ExtData[] calldata exts)
        external
        nonReentrant
    {
        require(address(batchVerifier) != address(0), "economy lane off");
        uint256 k = items.length;
        require(k > 0 && k <= BATCH_SIZE && exts.length == k, "bad batch");
        require(verifyBatch(aggregateProof, items, exts), "Invalid batch proof");

        bool[] memory done = new bool[](k);
        uint256 executed;
        for (uint256 i = 0; i < k; i++) {
            try this.batchItem(items[i], exts[i]) {
                done[i] = true;
                executed++;
            } catch (bytes memory reason) {
                emit BatchItemSkipped(i, reason);
            }
        }
        if (executed == 0) return;

        bytes32[] memory leaves = new bytes32[](4 * executed);
        uint256 n;
        for (uint256 i = 0; i < k; i++) {
            if (!done[i]) continue;
            leaves[n++] = items[i].outputCommitments[0];
            leaves[n++] = items[i].outputCommitments[1];
            leaves[n++] = items[i].outputCommitments[2];
            leaves[n++] = bytes32(ZERO_VALUE);
        }
        uint256 start = _insertMany(leaves);
        n = 0;
        for (uint256 i = 0; i < k; i++) {
            if (!done[i]) continue;
            emit NewCommitment(items[i].outputCommitments[0], start + n, exts[i].encryptedOutput1);
            emit NewCommitment(items[i].outputCommitments[1], start + n + 1, exts[i].encryptedOutput2);
            emit NewCommitment(items[i].outputCommitments[2], start + n + 2, exts[i].encryptedGasOutput);
            emit NewCommitment(bytes32(ZERO_VALUE), start + n + 3, "");
            n += 4;
        }
    }

    /// @dev One Economy-lane transaction, called by transactBatch on itself so a failure rolls back only this one.
    function batchItem(BatchItem calldata it, ExtData calldata e) external {
        require(msg.sender == address(this), "only batch");
        require(e.extAmount <= 0, "no deposits in a batch");
        _checkTx(it.root, it.inputNullifiers, it.publicAmount, it.extDataHash, e);
        _spendAndPay(it.inputNullifiers, e);
    }

    /// @notice the aggregate proof against BATCH_SIZE x 12 public inputs (verifyProof's layout; padding repeats item 0)
    function verifyBatch(bytes calldata aggregateProof, BatchItem[] calldata items, ExtData[] calldata exts)
        public
        view
        returns (bool)
    {
        uint256 slots = BATCH_SIZE;
        bytes32[] memory pub = new bytes32[](12 * slots);
        for (uint256 s = 0; s < slots; s++) {
            uint256 i = s < items.length ? s : 0;
            BatchItem calldata it = items[i];
            uint256 o = 12 * s;
            pub[o] = it.root;
            pub[o + 1] = bytes32(it.publicAmount);
            pub[o + 2] = bytes32(uint256(uint160(exts[i].token)));
            pub[o + 3] = bytes32(exts[i].gasFee);
            pub[o + 4] = bytes32(uint256(uint160(exts[i].gasToken)));
            pub[o + 5] = it.extDataHash;
            for (uint256 j = 0; j < 3; j++) {
                pub[o + 6 + j] = it.inputNullifiers[j];
                pub[o + 9 + j] = it.outputCommitments[j];
            }
        }
        for (uint256 j = 0; j < pub.length; j++) {
            if (uint256(pub[j]) >= FIELD_SIZE) return false;
        }
        try batchVerifier.verify(aggregateProof, pub) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @notice Proofless shield. The note commitment of (amount, notePubkey, blinding, token) is computed on-chain,
    ///         so adapters can shield an amount that is only known at execution time.
    /// @dev A swap is one transaction: transact -> adapter.onUnshield -> adapter shields the output back here. That
    ///      single re-entry is allowed for the adapter being called, once, after all state of the outer transact
    ///      (nullifiers, tree) is written. Every other re-entry reverts.
    function shield(IERC20 token, uint256 amount, uint256 notePubkey, uint256 blinding, bytes calldata encryptedOutput)
        external
    {
        if (_reentrancyGuardEntered()) {
            require(msg.sender == _activeAdapter && _activeAdapter != address(0), "reentrant shield");
            _activeAdapter = address(0); // one shield per adapter call
            _shield(token, amount, notePubkey, blinding, encryptedOutput);
        } else {
            _shieldGuarded(token, amount, notePubkey, blinding, encryptedOutput);
        }
    }

    function _shieldGuarded(IERC20 token, uint256 amount, uint256 notePubkey, uint256 blinding, bytes calldata enc)
        private
        nonReentrant
    {
        _shield(token, amount, notePubkey, blinding, enc);
    }

    function _shield(IERC20 token, uint256 amount, uint256 notePubkey, uint256 blinding, bytes calldata encryptedOutput)
        private
    {
        require(amount > 0 && amount < uint256(MAX_EXT_AMOUNT), "bad amount");
        require(notePubkey < FIELD_SIZE && blinding < FIELD_SIZE, "not in field");
        bool internalFlow = hub.isAdapter(msg.sender);
        _pullDeposit(token, msg.sender, amount, !internalFlow);

        bytes32 commitment = _commitment(amount, notePubkey, blinding, address(token));
        bytes32 dummy = bytes32(ZERO_VALUE); // unspendable padding leaf (tree inserts pairs)
        _insert(commitment, dummy);
        emit NewCommitment(commitment, nextIndex - 2, encryptedOutput);
        emit NewCommitment(dummy, nextIndex - 1, "");
    }

    struct ShieldNote {
        uint256 amount;
        uint256 notePubkey;
        uint256 blinding;
        bytes encryptedOutput;
    }

    /// @notice Deposit as two notes of the same token in one call (the pair insert costs the same as one note).
    ///         The wallet uses it to split a small WHYPE "gas note" off a deposit, so later transfers can pay the
    ///         relayer from it without revealing which token they move.
    function shieldTwo(IERC20 token, ShieldNote calldata a, ShieldNote calldata b) external nonReentrant {
        require(a.amount > 0 && b.amount > 0, "bad amount");
        require(a.amount < uint256(MAX_EXT_AMOUNT) && b.amount < uint256(MAX_EXT_AMOUNT), "bad amount");
        require(
            a.notePubkey < FIELD_SIZE && a.blinding < FIELD_SIZE && b.notePubkey < FIELD_SIZE && b.blinding < FIELD_SIZE,
            "not in field"
        );
        _pullDeposit(token, msg.sender, a.amount + b.amount, !hub.isAdapter(msg.sender));
        bytes32 c1 = _commitment(a.amount, a.notePubkey, a.blinding, address(token));
        bytes32 c2 = _commitment(b.amount, b.notePubkey, b.blinding, address(token));
        _insert(c1, c2);
        emit NewCommitment(c1, nextIndex - 2, a.encryptedOutput);
        emit NewCommitment(c2, nextIndex - 1, b.encryptedOutput);
    }

    // ------------------------------------------------------------------ views

    function isTokenAllowed(address token) public view returns (bool) {
        if (token == address(0) || tokenBlocked[token]) return false;
        if (tokenEnabled[token]) return true;
        ITokenVerifier v = tokenVerifier;
        return address(v) != address(0) && v.isAllowedToken(token);
    }

    function calculatePublicAmount(int256 _extAmount, uint256 _fee) public pure returns (uint256) {
        require(_fee < MAX_FEE, "Invalid fee");
        require(_extAmount > -MAX_EXT_AMOUNT && _extAmount < MAX_EXT_AMOUNT, "Invalid ext amount");
        int256 publicAmount = _extAmount - int256(_fee);
        return (publicAmount >= 0) ? uint256(publicAmount) : FIELD_SIZE - uint256(-publicAmount);
    }

    function isSpent(bytes32 _nullifierHash) public view returns (bool) {
        return nullifierHashes[_nullifierHash];
    }

    function hashExtData(ExtData calldata _extData) public pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(_extData))) % FIELD_SIZE);
    }

    /// @notice UltraHonk check of the proof against the public inputs (circuit order). False for any invalid proof.
    function verifyProof(Proof calldata _args, ExtData calldata _extData) public view returns (bool) {
        bytes32[] memory pub = new bytes32[](12);
        pub[0] = _args.root;
        pub[1] = bytes32(_args.publicAmount);
        pub[2] = bytes32(uint256(uint160(_extData.token)));
        pub[3] = bytes32(_extData.gasFee);
        pub[4] = bytes32(uint256(uint160(_extData.gasToken)));
        pub[5] = _args.extDataHash;
        for (uint256 i = 0; i < 3; i++) {
            pub[6 + i] = _args.inputNullifiers[i];
            pub[9 + i] = _args.outputCommitments[i];
        }
        for (uint256 i = 0; i < 12; i++) {
            if (uint256(pub[i]) >= FIELD_SIZE) return false; // canonical field elements only (x and x + p are one value)
        }
        // the bb verifier reverts on most invalid proofs; report them as false
        try activeVerifier().verify(_args.proof, pub) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @notice the verifier transact uses right now (the optimized one unless the admin fell back to the stock one)
    function activeVerifier() public view returns (IVerifierVault) {
        return block.timestamp >= optimizedVerifierFrom ? optimizedVerifier : stockVerifier;
    }

    /// @notice = activeVerifier() (kept for tools that read the vault's verifier)
    function verifier() external view returns (IVerifierVault) {
        return activeVerifier();
    }

    function _commitment(uint256 amount, uint256 notePubkey, uint256 blinding, address token)
        internal
        pure
        returns (bytes32)
    {
        return bytes32(Poseidon2.commitment(amount, notePubkey, blinding, uint256(uint160(token))));
    }

    // ------------------------------------------------------------------ admin

    function setToken(address token, bool enabled, bool blocked) external onlyAdmin {
        tokenEnabled[token] = enabled;
        tokenBlocked[token] = blocked;
        emit TokenSet(token, enabled, blocked);
    }

    function setMinShield(address token, uint256 amount) external onlyAdmin {
        minShield[token] = amount;
        emit MinShieldSet(token, amount);
    }

    function setTokenVerifier(address v) external onlyAdmin {
        tokenVerifier = ITokenVerifier(v);
        emit TokenVerifierSet(v);
    }

    // Verifiers: both are immutable. The admin can fall back to the stock verifier at once (the safe direction: it is
    // the one bb generates); going back to the optimized one must be announced and takes effect only
    // VERIFIER_SWITCH_DELAY later, so everyone can see it coming. The admin can cancel it until then.

    /// @notice switch to the stock verifier now (emergency fallback); cancels an announced switch back
    function useStockVerifier() external onlyAdmin {
        optimizedVerifierFrom = type(uint64).max;
        emit VerifierSwitched(address(stockVerifier));
    }

    /// @notice announce the switch back to the optimized verifier; it takes effect VERIFIER_SWITCH_DELAY from now
    function announceOptimizedVerifier() external onlyAdmin {
        require(optimizedVerifierFrom == type(uint64).max, "stock not active or already announced");
        uint64 at = uint64(block.timestamp + VERIFIER_SWITCH_DELAY);
        optimizedVerifierFrom = at;
        emit VerifierSwitchAnnounced(address(optimizedVerifier), at);
    }

    /// @notice cancel the announced switch back (before it takes effect): the stock verifier stays
    function cancelOptimizedVerifier() external onlyAdmin {
        uint64 at = optimizedVerifierFrom;
        require(at != type(uint64).max && block.timestamp < at, "nothing announced");
        optimizedVerifierFrom = type(uint64).max;
        emit VerifierSwitchCancelled(address(optimizedVerifier));
    }

    // There is deliberately no rescue function: the vault holds every user's tokens, so no token can be told
    // apart from user funds. Tokens sent here by mistake stay here.

    // ------------------------------------------------------------------ internal

    function _pullDeposit(IERC20 token, address from, uint256 amount, bool external_) internal {
        require(isTokenAllowed(address(token)), "token not allowed");
        if (external_) {
            require(!hub.depositsPaused(), "deposits paused");
            require(hub.isAllowedDepositor(from), "depositor not allowed");
            require(amount >= minShield[address(token)], "below min shield");
        }
        (uint128 maxDeposit, uint128 tvlCap) = hub.poolLimits(address(token));
        // a token nobody listed (admitted by the token verifier) is always capped: never unlimited by default
        if (!tokenEnabled[address(token)]) require(maxDeposit != 0 && tvlCap != 0, "token has no limits");
        require(maxDeposit == 0 || amount <= maxDeposit, "amount above maxDeposit");

        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(from, address(this), amount);
        require(token.balanceOf(address(this)) - before == amount, "fee-on-transfer token");
        require(tvlCap == 0 || token.balanceOf(address(this)) <= tvlCap, "TVL cap reached");

        // deposits are FREE, whatever the hub's deposit fee setting says (the vault never applies it):
        // the vault charges fees only on value leaving it (withdrawals here, swaps / fundings in the adapters)
        emit Shielded(address(token), from, amount, 0);
    }

    /// @dev Withdrawals never depend on admin settings (review M-2): the fee is read with bounded gas, capped at
    ///      MAX_UNSHIELD_FEE_BPS, and skipped if it cannot be paid.
    function _collectUnshieldFee(IERC20 token, address recipient, uint256 amount) internal returns (uint256 fee) {
        try hub.unshieldFee{gas: FEE_QUERY_GAS}(recipient, amount) returns (uint256 f) {
            fee = f;
        } catch {
            return 0;
        }
        uint256 cap = (amount * MAX_UNSHIELD_FEE_BPS) / 10_000;
        if (fee > cap) fee = cap;
        if (fee == 0) return 0;
        address router;
        try hub.feeRouter{gas: FEE_QUERY_GAS}() returns (address r) {
            router = r;
        } catch {
            return 0;
        }
        if (router == address(0) || !token.trySafeTransfer(router, fee)) return 0;
    }

    /// @dev the checks every vault transaction passes before its proof counts (single and batched)
    function _checkTx(
        bytes32 root,
        bytes32[3] calldata inputNullifiers,
        uint256 publicAmount,
        bytes32 extDataHash,
        ExtData calldata _extData
    ) internal view {
        require(isKnownRoot(root), "Invalid merkle root");
        for (uint256 i = 0; i < 3; i++) {
            require(!isSpent(inputNullifiers[i]), "Input is already spent");
        }
        require(extDataHash == hashExtData(_extData), "Incorrect external data hash");
        require(publicAmount == calculatePublicAmount(_extData.extAmount, _extData.fee), "Invalid public amount");
        require(_extData.gasFee < MAX_FEE, "Invalid gas fee");
        if (_extData.extAmount != 0 || _extData.fee != 0) require(_extData.token != address(0), "no token");
        if (_extData.gasFee != 0) require(_extData.gasToken != address(0), "no gas token");
    }

    function _transact(Proof calldata _args, ExtData calldata _extData) internal {
        _checkTx(_args.root, _args.inputNullifiers, _args.publicAmount, _args.extDataHash, _extData);
        require(verifyProof(_args, _extData), "Invalid transaction proof");

        for (uint256 i = 0; i < 3; i++) {
            nullifierHashes[_args.inputNullifiers[i]] = true;
        }

        // state changes first (tree + events), external calls last
        // 3 outputs + 1 unspendable padding leaf in one tree update (one new root)
        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = _args.outputCommitments[0];
        leaves[1] = _args.outputCommitments[1];
        leaves[2] = _args.outputCommitments[2];
        leaves[3] = bytes32(ZERO_VALUE);
        _insertMany(leaves);
        emit NewCommitment(_args.outputCommitments[0], nextIndex - 4, _extData.encryptedOutput1);
        emit NewCommitment(_args.outputCommitments[1], nextIndex - 3, _extData.encryptedOutput2);
        emit NewCommitment(_args.outputCommitments[2], nextIndex - 2, _extData.encryptedGasOutput);
        emit NewCommitment(bytes32(ZERO_VALUE), nextIndex - 1, "");
        for (uint256 i = 0; i < 3; i++) {
            emit NewNullifier(_args.inputNullifiers[i]);
        }
        _pay(_extData);
    }

    /// @dev batch path: nullifiers + payouts (the batch inserts the outputs afterwards)
    function _spendAndPay(bytes32[3] calldata inputNullifiers, ExtData calldata _extData) internal {
        for (uint256 i = 0; i < 3; i++) {
            nullifierHashes[inputNullifiers[i]] = true;
            emit NewNullifier(inputNullifiers[i]);
        }
        _pay(_extData);
    }

    /// @dev relayer fees, then withdrawal or adapter call (external calls last)
    function _pay(ExtData calldata _extData) internal {
        if (_extData.fee > 0 || _extData.gasFee > 0) require(_extData.relayer != address(0), "no relayer");
        if (_extData.fee > 0) IERC20(_extData.token).safeTransfer(_extData.relayer, _extData.fee);
        if (_extData.gasFee > 0) IERC20(_extData.gasToken).safeTransfer(_extData.relayer, _extData.gasFee);

        if (_extData.extAmount < 0) {
            require(_extData.recipient != address(0), "Can't withdraw to zero address");
            IERC20 token = IERC20(_extData.token);
            uint256 amount = uint256(-_extData.extAmount);
            // an address without code is never treated as an adapter, so no admin setting can make a
            // withdrawal to a normal account revert
            if (_extData.recipient.code.length > 0 && hub.isAdapter(_extData.recipient)) {
                // adapters charge their own fee (swap 0.3%, perp funding 0.15%); value that leaves through an exit
                // adapter obeys the exit limits (it cannot be queued: above them the transaction reverts)
                if (isExitAdapter[_extData.recipient]) _chargeExit(address(token), amount);
                token.safeTransfer(_extData.recipient, amount);
                _activeAdapter = _extData.recipient;
                ISottoAdapter(_extData.recipient).onUnshield(token, amount, _extData.adapterData);
                _activeAdapter = address(0);
                emit Unshielded(address(token), _extData.recipient, amount, 0, true);
            } else {
                require(_extData.adapterData.length == 0, "adapterData for non-adapter");
                _exit(address(token), _extData.recipient, amount); // paid now, or queued if large (VaultExits)
            }
        }
    }

    /// @dev the normal withdrawal payment (also used when a queued exit is released)
    function _payOut(address token, address to, uint256 amount) internal override {
        uint256 protocolFee = _collectUnshieldFee(IERC20(token), to, amount);
        IERC20(token).safeTransfer(to, amount - protocolFee);
        emit Unshielded(token, to, amount - protocolFee, protocolFee, false);
    }
}
