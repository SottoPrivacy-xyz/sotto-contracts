// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ISottoAdapter, ISottoVault} from "../interfaces/ISotto.sol";
import {ISottoHub} from "../interfaces/ISottoHub.sol";

/// @title VaultPerpEscrow (PerpEscrow for the multi-asset SottoVault)
/// @notice Private Hyperliquid accounts (v0, solver model):
///   1. FUND: the user unshields `nominal + fee` USDC from the vault to this escrow, naming a fresh stealth
///      Hyperliquid address. A solver sends `nominal` USDC to that address on HyperCore from its own liquidity
///      (after a random delay), so the stealth account is funded by the solver, never by the user's wallet.
///   2. The oracle confirms the HyperCore transfer -> the escrow pays the solver (nominal + its fee share).
///   3. No confirmation within `timeout` -> anyone can refund: the USDC is shielded back to the user's note.
///   4. RETURN: the stealth account sends USDC to the solver on HyperCore; the solver shields the same amount into
///      the user's note on Elysium via `returnFunds`.
/// Trust in v0: the oracle (confirmations) and the solver (returns). Fixed nominals hide amounts.
contract VaultPerpEscrow is ISottoAdapter, ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum Status {
        None,
        Pending,
        Confirmed,
        Refunded
    }

    struct Request {
        address stealth; // fresh Hyperliquid address (derived by the wallet)
        uint64 createdAt;
        Status status;
        uint128 nominal; // USDC that lands on HyperCore
        uint128 fee; // funding fee paid by the user
        uint256 refundPubkey; // note key for a refund
        uint256 refundBlinding;
        bytes32 refundEncHash; // keccak256 of the refund note's encrypted output
    }

    ISottoHub public immutable hub;
    ISottoVault public immutable vault;
    IERC20 public immutable usdc;

    address public solver;
    address public oracle;
    uint16 public fundingFeeBps = 15; // 0.15%
    uint16 public solverShareBps = 5000; // half of the fee to the solver, half to the protocol fee recipient
    uint64 public timeout = 1 hours;
    mapping(uint256 => bool) public isNominal;

    Request[] internal _requests;

    event FundRequested(uint256 indexed id, address indexed stealth, uint256 nominal, uint256 fee);
    event Confirmed(uint256 indexed id, address solver);
    event Refunded(uint256 indexed id);
    event Returned(uint256 amount, uint256 commitmentPubkey);
    event Config(address solver, address oracle, uint16 feeBps, uint16 solverShareBps, uint64 timeout);
    event NominalSet(uint256 nominal, bool allowed);

    constructor(ISottoHub _hub, ISottoVault _vault, IERC20 _usdc, address _solver, address _oracle) {
        hub = _hub;
        vault = _vault;
        usdc = _usdc;
        solver = _solver;
        oracle = _oracle;
        uint256 u = 10 ** 6;
        isNominal[100 * u] = true;
        isNominal[500 * u] = true;
        isNominal[1000 * u] = true;
        isNominal[5000 * u] = true;
    }

    modifier onlyAdmin() {
        require(msg.sender == hub.owner(), "only admin");
        _;
    }

    function feeOf(uint256 nominal) public view returns (uint256) {
        return (nominal * fundingFeeBps) / 10_000;
    }

    function requestCount() external view returns (uint256) {
        return _requests.length;
    }

    function getRequest(uint256 id) external view returns (Request memory) {
        return _requests[id];
    }

    // ---------------------------------------------------------------- fund
    /// data = abi.encode(address stealth, uint256 nominal, uint256 refundPubkey, uint256 refundBlinding, bytes refundEnc)
    function onUnshield(IERC20 token, uint256 amount, bytes calldata data) external nonReentrant {
        require(msg.sender == address(vault), "only the vault"); // review L-1
        require(address(token) == address(usdc), "USDC only");
        (address stealth, uint256 nominal, uint256 refundPubkey, uint256 refundBlinding, bytes memory refundEnc) =
            abi.decode(data, (address, uint256, uint256, uint256, bytes));
        require(stealth != address(0), "no stealth");
        require(isNominal[nominal], "nominal not allowed");
        uint256 fee = feeOf(nominal);
        require(amount == nominal + fee, "amount != nominal + fee");

        uint256 id = _requests.length;
        _requests.push(
            Request({
                stealth: stealth,
                createdAt: uint64(block.timestamp),
                status: Status.Pending,
                nominal: uint128(nominal),
                fee: uint128(fee),
                refundPubkey: refundPubkey,
                refundBlinding: refundBlinding,
                refundEncHash: keccak256(refundEnc)
            })
        );
        emit FundRequested(id, stealth, nominal, fee);
    }

    /// @notice Oracle: the solver's HyperCore transfer to the stealth account is confirmed
    function confirm(uint256 id) external nonReentrant {
        require(msg.sender == oracle, "only oracle");
        Request storage r = _requests[id];
        require(r.status == Status.Pending, "not pending");
        r.status = Status.Confirmed;
        uint256 solverFee = (uint256(r.fee) * solverShareBps) / 10_000;
        usdc.safeTransfer(solver, uint256(r.nominal) + solverFee);
        if (r.fee > solverFee) usdc.safeTransfer(hub.feeRouter(), r.fee - solverFee);
        emit Confirmed(id, solver);
    }

    /// @notice Anyone, after the timeout: shield the whole amount back to the user's refund note
    function refund(uint256 id, bytes calldata refundEnc) external nonReentrant {
        Request storage r = _requests[id];
        require(r.status == Status.Pending, "not pending");
        require(block.timestamp > r.createdAt + timeout, "too early");
        require(keccak256(refundEnc) == r.refundEncHash, "wrong refund note");
        r.status = Status.Refunded;
        uint256 amount = uint256(r.nominal) + uint256(r.fee);
        _shield(amount, r.refundPubkey, r.refundBlinding, refundEnc);
        emit Refunded(id);
    }

    // ---------------------------------------------------------------- return
    /// @notice Solver: after receiving USDC from a stealth account on HyperCore, shield it into the user's note.
    ///         The user gives the solver (off-chain) a note key + blinding + encrypted output for the return.
    function returnFunds(uint256 amount, uint256 notePubkey, uint256 blinding, bytes calldata encryptedOutput)
        external
        nonReentrant
    {
        require(msg.sender == solver, "only solver");
        usdc.safeTransferFrom(msg.sender, address(this), amount);
        _shield(amount, notePubkey, blinding, encryptedOutput);
        emit Returned(amount, notePubkey);
    }

    function _shield(uint256 amount, uint256 pubkey, uint256 blinding, bytes memory enc) internal {
        usdc.forceApprove(address(vault), amount);
        vault.shield(usdc, amount, pubkey, blinding, enc);
    }

    // ---------------------------------------------------------------- admin
    function setConfig(address _solver, address _oracle, uint16 _feeBps, uint16 _solverShareBps, uint64 _timeout)
        external
        onlyAdmin
    {
        require(_feeBps <= 100 && _solverShareBps <= 10_000 && _timeout >= 10 minutes, "bad config");
        solver = _solver;
        oracle = _oracle;
        fundingFeeBps = _feeBps;
        solverShareBps = _solverShareBps;
        timeout = _timeout;
        emit Config(_solver, _oracle, _feeBps, _solverShareBps, _timeout);
    }

    function setNominal(uint256 nominal, bool allowed) external onlyAdmin {
        isNominal[nominal] = allowed;
        emit NominalSet(nominal, allowed);
    }
}
