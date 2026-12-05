// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";

/// @title TestHub (TEST-ONLY)
/// @notice A test-only stand-in for the protocol hub: it answers the read-only `ISottoHub` getters that the vault,
///         its adapters and the bridge consult, with plain values the tests can configure. It is NOT the deployed
///         hub and is never deployed anywhere: it exists only so the tests in this folder can run without it.
/// @dev Defaults: no pause, every depositor allowed, 0.3% shield and unshield fee, limits of 1,000,000 tokens
///      (18 decimals) per deposit and 10,000,000 per token in the vault. The owner is fixed at construction: it is the
///      address the tests use for the admin calls of the vault and the adapters.
contract TestHub is ISottoHub {
    uint256 internal constant BPS = 10_000;

    address public immutable owner;
    address public feeRouter;
    bool public depositsPaused;
    uint16 public shieldFeeBps = 30;
    uint16 public unshieldFeeBps = 30;
    uint128 public defaultMaxDeposit = 1_000_000e18;
    uint128 public defaultTvlCap = 10_000_000e18;

    mapping(address => bool) public isAdapter;
    mapping(address => bool) public isDenied;

    struct Limits {
        bool set;
        uint128 maxDeposit;
        uint128 tvlCap;
    }

    mapping(address => Limits) internal _limits;

    constructor(address owner_, address feeRouter_) {
        owner = owner_;
        feeRouter = feeRouter_;
    }

    modifier onlyTestOwner() {
        require(msg.sender == owner, "TestHub: only owner");
        _;
    }

    // ------------------------------------------------------------------ ISottoHub getters

    function isAllowedDepositor(address account) external view returns (bool) {
        return !isDenied[account];
    }

    function poolLimits(address token) external view returns (uint128 maxDeposit, uint128 tvlCap) {
        Limits memory l = _limits[token];
        if (l.set) return (l.maxDeposit, l.tvlCap);
        return (defaultMaxDeposit, defaultTvlCap);
    }

    function shieldFee(address, uint256 amount) external view returns (uint256) {
        return (amount * shieldFeeBps) / BPS;
    }

    function unshieldFee(address, uint256 amount) external view returns (uint256) {
        return (amount * unshieldFeeBps) / BPS;
    }

    // ------------------------------------------------------------------ test configuration

    function setAdapter(address account, bool enabled) external onlyTestOwner {
        isAdapter[account] = enabled;
    }

    function setDenied(address account, bool denied) external onlyTestOwner {
        isDenied[account] = denied;
    }

    function setDepositsPaused(bool paused) external onlyTestOwner {
        depositsPaused = paused;
    }

    function setTestFees(uint16 shieldBps, uint16 unshieldBps) external onlyTestOwner {
        shieldFeeBps = shieldBps;
        unshieldFeeBps = unshieldBps;
    }

    function setTestLimits(address token, uint128 maxDeposit, uint128 tvlCap) external onlyTestOwner {
        _limits[token] = Limits(true, maxDeposit, tvlCap);
    }

    function setFeeRecipient(address recipient) external onlyTestOwner {
        feeRouter = recipient;
    }
}
