// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {VaultExitsLib} from "./VaultExitsLib.sol";

/// @title VaultExits
/// @notice Large-exit delay for the multi-asset vault (defence against a drain through a bug or a forged proof).
///
///  * Per token: `threshold` (one withdrawal above it is "large") and `windowCap` (a rolling 24 h budget of normal
///    withdrawals, refilled linearly). 0 = no limit. Tokens without their own setting use the default.
///  * A NORMAL withdrawal (at most `threshold` and within the remaining window budget) is paid in the same
///    transaction, exactly as before. Nobody can stop, delay or redirect it.
///  * A LARGE withdrawal is queued: its nullifiers are spent and its tokens stay in the vault, reserved for the
///    recipient bound by the proof. After EXIT_DELAY anyone may call `releaseExit` and the recipient is paid.
///  * The GUARDIAN (a separate key) can `stopExit` a waiting exit and `resumeExit` it. A stop holds the exit until
///    STOP_MAX (24 h) after the later of the stop and the exit's release time, and can be used once per exit, so an
///    exit stopped while it waits is held at most EXIT_DELAY + STOP_MAX in all (review-2 M-2: an early stop no longer
///    ends right after the normal release). After that anyone can release it, whatever the guardian or the admin do. The guardian cannot move funds, change
///    a recipient, touch normal withdrawals or change limits. The protocol admin can resume any exit
///    and replace the guardian.
///  * Limits that make exits stricter take effect only LIMITS_DELAY after they are announced (event), so the admin
///    can never turn a withdrawal that is normal right now into a delayed one by surprise. Looser limits apply at once,
///    and so does any setting made while nobody can hold the token yet (initial setup).
/// @dev Swap adapter calls are not exits: their output is shielded back into the vault in the same transaction.
///      Adapters whose output leaves (session funding, bridges) are flagged `isExitAdapter` and obey the limits.
///      The logic lives in VaultExitsLib (external library, DELEGATECALL) to keep the vault under EIP-170.
abstract contract VaultExits is ReentrancyGuard {
    using VaultExitsLib for VaultExitsLib.Store;

    uint256 public constant EXIT_DELAY = VaultExitsLib.EXIT_DELAY;
    uint256 public constant EXIT_WINDOW = VaultExitsLib.EXIT_WINDOW;
    uint256 public constant LIMITS_DELAY = VaultExitsLib.LIMITS_DELAY;
    uint256 public constant STOP_MAX = VaultExitsLib.STOP_MAX;

    VaultExitsLib.Store internal _exitStore;
    /// @notice adapters whose output leaves the vault (SessionFundingAdapter, the bridges): what a proof unshields to
    ///         them obeys the exit threshold and window budget and reverts above them (security review MEDIUM-1)
    mapping(address => bool) public isExitAdapter;

    event GuardianSet(address guardian);
    event ExitLimitsAnnounced(address indexed token, uint128 threshold, uint128 windowCap, uint64 effectiveAt);
    event ExitQueued(uint256 indexed id, address indexed token, address indexed recipient, uint256 amount, uint64 releaseAt);
    event ExitStopped(uint256 indexed id, address by, uint64 until);
    event ExitResumed(uint256 indexed id, address by);
    event ExitReleased(uint256 indexed id);
    event ExitFloorSet(address indexed token, uint128 floor);
    event ExitFloorAnnounced(address indexed token, uint128 floor, uint64 effectiveAt);
    event ExitAdapterSet(address indexed adapter, bool isExit);

    // ---------------------------------------------------------------- hooks implemented by the vault

    function _exitAdmin() internal view virtual returns (address);

    /// @dev pays `amount` of `token` to `to` (protocol fee included), the normal withdrawal path
    function _payOut(address token, address to, uint256 amount) internal virtual;

    /// @dev true while nobody can hold notes of `token` (address(0): of any token), so stricter limits can apply at
    ///      once (initial setup) without surprising anyone
    function _exitLimitsFresh(address token) internal view virtual returns (bool);

    /// @dev one copy of the admin check for the whole vault (the modifiers would inline it at every use)
    function _onlyAdmin() internal view {
        require(msg.sender == _exitAdmin(), "only admin");
    }

    // ---------------------------------------------------------------- views

    /// @notice can stop / resume waiting large exits, nothing else
    function guardian() external view returns (address) {
        return _exitStore.guardian;
    }

    /// @notice tokens reserved for queued (not yet released) exits, per token
    function queuedTotal(address token) external view returns (uint256) {
        return _exitStore.queuedTotal[token];
    }

    function exitLimitsOf(address token) external view returns (uint128 threshold, uint128 windowCap) {
        return _exitStore.limitsOf(token);
    }

    /// @notice the limits waiting to take effect for `token` (address(0) = the default), if any
    function pendingExitLimits(address token) external view returns (uint128 threshold, uint128 windowCap, uint64 effectiveAt) {
        VaultExitsLib.LimitsSlot storage s = token == address(0) ? _exitStore.defaultExit : _exitStore.limits[token];
        return (s.pending.threshold, s.pending.windowCap, s.pendingAt);
    }

    /// @notice how much of `token` can leave right now as normal exits above the floor (main window budget left)
    function exitBudget(address token) external view returns (uint256) {
        return _exitStore.budget(token, type(uint256).max);
    }

    /// @notice exits of at most this amount use their own window and never consume the main budget (L-1)
    function exitFloorOf(address token) external view returns (uint128) {
        return _exitStore.floorOf(token);
    }

    /// @notice true if a withdrawal of `amount` would be paid immediately (not queued)
    function isNormalExit(address token, uint256 amount) external view returns (bool) {
        return _exitStore.isNormal(token, amount);
    }

    function exitCount() external view returns (uint256) {
        return _exitStore.exits.length;
    }

    function exits(uint256 id) external view returns (VaultExitsLib.Exit memory) {
        return _exitStore.exits[id];
    }

    // ---------------------------------------------------------------- roles

    function setGuardian(address g) external {
        _onlyAdmin();
        _exitStore.guardian = g;
        emit GuardianSet(g);
    }

    /// @notice set exit limits for `token` (address(0) = the default for every token without its own)
    function setExitLimits(address token, uint128 threshold, uint128 windowCap) external {
        _onlyAdmin();
        _exitStore.setLimits(token, threshold, windowCap, _exitLimitsFresh(token));
    }

    /// @notice exit floor for `token` (address(0) = the default). Keep it small: exits up to it leave without
    ///         touching the main window, bounded by a second window of a tenth of its cap. A higher (or equal) floor
    ///         applies at once; a lower one LIMITS_DELAY after it is announced (`ExitFloorAnnounced`).
    function setExitFloor(address token, uint128 floor) external {
        _onlyAdmin();
        _exitStore.setFloor(token, floor);
    }

    /// @notice flag an adapter whose output leaves the vault (its unshields obey the exit limits, MEDIUM-1)
    function setExitAdapter(address adapter, bool isExit) external {
        _onlyAdmin();
        isExitAdapter[adapter] = isExit;
        emit ExitAdapterSet(adapter, isExit);
    }

    function stopExit(uint256 id) external {
        _exitStore.stop(id);
    }

    function resumeExit(uint256 id) external {
        _exitStore.resume(id, _exitAdmin());
    }

    /// @notice pay a queued exit after its delay. Anyone can call it (the recipient is fixed by the proof).
    function releaseExit(uint256 id) external nonReentrant {
        (address token, address recipient, uint256 amount) = _exitStore.release(id);
        _payOut(token, recipient, amount);
    }

    // ---------------------------------------------------------------- internal

    /// @dev withdrawal entry point for the vault: pay now if normal, otherwise queue
    function _exit(address token, address recipient, uint256 amount) internal {
        if (_exitStore.route(token, recipient, amount)) _payOut(token, recipient, amount);
    }

    /// @dev an unshield to an exit adapter: within the limits or revert (it cannot be queued)
    function _chargeExit(address token, uint256 amount) internal {
        _exitStore.charge(token, amount);
    }
}
