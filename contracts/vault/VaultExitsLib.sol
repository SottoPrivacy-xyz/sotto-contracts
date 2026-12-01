// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VaultExitsLib
/// @notice The logic of VaultExits (large-exit delay), as an external library so it does not count towards the
///         vault's EIP-170 code size. Called with DELEGATECALL: storage, events and revert reasons are the vault's.
///         Rules are documented in VaultExits.sol.
library VaultExitsLib {
    uint256 internal constant EXIT_DELAY = 24 hours;
    uint256 internal constant EXIT_WINDOW = 24 hours;
    uint256 internal constant LIMITS_DELAY = 48 hours;
    /// @dev a guardian stop holds an exit at most this long, and only once per exit
    uint256 internal constant STOP_MAX = 24 hours;
    /// @dev the small-exit (floor) window is this fraction of the main window cap (review-2 L-b): the floor adds at
    ///      most windowCap / FLOOR_WINDOW_DIV per window on top of the main budget, whatever the admin sets
    uint256 internal constant FLOOR_WINDOW_DIV = 10;

    struct ExitLimits {
        uint128 threshold; // a single exit above this waits EXIT_DELAY (0 = no per-exit limit)
        uint128 windowCap; // normal exits per rolling EXIT_WINDOW (0 = no window limit)
    }

    struct LimitsSlot {
        ExitLimits current;
        ExitLimits pending;
        uint64 pendingAt; // 0 = nothing pending
        bool set; // token has its own limits (otherwise the default applies)
    }

    struct Bucket {
        uint128 used; // amount of the window budget in use
        uint64 updatedAt;
    }

    struct Exit {
        address token;
        address recipient;
        uint128 amount;
        uint64 releaseAt;
        bool stopped; // held by the guardian (until `stoppedUntil`, or until resumed)
        bool done;
        uint64 stoppedUntil; // 0 = never stopped; a stop expires on its own at this time
    }

    struct Store {
        address guardian;
        LimitsSlot defaultExit;
        mapping(address => LimitsSlot) limits;
        mapping(address => Bucket) bucket;
        Exit[] exits;
        mapping(address => uint256) queuedTotal;
        // ---- security review L-1 (appended: the layout above is unchanged)
        /// @dev exits of at most this amount use `floorBucket` instead of the main window (0 = the default's floor)
        mapping(address => uint128) floor;
        /// @dev window budget of the small (floor) exits: same cap and refill as the main window, kept apart so a
        ///      few large exits that exhaust the main window cannot hold every small withdrawal back
        mapping(address => Bucket) floorBucket;
        // ---- review-2 L-b (appended)
        /// @dev a lower floor announced by `setFloor`, effective at `pendingAt` (LIMITS_DELAY later)
        mapping(address => PendingFloor) pendingFloor;
    }

    struct PendingFloor {
        uint128 floor;
        uint64 pendingAt; // 0 = nothing pending
    }

    event ExitLimitsAnnounced(address indexed token, uint128 threshold, uint128 windowCap, uint64 effectiveAt);
    event ExitQueued(uint256 indexed id, address indexed token, address indexed recipient, uint256 amount, uint64 releaseAt);
    event ExitStopped(uint256 indexed id, address by, uint64 until);
    event ExitResumed(uint256 indexed id, address by);
    event ExitReleased(uint256 indexed id);
    event ExitFloorSet(address indexed token, uint128 floor);
    event ExitFloorAnnounced(address indexed token, uint128 floor, uint64 effectiveAt);

    // ---------------------------------------------------------------- views

    function limitsOf(Store storage $, address token) public view returns (uint128 threshold, uint128 windowCap) {
        LimitsSlot storage s = $.limits[token].set ? $.limits[token] : $.defaultExit;
        ExitLimits memory l = _effective(s);
        return (l.threshold, l.windowCap);
    }

    /// @notice the exit floor of `token` (its own, else the default's): exits up to it use the small-exit window
    function floorOf(Store storage $, address token) public view returns (uint128) {
        uint128 f = _floorAt($, token);
        return f != 0 ? f : _floorAt($, address(0));
    }

    /// @dev window budget left for an exit of `amount` (the main window, or the small-exit window at or below the floor)
    function budget(Store storage $, address token, uint256 amount) public view returns (uint256) {
        (, uint128 cap) = limitsOf($, token);
        if (cap == 0) return type(uint256).max;
        (Bucket storage b, uint128 c) = _bucketFor($, token, amount, cap);
        uint256 used = _used(b, c);
        return used >= c ? 0 : c - used;
    }

    function isNormal(Store storage $, address token, uint256 amount) external view returns (bool) {
        (uint128 threshold,) = limitsOf($, token);
        if (threshold != 0 && amount > threshold) return false;
        return amount <= budget($, token, amount);
    }

    // ---------------------------------------------------------------- state changes

    /// @dev `fresh` = nobody can hold notes of `token` yet (stricter limits may apply at once)
    function setLimits(Store storage $, address token, uint128 threshold, uint128 windowCap, bool fresh) external {
        LimitsSlot storage s = token == address(0) ? $.defaultExit : $.limits[token];
        // limits in force right now (for a token without its own: the default)
        ExitLimits memory cur = _effective(token == address(0) || s.set ? s : $.defaultExit);
        ExitLimits memory next = ExitLimits(threshold, windowCap);
        s.current = cur;
        s.set = true;
        if ((_looser(next.threshold, cur.threshold) && _looser(next.windowCap, cur.windowCap)) || fresh) {
            s.current = next;
            s.pendingAt = 0;
            delete s.pending;
            emit ExitLimitsAnnounced(token, threshold, windowCap, uint64(block.timestamp));
        } else {
            s.pending = next;
            s.pendingAt = uint64(block.timestamp + LIMITS_DELAY);
            emit ExitLimitsAnnounced(token, threshold, windowCap, s.pendingAt);
        }
    }

    function stop(Store storage $, uint256 id) external {
        require(msg.sender == $.guardian && $.guardian != address(0), "only guardian");
        Exit storage e = $.exits[id];
        require(!e.done, "exit done");
        require(e.stoppedUntil == 0, "already stopped once");
        // review-2 M-2: the hold counts from the release time, so an early stop still holds the exit a full STOP_MAX
        // past releaseAt (a stop at queue time no longer ends seconds after the normal release)
        uint256 from = block.timestamp > e.releaseAt ? block.timestamp : e.releaseAt;
        uint64 until = uint64(from + STOP_MAX);
        e.stopped = true;
        e.stoppedUntil = until;
        emit ExitStopped(id, msg.sender, until);
    }

    function resume(Store storage $, uint256 id, address admin) external {
        require((msg.sender == $.guardian && $.guardian != address(0)) || msg.sender == admin, "only guardian or admin");
        Exit storage e = $.exits[id];
        require(!e.done, "exit done");
        e.stopped = false;
        emit ExitResumed(id, msg.sender);
    }

    /// @dev marks a queued exit paid; the caller pays it out
    function release(Store storage $, uint256 id) external returns (address token, address recipient, uint256 amount) {
        Exit storage e = $.exits[id];
        require(!e.done, "exit done");
        require(!e.stopped || block.timestamp >= e.stoppedUntil, "exit stopped");
        require(block.timestamp >= e.releaseAt, "exit delay");
        e.done = true;
        $.queuedTotal[e.token] -= e.amount;
        emit ExitReleased(id);
        return (e.token, e.recipient, e.amount);
    }

    /// @dev A floor that is not lower than the one in force applies at once. A LOWER floor moves exits from the small
    ///      window (windowCap / FLOOR_WINDOW_DIV) into the full main window, i.e. it loosens what those exits may take,
    ///      so it waits LIMITS_DELAY like any other loosening of the limits (review-2 L-b). A new call replaces a
    ///      pending one.
    function setFloor(Store storage $, address token, uint128 f) external {
        uint128 before = floorOf($, token);
        $.floor[token] = _floorAt($, token); // settle a pending floor that is already in force
        delete $.pendingFloor[token];
        uint128 next = token == address(0) || f != 0 ? f : _floorAt($, address(0));
        if (next >= before) {
            $.floor[token] = f;
            emit ExitFloorSet(token, f);
        } else {
            uint64 at = uint64(block.timestamp + LIMITS_DELAY);
            $.pendingFloor[token] = PendingFloor(f, at);
            emit ExitFloorAnnounced(token, f, at);
        }
    }

    /// @dev value leaving through an exit adapter (security review MEDIUM-1): the same threshold and window budget
    ///      as a withdrawal, but it cannot be queued (the adapter pays out at once), so above the limits it reverts
    function charge(Store storage $, address token, uint256 amount) external {
        require(_take($, token, amount), "exit above limits");
    }

    /// @dev a withdrawal: true = normal (the caller pays it now, budget already used), false = queued here
    function route(Store storage $, address token, address recipient, uint256 amount) external returns (bool payNow) {
        if (_take($, token, amount)) return true;
        require(amount <= type(uint128).max, "amount too large");
        uint64 releaseAt = uint64(block.timestamp + EXIT_DELAY);
        $.exits.push(Exit(token, recipient, uint128(amount), releaseAt, false, false, 0));
        $.queuedTotal[token] += amount;
        emit ExitQueued($.exits.length - 1, token, recipient, amount, releaseAt);
        return false;
    }

    // ---------------------------------------------------------------- internal

    /// @dev true (and the window budget used) if `amount` may leave now
    function _take(Store storage $, address token, uint256 amount) private returns (bool) {
        (uint128 threshold, uint128 cap) = limitsOf($, token);
        if (threshold != 0 && amount > threshold) return false;
        if (cap == 0) return true;
        Bucket storage b;
        (b, cap) = _bucketFor($, token, amount, cap);
        uint256 used = _used(b, cap);
        if (used + amount > cap) return false;
        b.used = uint128(used + amount);
        b.updatedAt = uint64(block.timestamp);
        return true;
    }

    /// @dev small exits (at most the floor) have their own window (security review L-1): exhausting the main window
    ///      with a few large exits does not hold them back, and they are still bounded by a window of their own, a
    ///      tenth of the main one (review-2 L-b). Returns the token's bucket and its cap.
    function _bucketFor(Store storage $, address token, uint256 amount, uint128 cap)
        private
        view
        returns (Bucket storage, uint128)
    {
        if (amount <= floorOf($, token)) return ($.floorBucket[token], uint128(cap / FLOOR_WINDOW_DIV));
        return ($.bucket[token], cap);
    }

    /// @dev the floor stored for `key` (a token, or address(0) = the default), a pending lower one once it is due
    function _floorAt(Store storage $, address key) private view returns (uint128) {
        PendingFloor memory p = $.pendingFloor[key];
        if (p.pendingAt != 0 && block.timestamp >= p.pendingAt) return p.floor;
        return $.floor[key];
    }

    function _used(Bucket memory b, uint128 cap) private view returns (uint256) {
        uint256 refill = (uint256(cap) * (block.timestamp - b.updatedAt)) / EXIT_WINDOW;
        return refill >= b.used ? 0 : b.used - refill;
    }

    function _effective(LimitsSlot storage s) private view returns (ExitLimits memory) {
        if (s.pendingAt != 0 && block.timestamp >= s.pendingAt) return s.pending;
        return s.current;
    }

    /// @dev `a` allows at least as much as `b` (0 = unlimited)
    function _looser(uint128 a, uint128 b) private pure returns (bool) {
        if (a == 0) return true;
        if (b == 0) return false;
        return a >= b;
    }
}
