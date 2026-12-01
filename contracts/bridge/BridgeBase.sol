// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {OneTimeForwarder, IForwarderSignatures} from "./OneTimeForwarder.sol";
import {RelayWithdrawal} from "./RelayWithdrawal.sol";
import {BridgeConstants} from "./BridgeConstants.sol";

/// @title BridgeBase: one-time forwarder addresses between the Sotto vault and Relay
/// @notice Each cross-chain transfer gets its own address, a CREATE2 forwarder whose salt is the hash of the
///         transfer's parameters. Whatever the parameters do not allow, nobody can do: not the keeper, not the admin.
///
///   OUT (money leaves this chain): the pool pays `amount + keeperFee` to the Out address. Anyone holding the
///       one-time `signer`'s EIP-712 signature over (forwarder, Relay contract, calldata) can `forward` it before
///       `deadline`: exactly `amount` goes into an allowlisted Relay contract, `keeperFee` to the caller. The signer
///       key is derived from the user's seed and used once; the user's wallet checks the Relay quote (recipient =
///       the In address on the other chain, refunds to this Out address) before signing it.
///       After `deadline` without forwarding, or after Relay refunds to the Out address, anyone can `refund`:
///       the balance (minus `keeperFee`) goes to the bound sink (a shielded note on Elysium, the alias on HyperEVM).
///   IN (money arrives): Relay pays the In address. Until `openUntil` anyone can `complete`: the balance (minus
///       `keeperFee`) goes to the bound sink. Later arrivals go to `fallbackRecipient` (`rescueIn`).
///   Rescue: funds on the wrong chain, in another token, or stuck for RESCUE_DELAY go to `fallbackRecipient`.
///
/// @dev The parameter structs carry `chainId`, but the salt does not mix in `block.chainid`: when the factory is
///      deployed at the same address on Elysium and HyperEVM, a forwarder address is the same on both chains, so
///      money Relay sends to it on the "other" chain (Relay quotes list a destination-chain refund option for the
///      same address) can still be rescued to `fallbackRecipient`.
abstract contract BridgeBase is EIP712, ReentrancyGuard, IForwarderSignatures {
    struct Out {
        uint256 chainId; // chain this transfer leaves from
        address token;
        uint256 amount; // exactly what goes into Relay
        uint256 keeperFee; // paid to whoever forwards (and again to whoever refunds)
        address signer; // one-time key that authorises the Relay call (derived from the user's seed)
        uint64 deadline; // forward until; after it: refund
        address fallbackRecipient; // rescue destination (a fresh seed-derived address of the user)
        bytes32 sinkHash; // keccak256(sinkData): where refunds go
    }

    struct In {
        uint256 chainId; // chain this transfer arrives on
        address token;
        uint256 minAmount; // `complete` needs at least this much
        uint256 keeperFee;
        uint64 openUntil; // complete until; after it everything goes to fallbackRecipient
        address fallbackRecipient;
        bytes32 sinkHash; // keccak256(sinkData): where the money goes
    }

    bytes32 public constant FORWARD_TYPEHASH = keccak256("Forward(address forwarder,address target,bytes32 dataHash)");
    bytes32 public constant OUT_TAG_HASH = keccak256(bytes(BridgeConstants.OUT_TAG));
    bytes32 public constant IN_TAG_HASH = keccak256(bytes(BridgeConstants.IN_TAG));
    uint256 public constant RESCUE_DELAY = 30 days;

    /// @notice keccak256 of the forwarder init code (for off-chain address derivation)
    bytes32 public immutable forwarderCodeHash;

    /// @notice Relay contracts a forwarder may pay into (RelayDepository, RelayRouter / ApprovalProxy). Admin-set.
    ///         The admin can only remove a target to stop new forwards; it cannot redirect any signed transfer.
    mapping(address => bool) public isTarget;
    /// @notice Out forwarders that already paid Relay
    mapping(address => bool) public forwarded;
    /// @notice pause stops new outgoing transfers only; refunds, completions and rescues always work
    bool public paused;
    address public guardian;

    event Funded(address indexed forwarder, uint256 amount);
    event Forwarded(address indexed forwarder, address indexed target, uint256 amount);
    event Refunded(address indexed forwarder, uint256 amount);
    event Completed(address indexed forwarder, uint256 amount);
    event Rescued(address indexed forwarder, address indexed token, uint256 amount);
    event TargetSet(address indexed target, bool allowed);
    event GuardianSet(address guardian);
    event PausedSet(bool paused);

    constructor() EIP712(BridgeConstants.EIP712_NAME, BridgeConstants.EIP712_VERSION) {
        forwarderCodeHash = keccak256(type(OneTimeForwarder).creationCode);
    }

    // ------------------------------------------------------------------ hooks

    function _admin() internal view virtual returns (address);

    /// @dev deliver `amount` of `token` (held by this contract) to the destination encoded in `sinkData`
    function _sink(address fwd, address token, uint256 amount, bytes calldata sinkData, bool isReturn) internal virtual;

    /// @dev how much of an Out forwarder's balance `bal` this `refund` may move (the rest stays in the forwarder for a
    ///      later refund or `rescueOut`). Default: all of it.
    function _refundTake(Out calldata, address, uint256 bal) internal virtual returns (uint256) {
        return bal;
    }

    modifier onlyAdmin() {
        require(msg.sender == _admin(), "only admin");
        _;
    }

    // ------------------------------------------------------------------ addresses

    function outSalt(Out memory o) public pure returns (bytes32) {
        return keccak256(abi.encode(OUT_TAG_HASH, o));
    }

    function inSalt(In memory i) public pure returns (bytes32) {
        return keccak256(abi.encode(IN_TAG_HASH, i));
    }

    function outAddress(Out memory o) public view returns (address) {
        return _predict(outSalt(o));
    }

    function inAddress(In memory i) public view returns (address) {
        return _predict(inSalt(i));
    }

    /// @notice EIP-712 digest the one-time signer signs to authorise `forward`
    function forwardDigest(address forwarder, address target, bytes calldata data) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(FORWARD_TYPEHASH, forwarder, target, keccak256(data))));
    }

    // ------------------------------------------------------------------ OUT

    /// @notice Pay exactly `o.amount` into Relay with the user-signed calldata. Callable by anyone (the keeper).
    function forward(Out calldata o, address target, bytes calldata data, bytes calldata sig) external nonReentrant {
        require(!paused, "paused");
        require(o.chainId == block.chainid, "wrong chain");
        require(block.timestamp <= o.deadline, "expired");
        require(isTarget[target], "target not allowed");
        bytes32 salt = outSalt(o);
        address fwd = _predict(salt);
        require(!forwarded[fwd], "already forwarded");
        require(ECDSA.recover(forwardDigest(fwd, target, data), sig) == o.signer, "bad signature");
        forwarded[fwd] = true;
        _deploy(fwd, salt);

        uint256 before = IERC20(o.token).balanceOf(fwd);
        require(before >= o.amount + o.keeperFee, "not funded");
        _tokenCall(fwd, o.token, abi.encodeCall(IERC20.approve, (target, o.amount)));
        OneTimeForwarder(payable(fwd)).exec(target, 0, data);
        _tokenCall(fwd, o.token, abi.encodeCall(IERC20.approve, (target, 0)));
        require(before - IERC20(o.token).balanceOf(fwd) == o.amount, "relay took a different amount");
        if (o.keeperFee > 0) _tokenCall(fwd, o.token, abi.encodeCall(IERC20.transfer, (msg.sender, o.keeperFee)));
        emit Forwarded(fwd, target, o.amount);
    }

    /// @notice After the deadline (never forwarded), or once forwarded (a Relay refund or surplus came back): put the
    ///         forwarder's balance into the bound sink. Callable by anyone; may be called again for later refunds.
    function refund(Out calldata o, bytes calldata sinkData) external nonReentrant {
        require(o.chainId == block.chainid, "wrong chain");
        require(keccak256(sinkData) == o.sinkHash, "wrong sink");
        bytes32 salt = outSalt(o);
        address fwd = _predict(salt);
        require(forwarded[fwd] || block.timestamp > o.deadline, "not refundable yet");
        _deploy(fwd, salt);
        uint256 take = _refundTake(o, fwd, IERC20(o.token).balanceOf(fwd));
        uint256 amount = _collect(fwd, o.token, o.keeperFee, take);
        _sink(fwd, o.token, amount, sinkData, false);
        emit Refunded(fwd, amount);
    }

    // ------------------------------------------------------------------ IN

    /// @notice Relay delivered to the In address: put it into the bound sink. Callable by anyone until `openUntil`.
    function complete(In calldata i, bytes calldata sinkData) external nonReentrant {
        require(i.chainId == block.chainid, "wrong chain");
        require(block.timestamp <= i.openUntil, "closed");
        require(keccak256(sinkData) == i.sinkHash, "wrong sink");
        bytes32 salt = inSalt(i);
        address fwd = _predict(salt);
        _deploy(fwd, salt);
        require(IERC20(i.token).balanceOf(fwd) >= i.minAmount, "below minAmount");
        uint256 amount = _collect(fwd, i.token, i.keeperFee, type(uint256).max);
        _sink(fwd, i.token, amount, sinkData, true);
        emit Completed(fwd, amount);
    }

    // ------------------------------------------------------------------ rescue

    /// @notice Send an Out forwarder's `token` (address(0) = native) to its fallbackRecipient when it cannot be refunded
    ///         normally: wrong chain, another token, or still there RESCUE_DELAY after the deadline.
    function rescueOut(Out calldata o, address token) external nonReentrant {
        require(
            o.chainId != block.chainid || token != o.token || block.timestamp > uint256(o.deadline) + RESCUE_DELAY,
            "use refund"
        );
        bytes32 salt = outSalt(o);
        _rescue(_predict(salt), salt, token, o.fallbackRecipient);
    }

    /// @notice Send an In forwarder's `token` to its fallbackRecipient: after `openUntil` (late arrivals), on the wrong
    ///         chain, or for another token.
    function rescueIn(In calldata i, address token) external nonReentrant {
        require(i.chainId != block.chainid || token != i.token || block.timestamp > i.openUntil, "use complete");
        bytes32 salt = inSalt(i);
        _rescue(_predict(salt), salt, token, i.fallbackRecipient);
    }

    // ------------------------------------------------------------------ Relay stuck-deposit withdrawal (ERC-1271)

    /// @notice Relay's protocol chain slug of this chain (`protocol.v2.chainId` in GET /chains); empty = unsupported
    function relayChainSlug() public view returns (string memory) {
        if (block.chainid == 99901) return "elysium";
        if (block.chainid == 999) return "hyperevm";
        return "";
    }

    /// @notice ERC-1271 decision for an Out forwarder (called by OneTimeForwarder.isValidSignature, so
    ///         msg.sender = the forwarder). When a Relay deposit is stuck (status `failure` with a refundFailReason),
    ///         the recorded depositor, the Out forwarder, can withdraw it through Relay's withdrawal API, which checks
    ///         the depositor's ERC-1271 signature. Returns the magic value only if ALL hold:
    ///         - `signature = abi.encode(Out o, bytes message, bytes sig)` with outAddress(o) == msg.sender on this
    ///           chain, and the forwarder already paid Relay (`forwarded`): there is no stuck deposit otherwise;
    ///         - `hash` is sha256(message) or its EIP-191 form (what Relay's oracle verifies), so the approval covers
    ///           exactly this message and nothing else: a token permit, Permit2 or any other digest cannot be
    ///           approved, because it would need a sha256 preimage that is a valid withdrawal message;
    ///         - `sig` is o.signer's personal_sign over the 32-byte digest (what an EOA depositor would sign);
    ///         - the message is a Relay withdrawal whose owner AND recipient are this forwarder and whose chain is
    ///           this chain (RelayWithdrawal.check).
    ///         The withdrawn money therefore lands back on the same forwarder, where only `refund` (into the bound
    ///         note / alias) or `rescueOut` (to the bound fallback) can move it. A leaked one-time signer key cannot
    ///         send it anywhere else.
    function forwarderSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bytes4 invalid = 0xffffffff;
        (Out memory o, bytes memory message, bytes memory sig) = abi.decode(signature, (Out, bytes, bytes));
        address fwd = msg.sender;
        if (o.chainId != block.chainid || _predict(outSalt(o)) != fwd || !forwarded[fwd]) return invalid;
        bytes32 digest = sha256(message);
        bytes32 signed = MessageHashUtils.toEthSignedMessageHash(digest);
        if (hash != digest && hash != signed) return invalid;
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(signed, sig);
        if (err != ECDSA.RecoverError.NoError || rec != o.signer) return invalid;
        if (!RelayWithdrawal.check(message, fwd, relayChainSlug())) return invalid;
        return 0x1626ba7e;
    }

    // ------------------------------------------------------------------ admin

    function setTarget(address target, bool allowed) external onlyAdmin {
        isTarget[target] = allowed;
        emit TargetSet(target, allowed);
    }

    function setGuardian(address g) external onlyAdmin {
        guardian = g;
        emit GuardianSet(g);
    }

    /// @notice guardian or admin may pause new forwards; only the admin unpauses
    function setPaused(bool p) external {
        require(msg.sender == _admin() || (p && msg.sender == guardian && guardian != address(0)), "not allowed");
        paused = p;
        emit PausedSet(p);
    }

    // ------------------------------------------------------------------ internal

    function _predict(bytes32 salt) internal view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, forwarderCodeHash)))));
    }

    function _deploy(address fwd, bytes32 salt) internal {
        if (fwd.code.length > 0) return;
        address d = address(new OneTimeForwarder{salt: salt}());
        require(d == fwd, "deploy mismatch");
    }

    function _tokenCall(address fwd, address token, bytes memory data) internal {
        require(token.code.length > 0, "no token");
        bytes memory ret = OneTimeForwarder(payable(fwd)).exec(token, 0, data);
        require(ret.length == 0 || abi.decode(ret, (bool)), "token call failed");
    }

    /// @dev pull the forwarder's `token` balance (at most `max`) here, pay `keeperFee` to the caller, return the rest
    function _collect(address fwd, address token, uint256 keeperFee, uint256 max) internal returns (uint256 amount) {
        uint256 bal = IERC20(token).balanceOf(fwd);
        if (bal > max) bal = max;
        require(bal > keeperFee, "nothing to move");
        uint256 before = IERC20(token).balanceOf(address(this));
        _tokenCall(fwd, token, abi.encodeCall(IERC20.transfer, (address(this), bal)));
        require(IERC20(token).balanceOf(address(this)) - before == bal, "fee-on-transfer token");
        if (keeperFee > 0) _send(token, msg.sender, keeperFee);
        amount = bal - keeperFee;
    }

    function _rescue(address fwd, bytes32 salt, address token, address to) internal {
        require(to != address(0), "no fallback");
        _deploy(fwd, salt);
        uint256 bal;
        if (token == address(0)) {
            bal = fwd.balance;
            require(bal > 0, "empty");
            OneTimeForwarder(payable(fwd)).exec(to, bal, "");
        } else {
            bal = IERC20(token).balanceOf(fwd);
            require(bal > 0, "empty");
            _tokenCall(fwd, token, abi.encodeCall(IERC20.transfer, (to, bal)));
        }
        emit Rescued(fwd, token, bal);
    }

    function _send(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeCall(IERC20.transfer, (to, amount)));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer failed");
    }
}
