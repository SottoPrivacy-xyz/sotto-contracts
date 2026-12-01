// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title OneTimeForwarder
/// @notice The contract behind a one-time bridge address. It has no logic of its own: only the factory that deployed
///         it (with CREATE2, salt = hash of the transfer's parameters) can make it call anything, and the factory only
///         does what those parameters allow (pay Relay exactly `amount`, refund into the bound note/alias, rescue to
///         the bound fallback address). Funds may arrive before the code is deployed; the factory deploys on first use.
/// @dev No constructor arguments, so the init code hash is the same for every transfer and on every chain.
contract OneTimeForwarder {
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    address private immutable factory;

    constructor() {
        factory = msg.sender;
    }

    /// @dev Relay refunds or a mistaken transfer may arrive in native HYPE; the factory can only rescue it.
    receive() external payable {}

    /// @notice ERC-1271, for Relay's "stuck deposit" withdrawal only: an Out forwarder is the depositor Relay
    ///         recorded, so Relay's oracle asks it to approve a withdrawal. The factory decides
    ///         (BridgeBase.forwarderSignature): only the transfer's one-time signer, only a Relay withdrawal whose
    ///         owner and recipient are this address, on this chain. Anything else (token permits, Permit2, other
    ///         protocols) gets "invalid".
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        try IForwarderSignatures(factory).forwarderSignature(hash, signature) returns (bytes4 r) {
            return r == ERC1271_MAGIC ? ERC1271_MAGIC : ERC1271_INVALID;
        } catch {
            return ERC1271_INVALID;
        }
    }

    function exec(address target, uint256 value, bytes calldata data) external returns (bytes memory ret) {
        require(msg.sender == factory, "only factory");
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

interface IForwarderSignatures {
    /// @dev ERC-1271 decision for the calling forwarder (msg.sender)
    function forwarderSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
