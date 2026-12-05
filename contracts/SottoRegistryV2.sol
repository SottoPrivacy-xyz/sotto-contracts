// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SottoRegistry} from "./SottoRegistry.sol";

/// @title SottoRegistryV2
/// @notice Post-quantum extension of the username registry. SottoRegistry stores {notePubkey, x25519 key} in a
///         bytes32 and cannot hold a 1184-byte ML-KEM-768 key; this contract adds the 32-byte SHA3-256 hash of the
///         name's ML-KEM key (the same hash a `sotto2` address carries). Wallets fetch the key itself from the key
///         directory and check it against this hash, exactly as for a `sotto2` address.
///
///         Name ownership stays in SottoRegistry (immutable, no admin): only the name's controller there can set the
///         hash here, and `resolve` returns the hash only while the legacy entry is unchanged (it is bound to the
///         notePubkey, x25519 key and controller it was set for). A second, independent name registry would let the
///         same username point to two different people for old and new wallets; an extension cannot.
contract SottoRegistryV2 {
    struct ShieldedAddressV2 {
        uint256 notePubkey;
        bytes32 encryptionKey;
        /// SHA3-256 of the ML-KEM-768 public key; 0 = no post-quantum key (send with x25519 only, as before)
        bytes32 pqKeyHash;
        address controller;
    }

    struct PqEntry {
        bytes32 pqKeyHash;
        /// keccak256(notePubkey, encryptionKey, controller) of the legacy entry the hash was set for
        bytes32 binding;
    }

    SottoRegistry public immutable legacy;
    mapping(bytes32 => PqEntry) internal _pq;

    event PqKeyHashSet(string name, bytes32 pqKeyHash, address controller);

    constructor(SottoRegistry _legacy) {
        require(address(_legacy).code.length > 0, "legacy registry");
        legacy = _legacy;
    }

    /// @notice set (or clear with 0) the post-quantum key hash of `name`. Only its controller in SottoRegistry.
    function setPqKeyHash(string calldata name, bytes32 pqKeyHash) external {
        SottoRegistry.ShieldedAddress memory a = legacy.resolve(name);
        require(a.controller != address(0), "not registered");
        require(a.controller == msg.sender, "not the controller");
        _pq[keccak256(bytes(name))] = PqEntry(pqKeyHash, _binding(a));
        emit PqKeyHashSet(name, pqKeyHash, msg.sender);
    }

    /// @notice the legacy entry plus its post-quantum key hash (0 if none, or if the legacy entry changed since)
    function resolve(string calldata name) external view returns (ShieldedAddressV2 memory r) {
        SottoRegistry.ShieldedAddress memory a = legacy.resolve(name);
        r = ShieldedAddressV2(a.notePubkey, a.encryptionKey, bytes32(0), a.controller);
        if (a.controller == address(0)) return r;
        PqEntry memory e = _pq[keccak256(bytes(name))];
        if (e.binding == _binding(a)) r.pqKeyHash = e.pqKeyHash;
    }

    /// @notice the stored hash of `name` and whether it still applies (false: never set, or the legacy entry changed
    ///         since it was set, so resolve() returns 0). Lets a wallet tell "missing" from "stale".
    function pqKeyHashOf(string calldata name) external view returns (bytes32 pqKeyHash, bool current) {
        SottoRegistry.ShieldedAddress memory a = legacy.resolve(name);
        PqEntry memory e = _pq[keccak256(bytes(name))];
        return (e.pqKeyHash, a.controller != address(0) && e.pqKeyHash != bytes32(0) && e.binding == _binding(a));
    }

    function _binding(SottoRegistry.ShieldedAddress memory a) internal pure returns (bytes32) {
        return keccak256(abi.encode(a.notePubkey, a.encryptionKey, a.controller));
    }
}
