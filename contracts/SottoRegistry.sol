// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SottoRegistry
/// @notice username -> shielded address (Poseidon note pubkey + x25519 encryption key), so people can send
///         to a username instead of a long `sotto1...` address. Registration can be submitted through the relayer
///         from a fresh address, so the username does not have to be tied to a public wallet.
contract SottoRegistry {
    struct ShieldedAddress {
        uint256 notePubkey;
        bytes32 encryptionKey;
        address controller; // can update/transfer the name
    }

    mapping(bytes32 => ShieldedAddress) internal _names;

    event Registered(string name, uint256 notePubkey, bytes32 encryptionKey, address controller);

    function resolve(string calldata name) external view returns (ShieldedAddress memory) {
        return _names[keccak256(bytes(name))];
    }

    function register(string calldata name, uint256 notePubkey, bytes32 encryptionKey) external {
        require(_validName(bytes(name)), "invalid name");
        ShieldedAddress storage s = _names[keccak256(bytes(name))];
        require(s.controller == address(0) || s.controller == msg.sender, "name taken");
        s.notePubkey = notePubkey;
        s.encryptionKey = encryptionKey;
        s.controller = msg.sender;
        emit Registered(name, notePubkey, encryptionKey, msg.sender);
    }

    /// @dev 3-20 chars, a-z 0-9 _
    function _validName(bytes memory n) internal pure returns (bool) {
        if (n.length < 3 || n.length > 20) return false;
        for (uint256 i; i < n.length; i++) {
            bytes1 c = n[i];
            if (!((c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x5f)) return false;
        }
        return true;
    }
}
