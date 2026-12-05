// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// A vault verifier stand-in for tests that never prove anything (shields, bridges): the vault needs two distinct
/// verifier contracts at deploy. It refuses every proof.
contract NoVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return false;
    }
}
