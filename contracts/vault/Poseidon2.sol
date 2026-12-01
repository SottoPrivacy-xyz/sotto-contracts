// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LibPoseidon2Yul} from "poseidon2-evm/src/bn254/yul/LibPoseidon2Yul.sol";

/// @notice Poseidon2 over BN254 (t=4, Rf=8, Rp=56), the Barretenberg/Noir sponge `Poseidon2::hash(x, n)`.
///         The vault's tree, note commitments and nullifiers use it (circuits/vault).
/// @dev Thin wrapper around the poseidon2-evm Yul implementation (MIT, https://github.com/zemse/poseidon2-evm,
///      npm poseidon2-evm 2.0.0, not audited). Public functions: deployed once as a linked library (like
///      poseidon-solidity's PoseidonT3) so the permutation's ~9 KB of code does not count against SottoVault's
///      EIP-170 size limit. Inputs must already be field elements (callers check `< FIELD_SIZE`).
library Poseidon2 {
    function hash2(uint256 a, uint256 b) public pure returns (uint256) {
        return LibPoseidon2Yul.hash_2(a, b);
    }

    function hash3(uint256 a, uint256 b, uint256 c) public pure returns (uint256) {
        return LibPoseidon2Yul.hash_3(a, b, c);
    }

    /// @notice vault note commitment: P2(amount, pubkey, P2(blinding, asset))
    function commitment(uint256 amount, uint256 pubkey, uint256 blinding, uint256 asset) public pure returns (uint256) {
        return LibPoseidon2Yul.hash_3(amount, pubkey, LibPoseidon2Yul.hash_2(blinding, asset));
    }
}
