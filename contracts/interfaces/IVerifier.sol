// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Multi-asset vault verifier: UltraHonk (bb-generated verifiers/VaultHonkVerifier.sol, no trusted setup).
///      `publicInputs` = 12 field elements, in circuit order:
///      [root, publicAmount, publicAsset, gasFee, gasAsset, extDataHash, nullifier x3, commitment x3].
///      Returns true or reverts (bb verifiers revert on most malformed proofs).
interface IVerifierVault {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}
