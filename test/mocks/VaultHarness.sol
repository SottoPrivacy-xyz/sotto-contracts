// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SottoVault} from "../../contracts/vault/SottoVault.sol";
import {IVerifierVault} from "../../contracts/interfaces/IVerifier.sol";
import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";

/// SottoVault with test-only entry points that run single pieces of `transact`, for the gas breakdown.
contract VaultHarness is SottoVault {
    constructor(
        IVerifierVault opt,
        IVerifierVault stock,
        uint32 levels_,
        uint32 history,
        ISottoHub hub_,
        IVerifierVault batch,
        uint256 n
    ) SottoVault(opt, stock, levels_, history, hub_, batch, n)
    {}

    /// the tree update of one transaction (3 outputs + padding)
    function gasTree(bytes32[3] calldata c) external {
        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = c[0];
        leaves[1] = c[1];
        leaves[2] = c[2];
        leaves[3] = bytes32(ZERO_VALUE);
        _insertMany(leaves);
    }

    /// the nullifier part of one transaction: spent checks, writes, events
    function gasNullifiers(bytes32[3] calldata n) external {
        for (uint256 i = 0; i < 3; i++) {
            require(!isSpent(n[i]), "Input is already spent");
        }
        for (uint256 i = 0; i < 3; i++) {
            nullifierHashes[n[i]] = true;
        }
        for (uint256 i = 0; i < 3; i++) {
            emit NewNullifier(n[i]);
        }
    }

    /// the 4 NewCommitment events of one transaction
    function gasCommitmentEvents(bytes32[3] calldata c, ExtData calldata e) external {
        emit NewCommitment(c[0], nextIndex, e.encryptedOutput1);
        emit NewCommitment(c[1], nextIndex + 1, e.encryptedOutput2);
        emit NewCommitment(c[2], nextIndex + 2, e.encryptedGasOutput);
        emit NewCommitment(bytes32(ZERO_VALUE), nextIndex + 3, "");
    }

    /// checks before the proof: known root, extData hash, public amount
    function gasChecks(Proof calldata p, ExtData calldata e) external view returns (bool) {
        require(isKnownRoot(p.root), "Invalid merkle root");
        require(p.extDataHash == hashExtData(e), "Incorrect external data hash");
        require(p.publicAmount == calculatePublicAmount(e.extAmount, e.fee), "Invalid public amount");
        return true;
    }
}
