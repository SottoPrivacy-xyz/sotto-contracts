// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

interface IComplianceGuard {
    /// @return true if funds from `account` may enter the shielded pool
    function isAllowed(address account) external view returns (bool);
}

/// @notice Contracts that receive unshielded funds atomically and act on them (swap, ticket swap, session funding,
///         bridge, perp escrow).
interface ISottoAdapter {
    /// @dev Called by the vault right after `amount` of `token` was transferred to the adapter.
    ///      `data` is bound to the user's ZK proof through extDataHash, so a relayer cannot change it.
    function onUnshield(IERC20 token, uint256 amount, bytes calldata data) external;
}

/// @notice The multi-asset shielded vault: one Merkle tree for every token
interface ISottoVault {
    function shield(IERC20 token, uint256 amount, uint256 notePubkey, uint256 blinding, bytes calldata encryptedOutput)
        external;
    function isTokenAllowed(address token) external view returns (bool);
}

/// @notice Decides which tokens may enter the vault without being listed one by one (e.g. genuine Montra launches)
interface ITokenVerifier {
    function isAllowedToken(address token) external view returns (bool);
}
