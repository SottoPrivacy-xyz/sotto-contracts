// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {ITokenVerifier} from "./interfaces/ISotto.sol";

/// @title AnyTokenVerifier
/// @notice Lets ANY ERC-20 on the chain get a shielded pool (permissionless trading of every token).
///         Safety comes from isolation, not curation: each token has its own pool, so a malicious token can only
///         affect its own pool's holders. Fee-on-transfer tokens are rejected by the pool itself at deposit time.
///         Scam / honeypot checks are the terminal's job (bundles, bubble map, sell simulation).
///         Only 18-decimal tokens are admitted (review-2 L-a): the default deposit / exit limits are raw amounts sized
///         for 18 decimals (deployment settings), so a 6- or 8-decimal token under them would be worth 10^10..10^12 times more
///         per unit than the limits assume. Any other token needs an explicit listing (`vault.setToken`) with its own
///         USD-sized limits (the valuable ones are listed that way).
contract AnyTokenVerifier is ITokenVerifier {
    function isAllowedToken(address token) external view returns (bool) {
        if (token.code.length == 0) return false;
        try IERC20Metadata(token).totalSupply() returns (uint256 supply) {
            if (supply == 0) return false;
        } catch {
            return false;
        }
        try IERC20Metadata(token).decimals() returns (uint8 d) {
            return d == 18;
        } catch {
            return false;
        }
    }
}
