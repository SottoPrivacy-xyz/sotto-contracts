// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Wrapped native token (WHYPE on Elysium)
interface IWETH {
    function deposit() external payable;
    function withdraw(uint256) external;
}

/// @dev Uniswap Permit2 (AllowanceTransfer). Universal Router pulls ERC-20 input only through it.
interface IPermit2 {
    function approve(address token, address spender, uint160 amount, uint48 expiration) external;
}
