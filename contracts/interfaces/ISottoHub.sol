// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice The read-only protocol configuration the vault, its adapters and the bridge consult on every call.
///         Only the getters the privacy flow uses are listed here. None of them can move user funds: they decide
///         whether a NEW deposit may enter (screening, pause, limits), which contracts are adapters, and the exit fee.
interface ISottoHub {
    /// @notice the protocol admin: the only address allowed to call the admin functions of the vault and adapters
    function owner() external view returns (address);
    /// @notice where protocol fees are sent
    function feeRouter() external view returns (address);
    /// @notice true while NEW deposits are paused (withdrawals are never paused)
    function depositsPaused() external view returns (bool);
    /// @notice compliance screen for deposits (ComplianceGuard)
    function isAllowedDepositor(address account) external view returns (bool);
    /// @notice contracts the vault may hand unshielded funds to inside one transaction
    function isAdapter(address account) external view returns (bool);
    /// @notice per-token limits: largest single deposit and total value cap (0 = no limit)
    function poolLimits(address token) external view returns (uint128 maxDeposit, uint128 tvlCap);
    /// @notice fee on value entering through an ordinary depositor (the vault itself charges no deposit fee)
    function shieldFee(address payer, uint256 amount) external view returns (uint256);
    /// @notice fee on a withdrawal of `amount` (the vault caps it at 1%)
    function unshieldFee(address recipient, uint256 amount) external view returns (uint256);
}
