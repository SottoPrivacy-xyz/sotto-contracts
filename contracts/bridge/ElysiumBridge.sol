// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ISottoAdapter, ISottoVault} from "../interfaces/ISotto.sol";
import {ISottoHub} from "../interfaces/ISottoHub.sol";
import {BridgeBase} from "./BridgeBase.sol";

/// @title ElysiumBridge: the vault side of the Sotto <-> Hyperliquid bridge
/// @notice Sink = a shielded note in SottoVault: sinkData = abi.encode(uint256 notePubkey, uint256 blinding,
///         bytes encryptedOutput). The note amount is computed on-chain from what actually arrived; the wallet learns
///         it from the vault's Shielded event (indexer `shieldAmount`), as for swap outputs.
///
///   Funding (Elysium -> HyperEVM): the user's proof unshields `amount + keeperFee + feeOf(amount)` from the vault
///   to this contract as an adapter, with adapterData = abi.encode(Out). The bridge fee goes to the protocol fee
///   recipient and the rest to the Out forwarder address, in the same transaction. (Paying the Out address with a plain withdrawal also
///   works; then the vault's withdrawal fee applies instead.)
///   Return (HyperEVM -> Elysium): Relay pays an In forwarder; `complete` shields it into the bound note.
/// @dev Registered as a hub adapter: then shields from here are internal flows (no
///      shield fee), like swap outputs. Without it the vault treats this contract as an ordinary depositor (the
///      shield fee is taken from the amount).
///      Canary: whatever the adapter flag, the bridge applies the depositor screen to ITSELF
///      (`hub.isAllowedDepositor(address(this))`) before funding or shielding. While the ComplianceGuard is in
///      allowlistOnly mode the bridge is therefore closed (anyone with a pool alias, or anyone topping up an Out
///      address, could otherwise bring money in without being allowlisted). It opens by itself when the allowlist
///      opens (`guard.setAllowlistOnly(false)`), or earlier with one admin call: `guard.setAllowlisted([bridge], true)`.
///      A deny-listed bridge address or a failing sanctions oracle closes it the same way.
contract ElysiumBridge is BridgeBase, ISottoAdapter {
    using SafeERC20 for IERC20;

    uint16 public constant MAX_FEE_BPS = 100;

    ISottoHub public immutable hub;
    ISottoVault public immutable vault;
    /// @notice bridge fee on funding and on returns (not on refunds), to the protocol fee recipient
    uint16 public feeBps = 20; // 0.2%
    /// @notice per Out forwarder: how much vault money (`o.amount + o.keeperFee`, set by `onUnshield`) may still come
    ///         back through `refund` while deposits are paused (review-2 M-1: an amount, not a flag, so a donation to a
    ///         vault-funded forwarder cannot ride on the exemption). 0 = not funded from the vault, or used up.
    mapping(address => uint256) public vaultFunded;

    event FeeSet(uint16 feeBps);

    constructor(ISottoHub _hub, ISottoVault _vault) {
        hub = _hub;
        vault = _vault;
    }

    function _admin() internal view override returns (address) {
        return hub.owner();
    }

    function feeOf(uint256 amount) public view returns (uint256) {
        return (amount * feeBps) / 10_000;
    }

    function setFee(uint16 bps) external onlyAdmin {
        require(bps <= MAX_FEE_BPS, "fee too high");
        feeBps = bps;
        emit FeeSet(bps);
    }

    /// @notice Vault adapter hook: fund an Out forwarder from a shielded note. `data` = abi.encode(Out), bound to the
    ///         user's proof through extDataHash, so the relayer cannot change it.
    function onUnshield(IERC20 token, uint256 amount, bytes calldata data) external nonReentrant {
        require(msg.sender == address(vault), "only the vault");
        require(!paused, "paused");
        _requireOpen(); // no funding while returns could not come back
        Out memory o = abi.decode(data, (Out));
        require(o.chainId == block.chainid, "wrong chain");
        require(o.token == address(token), "wrong token");
        require(block.timestamp <= o.deadline, "expired");
        address fwd = outAddress(o);
        require(!forwarded[fwd], "already forwarded");
        uint256 fee = feeOf(o.amount);
        require(amount == o.amount + o.keeperFee + fee, "amount != amount + keeperFee + fee");
        if (fee > 0) token.safeTransfer(hub.feeRouter(), fee);
        vaultFunded[fwd] = o.amount + o.keeperFee;
        token.safeTransfer(fwd, o.amount + o.keeperFee);
        emit Funded(fwd, o.amount);
    }

    /// @dev Refund credit (review-2 M-1). Once forwarded, only `o.amount` went to Relay (the keeper fee left for good),
    ///      so at most that can come back. While deposits are paused a refund moves at most the remaining credit and
    ///      leaves any surplus in the forwarder; without a pause it moves everything, as before. Every refund uses up
    ///      credit by what it moved.
    function _refundTake(Out calldata o, address fwd, uint256 bal) internal override returns (uint256 take) {
        uint256 credit = vaultFunded[fwd];
        if (forwarded[fwd] && credit > o.amount) credit = o.amount;
        take = bal;
        if (hub.depositsPaused()) {
            require(credit > o.keeperFee, "deposits paused");
            if (take > credit) take = credit;
        }
        vaultFunded[fwd] = credit > take ? credit - take : 0;
    }

    /// @notice false while the vault's depositor screen would refuse this bridge (canary allowlist mode)
    function isOpen() public view returns (bool) {
        return hub.isAllowedDepositor(address(this));
    }

    function _requireOpen() internal view {
        require(isOpen(), "canary: bridge closed");
    }

    /// @dev Refunds and returns wait while the bridge is closed: an In forwarder until `openUntil` (then `rescueIn`
    ///      to its fallback), an Out forwarder until the bridge opens or `rescueOut` after RESCUE_DELAY.
    ///      Returns (`complete`: new money arriving from another chain) also honour the hub's deposit pause, exactly
    ///      like a direct deposit; the emergency brake closes this entrance too (they wait in the In forwarder, see
    ///      above). Refunds of an Out funded from the vault (`refund`: the user's own shielded money coming back) are
    ///      not deposits and stay open while deposits are paused, up to the amount the vault paid in (`vaultFunded`,
    ///      `_refundTake`); anything beyond it, and an Out address nobody funded from the vault (anyone can build an
    ///      Out and send tokens to its address), is just another entrance and waits in the forwarder for the pause to
    ///      end. The cross-chain origin of an In cannot be screened on-chain.
    function _sink(address, address token, uint256 amount, bytes calldata sinkData, bool isReturn) internal override {
        _requireOpen();
        if (isReturn) require(!hub.depositsPaused(), "deposits paused"); // refunds: checked in _refundTake
        (uint256 notePubkey, uint256 blinding, bytes memory enc) = abi.decode(sinkData, (uint256, uint256, bytes));
        IERC20 t = IERC20(token);
        if (isReturn) {
            uint256 fee = feeOf(amount);
            if (fee > 0) {
                t.safeTransfer(hub.feeRouter(), fee);
                amount -= fee;
            }
        }
        uint256 shieldAmount = amount;
        // ordinary depositor: the vault pulls the shield fee on top, so shield a bit less (fee(x) <= fee(amount))
        if (!hub.isAdapter(address(this))) shieldAmount = amount - hub.shieldFee(address(this), amount);
        t.forceApprove(address(vault), amount);
        vault.shield(t, shieldAmount, notePubkey, blinding, enc);
        t.forceApprove(address(vault), 0);
        // dust left by fee rounding (ordinary-depositor mode only) goes to the protocol fee recipient so nothing stays here
        uint256 dust = t.balanceOf(address(this));
        if (dust > 0) t.safeTransfer(hub.feeRouter(), dust);
    }
}
