// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

interface IWHYPE {
    function deposit() external payable;
}

/// @title TokenProbe
/// @notice Never deployed. The scanner injects this code at a throwaway address with an `eth_call` state override
///         (code + HYPE balance) and simulates, against the live chain state: a buy through a real router, a plain
///         transfer to a fresh address, and a sell back. Measured amounts give the real buy / transfer / sell tax,
///         and a failed or empty sell exposes a honeypot. Nothing is sent on-chain.
contract TokenProbe {
    struct Call {
        address target;
        bytes data;
        uint256 value; // native HYPE sent with the call
        address approveToken; // approved to `target` before the call (0 = none)
        uint256 approveAmount;
    }

    struct Result {
        bool buyOk;
        uint256 bought; // tokens received by the probe
        bool transferOk;
        uint256 transferSent;
        uint256 transferReceived; // what the fresh address actually got
        bool sellOk;
        uint256 sold; // tokens that left the probe in the sell
        uint256 sellOutNative; // HYPE received
        uint256 sellOutToken; // `sellOutToken` received (e.g. WHYPE)
        bytes buyError;
        bytes sellError;
    }

    address internal constant FRESH = 0x000000000000000000000000000000000000dEaD;

    /// @param wrapNative wrap this much native HYPE into `whype` first (routers that take WHYPE, e.g. aggregators)
    /// @param sellOutToken token the sell pays out in, if not native (0 = native only)
    /// @param transferBps share of the bought amount sent to a fresh address to measure the transfer tax
    function probe(
        IERC20 token,
        address whype,
        uint256 wrapNative,
        Call calldata buy,
        Call calldata sell,
        IERC20 sellOutToken,
        uint16 transferBps
    ) external returns (Result memory r) {
        if (wrapNative > 0) IWHYPE(whype).deposit{value: wrapNative}();

        uint256 before = token.balanceOf(address(this));
        (r.buyOk, r.buyError) = _call(buy);
        if (!r.buyOk) return r;
        r.bought = token.balanceOf(address(this)) - before;
        if (r.bought == 0) {
            r.buyOk = false;
            return r;
        }

        // plain transfer to an address with no history: catches transfer taxes and blocked transfers
        r.transferSent = (r.bought * transferBps) / 10_000;
        if (r.transferSent > 0) {
            uint256 freshBefore = token.balanceOf(FRESH);
            try token.transfer(FRESH, r.transferSent) returns (bool ok) {
                r.transferOk = ok;
            } catch {}
            if (r.transferOk) r.transferReceived = token.balanceOf(FRESH) - freshBefore;
        }

        // sell back what the sell call was built for (approve it first when the router pulls the token)
        uint256 tokenBefore = token.balanceOf(address(this));
        uint256 nativeBefore = address(this).balance;
        uint256 outBefore = address(sellOutToken) == address(0) ? 0 : sellOutToken.balanceOf(address(this));
        (r.sellOk, r.sellError) = _call(sell);
        if (r.sellOk) {
            r.sold = tokenBefore - token.balanceOf(address(this));
            r.sellOutNative = address(this).balance - nativeBefore;
            if (address(sellOutToken) != address(0)) r.sellOutToken = sellOutToken.balanceOf(address(this)) - outBefore;
        }
    }

    function _call(Call calldata c) internal returns (bool ok, bytes memory err) {
        if (c.approveToken != address(0)) {
            try IERC20(c.approveToken).approve(c.target, c.approveAmount) {} catch {}
        }
        (ok, err) = c.target.call{value: c.value}(c.data);
        if (ok) err = "";
    }

    receive() external payable {}
}
