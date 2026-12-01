// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IWETH, IPermit2} from "../interfaces/IExternal.sol";
import {ISottoAdapter, ISottoVault} from "../interfaces/ISotto.sol";
import {ISottoHub} from "../interfaces/ISottoHub.sol";
import {SwapLeg2} from "./SwapLeg2.sol";

/// @title VaultSwapAdapter (SwapAdapter for the multi-asset SottoVault)
/// @notice Private spot and meme trades (Montra LaunchRouter, Uniswap Universal Router v2/v3/v4 routes, any whitelisted router): the vault unshields `amountIn` to this adapter, the adapter takes the 0.3% fee,
///         executes the swap on a whitelisted DEX router or launchpad bonding curve, and shields the output back into
///         the vault under the user's one-time note key, all in one transaction. On-chain it looks like
///         "the Sotto adapter bought X"; who bought stays hidden.
///         Holds no funds between transactions. Swaps must be exact-input (all of amountIn is spent).
///         Two-leg orders (`mid` != 0): leg 1 swaps tokenIn -> mid on `target`, leg 2 swaps everything leg 1 delivered
///         mid -> tokenOut on `target2` (SwapLeg2), in the same transaction. Used for Montra launches quoted in
///         KNTQ / MONTRA (WHYPE -Ramses v3-> KNTQ -Montra-> meme and back).
contract VaultSwapAdapter is ISottoAdapter, ReentrancyGuard {
    using SafeERC20 for IERC20;

    struct Order {
        address target; // whitelisted router / bonding curve
        bytes callData; // swap call, built by the terminal
        bool nativeIn; // unwrap WHYPE and send as msg.value (bonding curves that take HYPE)
        bool nativeOut; // wrap received HYPE into WHYPE before shielding
        bool usePermit2; // ERC-20 input pulled through Permit2 (Uniswap Universal Router) instead of approve
        IERC20 tokenOut;
        uint256 minOut;
        uint256 notePubkey; // one-time note key for the output
        uint256 blinding;
        bytes encryptedOutput;
        // ---- leg 2 (two-leg orders only; mid == 0 = single-leg order, the fields below are ignored)
        IERC20 mid; // intermediate token: leg 1 output, fully consumed by leg 2
        address target2; // whitelisted router of leg 2 (pays `mid` by plain approve or Permit2)
        bytes callData2; // leg 2 exact-input call; the adapter writes leg 1's output at `amountOffset2`
        uint256 amountOffset2; // byte offset of leg 2's amountIn word in callData2
        bool usePermit2Leg2; // leg 2 pulls `mid` through Permit2 (Universal Router) instead of a plain approve
    }

    address public constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    ISottoHub public immutable hub;
    ISottoVault public immutable vault;
    IWETH public immutable whype;
    uint16 public swapFeeBps = 30; // 0.3%
    mapping(address => bool) public isTarget;

    event TargetSet(address target, bool enabled);
    event SwapFeeSet(uint16 bps);
    event PrivateSwap(address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut, uint256 fee);

    constructor(ISottoHub _hub, ISottoVault _vault, IWETH _whype) {
        hub = _hub;
        vault = _vault;
        whype = _whype;
    }

    receive() external payable {}

    modifier onlyAdmin() {
        require(msg.sender == hub.owner(), "only admin");
        _;
    }

    function setTarget(address t, bool e) external onlyAdmin {
        isTarget[t] = e;
        emit TargetSet(t, e);
    }

    function setSwapFee(uint16 bps) external onlyAdmin {
        require(bps <= 100, "fee too high");
        swapFeeBps = bps;
        emit SwapFeeSet(bps);
    }

    function onUnshield(IERC20 tokenIn, uint256 amount, bytes calldata data) external nonReentrant {
        require(msg.sender == address(vault), "only vault");
        Order memory o = abi.decode(data, (Order));
        require(isTarget[o.target], "target not allowed");
        require(!(o.nativeIn && o.nativeOut), "native in and out");
        require(!(o.nativeIn && o.usePermit2), "native in with permit2");
        require(amount <= type(uint160).max, "amount too large");

        require(vault.isTokenAllowed(address(o.tokenOut)), "token not allowed");

        // protocol fee in the input asset. Nothing about the trader is looked up: any per-account check
        // would require linking the trade to a public address.
        uint256 fee = (amount * swapFeeBps) / 10_000;
        if (fee > 0) tokenIn.safeTransfer(hub.feeRouter(), fee);
        uint256 amountIn = amount - fee;
        uint256 out = _swap(tokenIn, amountIn, o);

        o.tokenOut.forceApprove(address(vault), out);
        vault.shield(o.tokenOut, out, o.notePubkey, o.blinding, o.encryptedOutput);
        emit PrivateSwap(address(tokenIn), address(o.tokenOut), amountIn, out, fee);
    }

    function _swap(IERC20 tokenIn, uint256 amountIn, Order memory o) internal returns (uint256 out) {
        bool twoLeg = address(o.mid) != address(0);
        if (twoLeg) {
            require(isTarget[o.target2], "target not allowed");
            require(!o.nativeIn && !o.nativeOut, "two-leg orders are ERC-20 only");
            require(o.mid != tokenIn && o.mid != o.tokenOut, "bad mid");
        }
        uint256 midBefore = twoLeg ? o.mid.balanceOf(address(this)) : 0;
        uint256 outBefore = _balanceOut(o);
        uint256 inBefore = tokenIn.balanceOf(address(this));
        // native balance is measured, never assumed zero: anyone can send HYPE here (review M-1)
        uint256 nativeBefore = address(this).balance;
        bool ok;
        bytes memory ret;
        if (o.nativeIn) {
            require(address(tokenIn) == address(whype), "nativeIn needs WHYPE");
            whype.withdraw(amountIn);
            (ok, ret) = o.target.call{value: amountIn}(o.callData);
        } else if (o.usePermit2) {
            // allowance valid for this block only, cleared right after the call
            tokenIn.forceApprove(PERMIT2, amountIn);
            IPermit2(PERMIT2).approve(address(tokenIn), o.target, uint160(amountIn), uint48(block.timestamp));
            (ok, ret) = o.target.call(o.callData);
            IPermit2(PERMIT2).approve(address(tokenIn), o.target, 0, 0);
            tokenIn.forceApprove(PERMIT2, 0);
        } else {
            tokenIn.forceApprove(o.target, amountIn);
            (ok, ret) = o.target.call(o.callData);
            tokenIn.forceApprove(o.target, 0);
        }
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        if (twoLeg) SwapLeg2.run(o.mid, midBefore, o.target2, o.callData2, o.amountOffset2, o.usePermit2Leg2);
        // exact-input: nothing of the input may stay behind
        require(inBefore - tokenIn.balanceOf(address(this)) == amountIn, "partial fill");
        if (o.nativeIn) require(address(this).balance <= nativeBefore, "native leftover");

        out = _balanceOut(o) - outBefore;
        require(out >= o.minOut && out > 0, "slippage");
        if (o.nativeOut) {
            require(address(o.tokenOut) == address(whype), "nativeOut needs WHYPE");
            whype.deposit{value: out}();
        }
    }

    /// @notice Return tokens or HYPE sent here by mistake. The adapter holds nothing between transactions,
    ///         so this can never touch a user's swap.
    function rescue(address token, address to, uint256 amount) external onlyAdmin nonReentrant {
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            require(ok, "send failed");
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }

    function _balanceOut(Order memory o) internal view returns (uint256) {
        return o.nativeOut ? address(this).balance : o.tokenOut.balanceOf(address(this));
    }
}
