// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUniswapV3Pool {
    function swap(address recipient, bool zeroForOne, int256 amountSpecified, uint160 sqrtPriceLimitX96, bytes calldata data)
        external
        returns (int256 amount0, int256 amount1);
}

interface IUniswapV3Factory {
    function getPool(address a, address b, uint24 fee) external view returns (address);
}

/// @title SottoV3Quoter
/// @notice Exact-input quotes for Uniswap v3 pools (Elysium's official QuoterV2 address is not published yet).
///         Same technique as Uniswap's Quoter: start the swap, read the result in the callback, revert with it.
///         Call with eth_call only. The swap may move the price at most 2x: a pool that cannot fill `amountIn`
///         within that quotes 0 (no usable route). Swapping toward MIN / MAX_SQRT_RATIO instead walks the whole tick
///         bitmap of an empty pool (thousands of storage reads, millions of gas per quote).
contract SottoV3Quoter {
    uint160 internal constant MIN_SQRT_RATIO_PLUS_ONE = 4295128740;
    uint160 internal constant MAX_SQRT_RATIO_MINUS_ONE = 1461446703485210103287273052203988822378723970341;

    IUniswapV3Factory public immutable factory;

    constructor(IUniswapV3Factory _factory) {
        factory = _factory;
    }

    function quoteExactInputSingle(address tokenIn, address tokenOut, uint24 fee, uint256 amountIn)
        public
        returns (uint256 amountOut)
    {
        address pool = factory.getPool(tokenIn, tokenOut, fee);
        if (pool == address(0)) return 0;
        if (amountIn == 0 || amountIn > uint256(type(int256).max)) return 0;
        bool zeroForOne = tokenIn < tokenOut;
        uint160 limit = _priceLimit(pool, zeroForOne);
        if (limit == 0) return 0;
        try IUniswapV3Pool(pool).swap(address(this), zeroForOne, int256(amountIn), limit, abi.encode(pool)) {}
        catch (bytes memory reason) {
            if (reason.length != 64) return 0; // pool reverted for another reason
            (uint256 out, uint256 paid) = abi.decode(reason, (uint256, uint256));
            if (paid < amountIn) return 0; // stopped at the price limit: cannot fill amountIn
            amountOut = out;
        }
    }

    /// @dev sqrt price limit for a 2x price move from the pool's current price (0 = no usable price). A pool without
    ///      liquidity at its price is not skipped: a one-sided launch position just past the price still fills.
    function _priceLimit(address pool, bool zeroForOne) internal view returns (uint160) {
        (bool ok, bytes memory r) = pool.staticcall(abi.encodeWithSelector(0x3850c7bd)); // slot0(): sqrtPriceX96 first
        if (!ok || r.length < 32) return 0;
        uint256 p;
        assembly {
            p := and(mload(add(r, 32)), 0xffffffffffffffffffffffffffffffffffffffff)
        }
        if (p <= MIN_SQRT_RATIO_PLUS_ONE || p >= MAX_SQRT_RATIO_MINUS_ONE) return 0;
        if (zeroForOne) {
            uint256 lo = (p * 70_710_678) / 100_000_000; // price / 2
            return lo > MIN_SQRT_RATIO_PLUS_ONE ? uint160(lo) : MIN_SQRT_RATIO_PLUS_ONE;
        }
        uint256 hi = (p * 141_421_356) / 100_000_000; // price x 2
        return hi < MAX_SQRT_RATIO_MINUS_ONE ? uint160(hi) : MAX_SQRT_RATIO_MINUS_ONE;
    }

    /// @notice Quotes every fee tier at once: amounts[i] for fees[i] (0 = no pool / no liquidity)
    function quoteAllTiers(address tokenIn, address tokenOut, uint256 amountIn) external returns (uint24[4] memory fees, uint256[4] memory amounts) {
        fees = [uint24(100), 500, 3000, 10000];
        for (uint256 i; i < 4; i++) {
            amounts[i] = quoteExactInputSingle(tokenIn, tokenOut, fees[i], amountIn);
        }
    }

    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external view {
        require(msg.sender == abi.decode(data, (address)), "bad pool");
        // (amount out, amount paid in): quoteExactInputSingle tells a full fill from one cut by the price limit
        uint256 out = amount0Delta < 0 ? uint256(-amount0Delta) : amount1Delta < 0 ? uint256(-amount1Delta) : 0;
        uint256 paid = amount0Delta > 0 ? uint256(amount0Delta) : amount1Delta > 0 ? uint256(amount1Delta) : 0;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, out)
            mstore(add(ptr, 32), paid)
            revert(ptr, 64)
        }
    }
}
