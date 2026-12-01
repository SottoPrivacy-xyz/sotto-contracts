// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IClPool {
    function swap(address recipient, bool zeroForOne, int256 amountSpecified, uint160 sqrtPriceLimitX96, bytes calldata data)
        external
        returns (int256 amount0, int256 amount1);
    function liquidity() external view returns (uint128);
}

/// @dev Ramses v3 (CL) factory: pools are keyed by tick spacing, not by fee tier
interface IClFactory {
    function getPool(address a, address b, int24 tickSpacing) external view returns (address);
}

struct MontraPoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

interface IMontraLaunchRouter {
    function quoteExactIn(MontraPoolKey calldata key, bool zeroForOne, uint128 amountIn) external returns (uint256);
}

/// @title MontraRouteQuoter
/// @notice Quotes for Montra launches quoted in an ERC-20 (KNTQ, MONTRA, ...) in ONE eth_call, no HTTP:
///         buy  = WHYPE -(Ramses v3, best tick spacing)-> quote token -(Montra LaunchRouter)-> launch
///         sell = launch -(Montra LaunchRouter)-> quote token -(Ramses v3, best tick spacing)-> WHYPE
///         plus the direct Ramses v3 quote of the pair. The pool key comes from Montra's LaunchLens.tokenView.
/// @dev Never deployed: the wallet runs it with eth_call and a state override that places this runtime code at a fixed
///      address (like TokenProbe). So no constructor / immutables: every
///      address is an argument. The pool quotes use the classic revert-in-callback technique (SottoV3Quoter).
contract MontraRouteQuoter {
    uint160 internal constant MIN_SQRT_RATIO_PLUS_ONE = 4295128740;
    uint160 internal constant MAX_SQRT_RATIO_MINUS_ONE = 1461446703485210103287273052203988822378723970341;
    bytes4 internal constant TOKEN_VIEW = 0x72d9d212; // LaunchLens.tokenView(address): starts with the pool key

    struct Venues {
        address lens; // Montra LaunchLens
        address launchRouter; // Montra LaunchRouter
        address clFactory; // Ramses v3 factory
        address whype;
    }

    struct Quote {
        MontraPoolKey key; // Montra pool of the launch (zero when `token` is not a Montra launch)
        address quote; // its quote token (0 = HYPE-quoted: use the direct Montra route instead)
        int24 tickSpacing; // Ramses pool of WHYPE / quote token used for the WHYPE leg
        uint256 mid; // intermediate amount (quote token)
        uint256 out; // final output (launch for a buy, WHYPE for a sell); 0 = no route
    }

    /// @notice Two-hop quote for `token` (buy: WHYPE -> token, sell: token -> WHYPE) and the direct Ramses quote
    ///         between WHYPE and `token` (`directOut` 0 when there is no pool).
    function quote(Venues calldata v, address token, bool buy, uint256 amountIn)
        external
        returns (Quote memory q, int24 directTickSpacing, uint256 directOut)
    {
        (directTickSpacing, directOut) = quoteCl(v.clFactory, buy ? v.whype : token, buy ? token : v.whype, amountIn);
        q = quoteTwoHop(v, token, buy, amountIn);
    }

    function quoteTwoHop(Venues calldata v, address token, bool buy, uint256 amountIn) public returns (Quote memory q) {
        (bool ok, bytes memory r) = v.lens.call(abi.encodeWithSelector(TOKEN_VIEW, token));
        if (!ok || r.length < 160) return q;
        MontraPoolKey memory key;
        (key.currency0, key.currency1, key.fee, key.tickSpacing, key.hooks) =
            abi.decode(r, (address, address, uint24, int24, address));
        if (key.hooks == address(0) || (key.currency0 != token && key.currency1 != token)) return q;
        q.key = key;
        q.quote = key.currency0 == token ? key.currency1 : key.currency0;
        if (q.quote == address(0) || q.quote == v.whype) return q; // HYPE-quoted: direct Montra route
        if (buy) {
            (q.tickSpacing, q.mid) = quoteCl(v.clFactory, v.whype, q.quote, amountIn);
            if (q.mid > 0) q.out = _montra(v.launchRouter, key, q.quote == key.currency0, q.mid);
        } else {
            q.mid = _montra(v.launchRouter, key, token == key.currency0, amountIn);
            if (q.mid > 0) (q.tickSpacing, q.out) = quoteCl(v.clFactory, q.quote, v.whype, q.mid);
        }
    }

    /// @notice Best exact-input quote over the factory's pools of the pair (tick spacings 1, 5, 10, 50, 100, 200)
    function quoteCl(address factory, address tokenIn, address tokenOut, uint256 amountIn)
        public
        returns (int24 tickSpacing, uint256 amountOut)
    {
        if (factory.code.length == 0 || amountIn == 0 || amountIn > uint256(type(int256).max)) return (0, 0);
        int24[6] memory spacings = [int24(1), 5, 10, 50, 100, 200];
        for (uint256 i; i < spacings.length; i++) {
            address pool;
            try IClFactory(factory).getPool(tokenIn, tokenOut, spacings[i]) returns (address p) {
                pool = p;
            } catch {}
            if (pool == address(0)) continue;
            uint256 o = quotePool(pool, tokenIn < tokenOut, amountIn);
            if (o > amountOut) (tickSpacing, amountOut) = (spacings[i], o);
        }
    }

    /// @notice Exact-input quote of one pool; 0 when the pool cannot take all of `amountIn` before its price moves 2x
    ///         (no usable route). The bounded price limit also bounds the work: swapping toward MIN / MAX_SQRT_RATIO
    ///         walks the whole tick bitmap of an empty pool (~3,700 storage reads for tick spacing 1), which made every
    ///         buy quote a ~27M-gas eth_call. A pool without liquidity at its price is not skipped: a one-sided
    ///         position just past the price still fills within the bound.
    function quotePool(address pool, bool zeroForOne, uint256 amountIn) public returns (uint256 amountOut) {
        uint160 limit = _priceLimit(pool, zeroForOne);
        if (limit == 0) return 0;
        try IClPool(pool).swap(address(this), zeroForOne, int256(amountIn), limit, abi.encode(pool)) {}
        catch (bytes memory reason) {
            if (reason.length != 64) return 0; // pool reverted for another reason
            (uint256 out, uint256 paid) = abi.decode(reason, (uint256, uint256));
            if (paid < amountIn) return 0; // stopped at the price limit: cannot fill amountIn
            amountOut = out;
        }
    }

    /// @dev sqrt price limit for a 2x price move from the pool's current price (0 = no usable price)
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

    /// @dev reverts with (amount out, amount paid in) so quotePool can tell a full fill from one cut by the limit
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external view {
        require(msg.sender == abi.decode(data, (address)), "bad pool");
        uint256 out = amount0Delta < 0 ? uint256(-amount0Delta) : amount1Delta < 0 ? uint256(-amount1Delta) : 0;
        uint256 paid = amount0Delta > 0 ? uint256(amount0Delta) : amount1Delta > 0 ? uint256(amount1Delta) : 0;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, out)
            mstore(add(ptr, 32), paid)
            revert(ptr, 64)
        }
    }

    function _montra(address router, MontraPoolKey memory key, bool zeroForOne, uint256 amountIn) internal returns (uint256) {
        if (amountIn > type(uint128).max || router.code.length == 0) return 0;
        try IMontraLaunchRouter(router).quoteExactIn(key, zeroForOne, uint128(amountIn)) returns (uint256 out) {
            return out;
        } catch {
            return 0;
        }
    }
}
