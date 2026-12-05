// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {SottoV3Quoter, IUniswapV3Factory, IUniswapV3Pool} from "../../contracts/periphery/SottoV3Quoter.sol";

/// The SottoV3Quoter before the bounded price limit (swap toward MIN / MAX_SQRT_RATIO), kept as the reference. It also
/// reports the pool's sqrt price before and after the quoted swap (v3 writes slot0 before the callback).
contract UnboundedV3Quoter {
    uint160 internal constant MIN_SQRT_RATIO_PLUS_ONE = 4295128740;
    uint160 internal constant MAX_SQRT_RATIO_MINUS_ONE = 1461446703485210103287273052203988822378723970341;
    IUniswapV3Factory public immutable factory;

    constructor(IUniswapV3Factory _factory) {
        factory = _factory;
    }

    function quoteExactInputSingle(address tokenIn, address tokenOut, uint24 fee, uint256 amountIn)
        public
        returns (uint256 amountOut, uint256 priceBefore, uint256 priceAfter)
    {
        address pool = factory.getPool(tokenIn, tokenOut, fee);
        if (pool == address(0)) return (0, 0, 0);
        priceBefore = _sqrtPrice(pool);
        bool zeroForOne = tokenIn < tokenOut;
        try IUniswapV3Pool(pool).swap(
            address(this), zeroForOne, int256(amountIn), zeroForOne ? MIN_SQRT_RATIO_PLUS_ONE : MAX_SQRT_RATIO_MINUS_ONE, abi.encode(pool)
        ) {} catch (bytes memory reason) {
            if (reason.length != 64) return (0, priceBefore, 0);
            (amountOut, priceAfter) = abi.decode(reason, (uint256, uint256));
        }
    }

    function _sqrtPrice(address pool) internal view returns (uint256 p) {
        (, bytes memory r) = pool.staticcall(abi.encodeWithSelector(0x3850c7bd)); // slot0()
        assembly {
            p := and(mload(add(r, 32)), 0xffffffffffffffffffffffffffffffffffffffff)
        }
    }

    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external view {
        require(msg.sender == abi.decode(data, (address)), "bad pool");
        uint256 out = uint256(-(amount0Delta < 0 ? amount0Delta : amount1Delta));
        uint256 after_ = _sqrtPrice(msg.sender);
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, out)
            mstore(add(ptr, 32), after_)
            revert(ptr, 64)
        }
    }
}

/// SottoV3Quoter on an Elysium mainnet fork: the same quote as the unbounded reference whenever the pool fills the
/// amount within a 2x price move; 0 exactly where the reference had to move the price further (thin meme pools, or
/// WHYPE/USDC 0.05% and 0.3%, which have no liquidity at their price: the reference walks their whole tick bitmap).
///
/// Local only, skipped unless FORK_RPC is set, e.g.
///   anvil --fork-url https://rpc.elysium.kinetiq.xyz --port 48545
///   FORK_RPC=http://<anvil-host>:48545 forge test --match-contract SottoV3QuoterFork -vv
contract SottoV3QuoterForkTest is Test {
    address constant FACTORY = 0x1707327F626496A7b5b3872e7E4d2879Df7d7a9f;
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant USDC = 0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65;

    bool on;
    SottoV3Quoter quoter;
    UnboundedV3Quoter ref;
    uint256 same;
    uint256 refused;

    function setUp() public {
        string memory rpc = vm.envOr("FORK_RPC", string(""));
        if (bytes(rpc).length == 0) return;
        on = true;
        vm.createSelectFork(rpc);
        quoter = new SottoV3Quoter(IUniswapV3Factory(FACTORY));
        ref = new UnboundedV3Quoter(IUniswapV3Factory(FACTORY));
    }

    function _tokens() internal pure returns (address[7] memory t) {
        t = [
            USDC,
            0x98A3ed8792ed5e856A2657E7db51C9B6a628353e, // PEAK, 0.3%
            0x6e892Bc40A199ddbAa2119c539E03DAeC28F5a7f, // USER, 0.05%
            0x4F4D7eb741e37E238725F616d6caFfEd694522B0, // HYPEJAK, 0.3%
            0xd9218d7570B577dE77f2a10ca99697B99169C7bB, // KNTQ (v3 token), 1%
            0x2F6DB44D8C3BA58a6783D04a7Cc3bed0c136441a, // AGRO, 1%
            0xED1a732f9A66E1600fBBBe45b5F6Ce417A81A793 // MONTRA (v3 token), 1%
        ];
    }

    /// the bounded quote equals the reference, or is 0 exactly when the reference moved the price more than 2x
    function _check(address tokenIn, address tokenOut, uint24 fee, uint256 amountIn) internal returns (uint256 n) {
        n = quoter.quoteExactInputSingle(tokenIn, tokenOut, fee, amountIn);
        (uint256 o, uint256 before, uint256 after_) = ref.quoteExactInputSingle(tokenIn, tokenOut, fee, amountIn);
        if (n == o) {
            if (n > 0) same++;
            return n;
        }
        assertEq(n, 0, "a bounded quote differs from the unbounded one");
        // the sqrt price moved by more than sqrt(2) (1e8 fixed point, 1e-8 slack for the rounded limit)
        bool moved = after_ * 100_000_000 > before * 141_421_357 || after_ * 100_000_000 < before * 70_710_677;
        assertTrue(moved, "refused although the reference stayed within a 2x price move");
        refused++;
    }

    function test_fork_v3_sameQuotesAsUnbounded() public {
        if (!on) vm.skip(true);
        address[7] memory toks = _tokens();
        uint256[3] memory amts = [uint256(0.01 ether), 1 ether, 20 ether];
        uint24[4] memory fees = [uint24(100), 500, 3000, 10000];
        for (uint256 i; i < toks.length; i++) {
            for (uint256 j; j < amts.length; j++) {
                // buy: WHYPE -> token, then sell what the best tier gave back
                uint256 best;
                for (uint256 k; k < 4; k++) {
                    uint256 n = _check(WHYPE, toks[i], fees[k], amts[j]);
                    if (n > best) best = n;
                }
                if (best == 0) continue;
                for (uint256 k; k < 4; k++) _check(toks[i], WHYPE, fees[k], best);
            }
        }
        console2.log("identical non-zero quotes", same);
        console2.log("refused: the reference moved the price more than 2x", refused);
        assertGt(same, 10, "quotes unchanged");
    }

    function test_fork_v3_emptyPools_quotedCheaply() public {
        if (!on) vm.skip(true);
        uint24[4] memory fees = [uint24(100), 500, 3000, 10000];
        uint256 g = gasleft();
        for (uint256 k; k < 4; k++) ref.quoteExactInputSingle(WHYPE, USDC, fees[k], 2 ether);
        uint256 gOld = g - gasleft();
        g = gasleft();
        (, uint256[4] memory n) = quoter.quoteAllTiers(WHYPE, USDC, 2 ether);
        uint256 gNew = g - gasleft();
        console2.log("WHYPE -> USDC, four fee tiers, gas: unbounded", gOld, "bounded", gNew);
        for (uint256 k; k < 4; k++) assertEq(n[k], _check(WHYPE, USDC, fees[k], 2 ether));
        assertLt(gNew, 1_000_000, "four fee tiers in < 1M gas");
        // more than any pool can take within a 2x price move: no route, never a partial fill priced as a full one
        (, n) = quoter.quoteAllTiers(WHYPE, USDC, 10_000_000 ether);
        for (uint256 k; k < 4; k++) assertEq(n[k], 0);
    }
}
