// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Test.sol";
import {SottoTestBase} from "../utils/SottoTestBase.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {VaultSwapAdapter} from "../../contracts/vault/VaultSwapAdapter.sol";
import {IWETH} from "../../contracts/interfaces/IExternal.sol";
import {ISottoVault} from "../../contracts/interfaces/ISotto.sol";
import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";
import {MontraRouteQuoter, MontraPoolKey, IClFactory, IClPool} from "../../contracts/periphery/MontraRouteQuoter.sol";
import {TwoLegMockVault} from "../TwoLegSwap.t.sol";

interface IRamsesRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        int24 tickSpacing;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function exactInputSingle(ExactInputSingleParams calldata p) external payable returns (uint256);
}

interface ILaunchRouter {
    struct ExactIn {
        MontraPoolKey key;
        bool zeroForOne;
        uint128 amountIn;
        uint128 minAmountOut;
        address recipient;
        uint256 deadline;
    }

    function swapExactIn(ExactIn calldata s) external payable returns (uint256);
}

/// Real two-hop buys and sells of KNTQ- and MONTRA-quoted Montra launches through VaultSwapAdapter on an Elysium
/// mainnet fork (Ramses v3 SwapRouter + Montra LaunchRouter, the real Montra hook). The vault side is the
/// TwoLegMockVault (it unshields to the adapter and takes the shield): the adapter code path is the production one.
///
/// Local only, skipped unless FORK_RPC is set, e.g.
///   anvil --fork-url https://rpc.elysium.kinetiq.xyz --port 48545 --compute-units-per-second 30
///   FORK_RPC=http://<anvil-host>:48545 forge test --match-contract MontraTwoHopFork -vv
contract MontraTwoHopForkTest is SottoTestBase {
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant RAMSES_ROUTER = 0x0B4478e810D48B5882D4019D435A2f864Bab4F39;
    address constant RAMSES_FACTORY = 0x29cd8852FF040CfE74fb20277A121eD1293AFb41;
    address constant LAUNCH_ROUTER = 0xc6E9a8E1a99023B67067B8A3605403b8d7B3A157;
    address constant LENS = 0xb4c202910C40C3A83F6C55683460790AaEc487d4;
    address constant KNTQ = 0xe45a355d9e9cAd2aD85F2d03E3eE3102A036acF0;
    address constant MONTRA = 0x063F7Cc5339f92a5FD7BaF3D22233044FdA1F327;
    // KNTQ-quoted launch (currency0 = launch), MONTRA-quoted launches (currency0 = MONTRA), one with no trades yet
    address constant KAI = 0x47d8D66f84F1cA6466a201822aa59471f568e499;
    address constant IMG = 0x50406a751c7daF490b38E4cA118243C2e3b6FaFc;
    address constant HVNM = 0x30408d074Fb993915176cbb758C1f1EE671B6326;

    uint256 constant RAMSES_AMOUNT_OFFSET = 4 + 5 * 32; // = client library RAMSES_AMOUNT_IN_OFFSET
    uint256 constant LAUNCH_AMOUNT_OFFSET = 4 + 6 * 32; // = client library LAUNCH_ROUTER_AMOUNT_IN_OFFSET

    bool on;
    TwoLegMockVault vault;
    VaultSwapAdapter adapter;
    MontraRouteQuoter quoter;
    MontraRouteQuoter.Venues venues;

    function setUp() public {
        string memory rpc = vm.envOr("FORK_RPC", string(""));
        if (bytes(rpc).length == 0) return;
        on = true;
        vm.createSelectFork(rpc);
        vault = new TwoLegMockVault();
        adapter = new VaultSwapAdapter(
            ISottoHub(_testHub()), ISottoVault(address(vault)), IWETH(WHYPE)
        );
        quoter = new MontraRouteQuoter();
        venues = MontraRouteQuoter.Venues(LENS, LAUNCH_ROUTER, RAMSES_FACTORY, WHYPE);
        // test deployment: the Ramses router and the Montra launch router allowed as swap targets
        targetHolder = address(adapter);
        _allowTarget(RAMSES_ROUTER);
        _allowTarget(LAUNCH_ROUTER);
        deal(WHYPE, address(vault), 100 ether);
    }

    // ------------------------------------------------------------ order building (mirrors client/src/montraRoutes.ts)

    function _ramses(address tIn, address tOut, int24 ts, uint256 amountIn, uint256 minOut) internal view returns (bytes memory) {
        return abi.encodeCall(
            IRamsesRouter.exactInputSingle,
            (IRamsesRouter.ExactInputSingleParams(tIn, tOut, ts, address(adapter), block.timestamp + 60, amountIn, minOut, 0))
        );
    }

    function _montra(MontraPoolKey memory key, bool zeroForOne, uint256 amountIn, uint256 minOut) internal view returns (bytes memory) {
        return abi.encodeCall(
            ILaunchRouter.swapExactIn,
            (ILaunchRouter.ExactIn(key, zeroForOne, uint128(amountIn), uint128(minOut), address(adapter), block.timestamp + 60))
        );
    }

    function _order(MontraRouteQuoter.Quote memory q, address token, bool buy, uint256 net, uint256 minOut)
        internal
        view
        returns (VaultSwapAdapter.Order memory o)
    {
        uint256 midMin = (q.mid * minOut) / q.out;
        bool quoteIs0 = q.key.currency0 == q.quote;
        o.mid = IERC20(q.quote);
        o.minOut = minOut;
        o.notePubkey = 1;
        if (buy) {
            o.target = RAMSES_ROUTER;
            o.callData = _ramses(WHYPE, q.quote, q.tickSpacing, net, midMin);
            o.target2 = LAUNCH_ROUTER;
            o.callData2 = _montra(q.key, quoteIs0, 0, minOut);
            o.amountOffset2 = LAUNCH_AMOUNT_OFFSET;
            o.tokenOut = IERC20(token);
        } else {
            o.target = LAUNCH_ROUTER;
            o.callData = _montra(q.key, !quoteIs0, net, midMin);
            o.target2 = RAMSES_ROUTER;
            o.callData2 = _ramses(q.quote, WHYPE, q.tickSpacing, 0, minOut);
            o.amountOffset2 = RAMSES_AMOUNT_OFFSET;
            o.tokenOut = IERC20(WHYPE);
        }
    }

    function _net(uint256 a) internal pure returns (uint256) {
        return a - (a * 30) / 10_000;
    }

    /// buy `amount` WHYPE of `token` and sell everything back, both through the two-leg adapter path
    function _roundTrip(string memory name, address token, address expectQuote, uint256 amount) internal {
        console2.log(name);
        uint256 bought = _swap(token, expectQuote, true, amount);
        _swap(token, expectQuote, false, bought); // sell all of it back
    }

    function _swap(address token, address expectQuote, bool buy, uint256 amount) internal returns (uint256 got) {
        MontraRouteQuoter.Quote memory q = quoter.quoteTwoHop(venues, token, buy, _net(amount));
        assertEq(q.quote, expectQuote, "quote token");
        assertGt(q.out, 0, "no quote");
        uint256 minOut = (q.out * 99) / 100;
        bytes memory data = abi.encode(_order(q, token, buy, _net(amount), minOut));
        uint256 g0 = gasleft();
        vault.unshield(adapter, IERC20(buy ? WHYPE : token), amount, data);
        uint256 gasUsed = g0 - gasleft();
        address shielded;
        (shielded, got,) = vault.last();
        assertEq(shielded, buy ? token : WHYPE);
        assertGe(got, minOut);
        _assertEmpty(token, q.quote);
        console2.log(buy ? "  BUY  in (WHYPE wei)        " : "  SELL in (launch wei)       ", amount);
        console2.log("       intermediate quoted   ", q.mid);
        console2.log("       out quoted            ", q.out);
        console2.log("       out received          ", got);
        console2.log("       gas (adapter path)    ", gasUsed);
    }

    function _assertEmpty(address token, address mid) internal view {
        assertEq(IERC20(WHYPE).balanceOf(address(adapter)), 0, "WHYPE left");
        assertEq(IERC20(token).balanceOf(address(adapter)), 0, "launch left");
        assertEq(IERC20(mid).balanceOf(address(adapter)), 0, "intermediate left");
        assertEq(IERC20(WHYPE).allowance(address(adapter), RAMSES_ROUTER), 0);
        assertEq(IERC20(mid).allowance(address(adapter), LAUNCH_ROUTER), 0);
        assertEq(IERC20(mid).allowance(address(adapter), RAMSES_ROUTER), 0);
        assertEq(IERC20(token).allowance(address(adapter), LAUNCH_ROUTER), 0);
    }

    // ------------------------------------------------------------ tests

    function test_fork_kntqQuotedLaunch_buyAndSell() public {
        if (!on) vm.skip(true);
        _roundTrip("KAI (KNTQ-quoted): WHYPE -Ramses-> KNTQ -Montra-> KAI and back", KAI, KNTQ, 1 ether);
    }

    function test_fork_montraQuotedLaunch_buyAndSell() public {
        if (!on) vm.skip(true);
        _roundTrip("IMG (MONTRA-quoted): WHYPE -Ramses-> MONTRA -Montra-> IMG and back", IMG, MONTRA, 1 ether);
    }

    function test_fork_montraQuotedLaunch_withoutTrades_buyAndSell() public {
        if (!on) vm.skip(true);
        // a launch nobody has traded yet (no Kyber route possible): first buy through the adapter
        _roundTrip("HVNM (MONTRA-quoted, no trades yet)", HVNM, MONTRA, 0.1 ether);
    }

    function test_fork_montraToken_isKntqQuoted() public {
        if (!on) vm.skip(true);
        _roundTrip("MONTRA itself (KNTQ-quoted launch)", MONTRA, KNTQ, 1 ether);
    }

    function test_fork_quoterMatchesExecution_exactly() public {
        if (!on) vm.skip(true);
        uint256 amount = 0.5 ether;
        MontraRouteQuoter.Quote memory q = quoter.quoteTwoHop(venues, KAI, true, _net(amount));
        vault.unshield(adapter, IERC20(WHYPE), amount, abi.encode(_order(q, KAI, true, _net(amount), q.out)));
        (, uint256 bought,) = vault.last();
        assertEq(bought, q.out, "same block: the quote is exact");
    }

    function test_fork_emptyAndThinPools_quotedCheaply() public {
        if (!on) vm.skip(true);
        // WHYPE / KNTQ also has a tick-spacing-1 pool without liquidity at its price. Quoting toward MIN_SQRT_RATIO
        // walked its whole tick bitmap (~27M gas per buy quote, many minutes on a fork); now the walk stops at a 2x
        // price move (~27 bitmap words) and the quote is 0.
        address empty = IClFactory(RAMSES_FACTORY).getPool(WHYPE, KNTQ, 1);
        if (empty != address(0) && IClPool(empty).liquidity() == 0) {
            uint256 g0 = gasleft();
            assertEq(quoter.quotePool(empty, WHYPE < KNTQ, 1 ether), 0);
            assertLt(g0 - gasleft(), 500_000, "empty pool: bounded walk (was ~27M)");
        }
        uint256 g = gasleft();
        (int24 ts, uint256 out) = quoter.quoteCl(RAMSES_FACTORY, WHYPE, KNTQ, 1 ether);
        assertEq(ts, 50);
        assertGt(out, 0);
        assertLt(g - gasleft(), 1_000_000, "every tick spacing quoted in < 1M gas");
        // more than the pools can take within a 2x price move: no route, never a partial fill priced as a full one
        (, uint256 huge) = quoter.quoteCl(RAMSES_FACTORY, WHYPE, KNTQ, 10_000_000 ether);
        assertEq(huge, 0);
    }

    function test_fork_slippageBoundHolds() public {
        if (!on) vm.skip(true);
        uint256 amount = 0.5 ether;
        MontraRouteQuoter.Quote memory q = quoter.quoteTwoHop(venues, KAI, true, _net(amount));
        VaultSwapAdapter.Order memory o = _order(q, KAI, true, _net(amount), q.out);
        o.minOut = q.out + 1; // adapter's own bound (the router got the quoted minimum)
        vm.expectRevert("slippage");
        vault.unshield(adapter, IERC20(WHYPE), amount, abi.encode(o));
    }
}
