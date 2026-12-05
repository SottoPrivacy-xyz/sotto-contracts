// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TokenProbe} from "../contracts/periphery/TokenProbe.sol";

contract PlainToken is ERC20 {
    constructor() ERC20("Plain", "PLN") { _mint(msg.sender, 1e30); }
}

/// 5% of every transfer is burned
contract TaxToken is ERC20 {
    constructor() ERC20("Tax", "TAX") { _mint(msg.sender, 1e30); }
    function _update(address from, address to, uint256 v) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = v / 20;
            super._update(from, address(0), fee);
            v -= fee;
        }
        super._update(from, to, v);
    }
}

/// anyone can buy; only the creator can sell to the pool
contract HoneypotToken is ERC20 {
    address public creator = msg.sender;
    address public pool;
    constructor() ERC20("Honey", "HONEY") { _mint(msg.sender, 1e30); }
    function setPool(address p) external { pool = p; }
    function _update(address from, address to, uint256 v) internal override {
        require(to != pool || from == creator, "sells disabled");
        super._update(from, to, v);
    }
}

/// constant-price router: 1 wei of HYPE = 1000 tokens, both ways, paid from its own inventory
contract SimpleRouter {
    function buy(IERC20 token) external payable {
        token.transfer(msg.sender, msg.value * 1000);
    }
    function sell(IERC20 token, uint256 amount) external {
        uint256 b = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - b; // pays for what actually arrived, like an AMM
        (bool ok,) = msg.sender.call{value: received / 1000}("");
        require(ok);
    }
    receive() external payable {}
}

contract TokenProbeTest is Test {
    SimpleRouter router;
    address probeAt = address(0x1e7e);

    function setUp() public {
        router = new SimpleRouter();
        vm.deal(address(router), 1000 ether);
        // the probe is never deployed: inject its code + balance, as the scanner does with an eth_call override
        vm.etch(probeAt, type(TokenProbe).runtimeCode);
        vm.deal(probeAt, 1 ether);
    }

    function _run(IERC20 token, uint256 sellAmount) internal returns (TokenProbe.Result memory) {
        TokenProbe.Call memory b = TokenProbe.Call(address(router), abi.encodeCall(SimpleRouter.buy, (token)), 0.01 ether, address(0), 0);
        TokenProbe.Call memory s = TokenProbe.Call(address(router), abi.encodeCall(SimpleRouter.sell, (token, sellAmount)), 0, address(token), sellAmount);
        return TokenProbe(payable(probeAt)).probe(token, address(0), 0, b, s, IERC20(address(0)), 1000);
    }

    function test_plainTokenNoTax() public {
        PlainToken t = new PlainToken();
        t.transfer(address(router), 1e27);
        TokenProbe.Result memory r = _run(t, 5e18);
        assertTrue(r.buyOk && r.transferOk && r.sellOk);
        assertEq(r.bought, 10e18);
        assertEq(r.transferReceived, r.transferSent);
        assertEq(r.sold, 5e18);
        assertEq(r.sellOutNative, 0.005 ether);
    }

    function test_taxTokenMeasured() public {
        TaxToken t = new TaxToken();
        t.transfer(address(router), 1e27);
        TokenProbe.Result memory r = _run(t, 4e18);
        assertEq(r.bought, 9.5e18, "5% buy tax");
        assertEq(r.transferReceived, (r.transferSent * 95) / 100, "5% transfer tax");
        assertTrue(r.sellOk);
        assertEq(r.sold, 4e18);
        assertEq(r.sellOutNative, (4e18 * 95 / 100) / 1000, "router received 95%: sell tax visible in the payout");
    }

    function test_honeypotCannotSell() public {
        HoneypotToken t = new HoneypotToken();
        t.setPool(address(router));
        t.transfer(address(router), 1e27); // the creator seeds the pool
        TokenProbe.Result memory r = _run(t, 5e18);
        assertTrue(r.buyOk && r.transferOk);
        assertFalse(r.sellOk, "sell must fail");
        assertGt(r.sellError.length, 0);
    }

    function test_failedBuyReported() public {
        PlainToken t = new PlainToken(); // router has no inventory: buy reverts
        TokenProbe.Result memory r = _run(t, 1);
        assertFalse(r.buyOk);
        assertEq(r.bought, 0);
    }
}
