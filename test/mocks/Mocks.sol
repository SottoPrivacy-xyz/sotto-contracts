// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract MockERC20 is ERC20 {
    constructor(string memory n, string memory s) ERC20(n, s) {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}

/// @dev Pays 2x the input in tokenOut. Pulls whatever the caller approved of `tokenIn`.
contract MockRouter {
    IERC20 public tokenIn;

    function setTokenIn(IERC20 t) external {
        tokenIn = t;
    }

    function swap(address, address tokenOut, uint256) external {
        uint256 amt = tokenIn.allowance(msg.sender, address(this));
        tokenIn.transferFrom(msg.sender, address(this), amt);
        MockERC20(tokenOut).mint(msg.sender, amt * 2);
    }
}

/// @dev WETH9-style wrapped HYPE
contract MockWHYPE is ERC20 {
    constructor() ERC20("Wrapped HYPE", "WHYPE") {}

    receive() external payable {
        _mint(msg.sender, msg.value);
    }

    function deposit() external payable {
        _mint(msg.sender, msg.value);
    }

    function withdraw(uint256 v) external {
        _burn(msg.sender, v);
        (bool ok,) = msg.sender.call{value: v}("");
        require(ok, "send failed");
    }
}

/// @dev Minimal Permit2 AllowanceTransfer (approve with expiry + transferFrom by spender)
contract MockPermit2 {
    struct A {
        uint160 amount;
        uint48 expiration;
    }

    mapping(address => mapping(address => mapping(address => A))) public allowance; // owner => token => spender

    function approve(address token, address spender, uint160 amount, uint48 expiration) external {
        allowance[msg.sender][token][spender] = A(amount, expiration);
    }

    function transferFrom(address from, address to, uint160 amount, address token) external {
        A storage a = allowance[from][token][msg.sender];
        require(block.timestamp <= a.expiration, "AllowanceExpired");
        require(a.amount >= amount, "InsufficientAllowance");
        a.amount -= amount;
        IERC20(token).transferFrom(from, to, amount);
    }
}

/// @dev Universal-Router-style target: pulls ERC-20 input through Permit2, pays 2x tokenOut
contract MockPermitRouter {
    IERC20 public tokenIn;
    MockPermit2 constant P2 = MockPermit2(0x000000000022D473030F116dDEE9F6B43aC78BA3);

    function setTokenIn(IERC20 t) external {
        tokenIn = t;
    }

    function swap(address, address tokenOut, uint256) external {
        (uint160 amt,) = P2.allowance(msg.sender, address(tokenIn), address(this));
        P2.transferFrom(msg.sender, address(this), amt, address(tokenIn));
        MockERC20(tokenOut).mint(msg.sender, uint256(amt) * 2);
    }
}

/// @dev Exact-input router for two-leg orders (Ramses `exactInputSingle` / Montra `swapExactIn` stand-in):
///      pulls exactly `amountIn` (or `pullBps` of it, to simulate a partial fill) with transferFrom and mints
///      `amountIn * num / den` of tokenOut to `recipient`. `amountIn` is the 3rd word: calldata offset 4 + 2 * 32 = 68.
contract MockExactInRouter {
    uint256 public num = 2;
    uint256 public den = 1;
    uint256 public pullBps = 10_000;
    address public reenterTarget;
    bytes public reenterData;

    function setRate(uint256 n, uint256 d) external {
        (num, den) = (n, d);
    }

    function setPullBps(uint256 b) external {
        pullBps = b;
    }

    function setReenter(address t, bytes calldata d) external {
        (reenterTarget, reenterData) = (t, d);
    }

    function swapExactIn(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut, address recipient)
        external
        returns (uint256 out)
    {
        if (reenterTarget != address(0)) {
            (bool ok, bytes memory ret) = reenterTarget.call(reenterData);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        IERC20(tokenIn).transferFrom(msg.sender, address(this), (amountIn * pullBps) / 10_000);
        out = (amountIn * num) / den;
        require(out >= minOut, "router: too little received");
        MockERC20(tokenOut).mint(recipient, out);
    }
}

/// @dev Universal-Router-style exact-input target for leg 2: pulls exactly `amountIn` through Permit2, mints
///      `amountIn * 2` of tokenOut to `recipient`. `amountIn` is the 3rd word (offset 68).
contract MockPermit2ExactInRouter {
    MockPermit2 constant P2 = MockPermit2(0x000000000022D473030F116dDEE9F6B43aC78BA3);

    function swapExactIn(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut, address recipient) external {
        P2.transferFrom(msg.sender, address(this), uint160(amountIn), tokenIn);
        require(amountIn * 2 >= minOut, "router: too little received");
        MockERC20(tokenOut).mint(recipient, amountIn * 2);
    }
}
