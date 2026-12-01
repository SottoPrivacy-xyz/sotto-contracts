// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IWETH} from "../interfaces/IExternal.sol";
import {ISottoAdapter} from "../interfaces/ISotto.sol";
import {ISottoHub} from "../interfaces/ISottoHub.sol";

/// @title SessionFundingAdapter: withdraw WHYPE from the vault as NATIVE HYPE ("Fast mode" sessions)
/// @notice A fresh session address that receives only WHYPE cannot pay gas for its first transaction. Withdrawing
///         through this adapter (extData.recipient = adapter, adapterData = abi.encode(to)) unwraps the WHYPE and
///         sends native HYPE to `to`, so a session is usable right away without any public top-up that would link it.
///         Charges the same unshield fee as a direct vault withdrawal (hub.unshieldFee, capped at 1%, bounded gas),
///         so it is not a way around the protocol fee. Holds nothing between transactions.
contract SessionFundingAdapter is ISottoAdapter, ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant MAX_FEE_BPS = 100; // same cap as SottoVault.MAX_UNSHIELD_FEE_BPS
    uint256 internal constant FEE_QUERY_GAS = 300_000;

    ISottoHub public immutable hub;
    address public immutable vault;
    IWETH public immutable whype;

    event SessionFunded(address indexed to, uint256 amount, uint256 fee);

    constructor(ISottoHub _hub, address _vault, IWETH _whype) {
        hub = _hub;
        vault = _vault;
        whype = _whype;
    }

    receive() external payable {
        require(msg.sender == address(whype), "only WHYPE");
    }

    function onUnshield(IERC20 token, uint256 amount, bytes calldata data) external nonReentrant {
        require(msg.sender == vault, "only vault");
        require(address(token) == address(whype), "WHYPE only");
        address to = abi.decode(data, (address));
        require(to != address(0), "no recipient");

        uint256 fee = _fee(to, amount);
        if (fee > 0) token.safeTransfer(hub.feeRouter(), fee);
        uint256 net = amount - fee;
        whype.withdraw(net);
        (bool ok,) = to.call{value: net}("");
        require(ok, "send failed");
        emit SessionFunded(to, net, fee);
    }

    function _fee(address to, uint256 amount) internal view returns (uint256 fee) {
        try hub.unshieldFee{gas: FEE_QUERY_GAS}(to, amount) returns (uint256 f) {
            fee = f;
        } catch {
            return 0;
        }
        uint256 cap = (amount * MAX_FEE_BPS) / 10_000;
        if (fee > cap) fee = cap;
    }
}
