// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ISottoHub} from "./interfaces/ISottoHub.sol";

/// @title HubAdmin
/// @notice Admin access for the compliance contracts: one admin for the whole protocol, read from the hub
///         (`hub.owner()`), the same admin as the vault and the adapters.
abstract contract HubAdmin {
    /// @notice the hub this contract takes its admin from
    ISottoHub public adminHub;

    constructor(ISottoHub hub) {
        adminHub = hub;
    }

    /// @notice the protocol admin
    function owner() public view virtual returns (address) {
        return adminHub.owner();
    }

    modifier onlyOwner() {
        require(msg.sender == owner(), "not admin");
        _;
    }
}
