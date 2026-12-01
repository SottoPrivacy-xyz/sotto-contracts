// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {HubAdmin} from "./HubAdmin.sol";
import {ISottoHub} from "./interfaces/ISottoHub.sol";

/// @title SanctionsList
/// @notice On-chain copy of the sanctioned crypto addresses published by OFAC (SDN list, "Digital Currency Address -
///         ETH" and the other EVM entries), for chains without a Chainalysis sanctions oracle (Elysium has none).
///         Same read interface as the Chainalysis oracle (`isSanctioned`), so
///         ComplianceGuard can use either.
///
///         Fed by KEEPERS (a dedicated key that syncs the published OFAC list); the protocol admin adds and removes
///         keepers. Only deposits are screened: nothing here can block a withdrawal or move funds.
contract SanctionsList is HubAdmin {
    mapping(address => bool) internal _sanctioned;
    mapping(address => bool) public isKeeper;
    uint256 public count;
    /// @notice hash of the source list the last update was computed from (sorted lowercase addresses)
    bytes32 public sourceHash;
    uint64 public updatedAt;

    event SanctionedAddressesAdded(address[] addrs);
    event SanctionedAddressesRemoved(address[] addrs);
    event KeeperSet(address indexed keeper, bool enabled);
    event SourceUpdated(bytes32 sourceHash, uint256 count);

    modifier onlyKeeper() {
        require(isKeeper[msg.sender] || msg.sender == owner(), "not keeper");
        _;
    }

    constructor(ISottoHub hub) HubAdmin(hub) {}

    function isSanctioned(address addr) external view returns (bool) {
        return _sanctioned[addr];
    }

    /// @notice Chainalysis-compatible alias
    function isSanctionedVerbose(address addr) external view returns (bool) {
        return _sanctioned[addr];
    }

    function addToSanctionsList(address[] calldata addrs) external onlyKeeper {
        for (uint256 i; i < addrs.length; i++) {
            if (!_sanctioned[addrs[i]]) {
                _sanctioned[addrs[i]] = true;
                count++;
            }
        }
        updatedAt = uint64(block.timestamp);
        emit SanctionedAddressesAdded(addrs);
    }

    function removeFromSanctionsList(address[] calldata addrs) external onlyKeeper {
        for (uint256 i; i < addrs.length; i++) {
            if (_sanctioned[addrs[i]]) {
                _sanctioned[addrs[i]] = false;
                count--;
            }
        }
        updatedAt = uint64(block.timestamp);
        emit SanctionedAddressesRemoved(addrs);
    }

    /// @notice record which published list the current state matches (for monitoring)
    function setSourceHash(bytes32 h) external onlyKeeper {
        sourceHash = h;
        updatedAt = uint64(block.timestamp);
        emit SourceUpdated(h, count);
    }

    function setKeeper(address keeper, bool enabled) external onlyOwner {
        isKeeper[keeper] = enabled;
        emit KeeperSet(keeper, enabled);
    }
}
