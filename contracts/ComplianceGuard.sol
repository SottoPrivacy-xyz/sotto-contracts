// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {HubAdmin} from "./HubAdmin.sol";
import {IComplianceGuard} from "./interfaces/ISotto.sol";
import {ISottoHub} from "./interfaces/ISottoHub.sol";

/// @dev Chainalysis-compatible sanctions oracle interface (deployed on many EVM chains).
interface ISanctionsList {
    function isSanctioned(address addr) external view returns (bool);
}

/// @title ComplianceGuard
/// @notice Screens depositors before funds enter the Sotto vault. Combines:
///         1) a denylist fed by the Sotto screening service (OFAC SDN, known exploit/hack addresses), and
///         2) a sanctions oracle: the Chainalysis oracle where it exists, on Elysium our SanctionsList (OFAC SDN
///            crypto addresses, fed by a keeper).
///         Withdrawals are never blocked here: funds already in the pool can always leave.
contract ComplianceGuard is IComplianceGuard, HubAdmin {
    mapping(address => bool) public denied;
    mapping(address => bool) public isReporter;
    ISanctionsList public sanctionsOracle;
    /// @notice Closed-beta / canary mode: only allowlisted depositors may shield
    bool public allowlistOnly;
    mapping(address => bool) public allowlisted;

    event Denied(address indexed account, bool denied, string reason);
    event ReporterSet(address indexed reporter, bool enabled);
    event SanctionsOracleSet(address oracle);
    event AllowlistOnly(bool enabled);
    event Allowlisted(address indexed account, bool allowed);

    modifier onlyReporter() {
        require(isReporter[msg.sender] || msg.sender == owner(), "not reporter");
        _;
    }

    constructor(ISottoHub hub) HubAdmin(hub) {}

    uint256 internal constant ORACLE_GAS = 100_000;

    /// @notice Deposit screening only. With a sanctions oracle set, a deposit is refused when the oracle says the
    ///         address is sanctioned OR when the oracle cannot answer (fail closed: a broken oracle pauses deposits,
    ///         never withdrawals). The pool reads nothing else from here, so no setting here can block an exit.
    function isAllowed(address account) external view returns (bool) {
        if (denied[account]) return false;
        if (allowlistOnly && !allowlisted[account]) return false;
        if (address(sanctionsOracle) != address(0)) {
            try sanctionsOracle.isSanctioned{gas: ORACLE_GAS}(account) returns (bool s) {
                if (s) return false;
            } catch {
                return false;
            }
        }
        return true;
    }

    /// @notice true if the configured oracle lists `account` (false if there is no oracle or it cannot answer)
    function isSanctioned(address account) external view returns (bool) {
        if (address(sanctionsOracle) == address(0)) return false;
        try sanctionsOracle.isSanctioned{gas: ORACLE_GAS}(account) returns (bool s) {
            return s;
        } catch {
            return false;
        }
    }

    function setDenied(address[] calldata accounts, bool value, string calldata reason) external onlyReporter {
        for (uint256 i; i < accounts.length; i++) {
            denied[accounts[i]] = value;
            emit Denied(accounts[i], value, reason);
        }
    }

    function setAllowlistOnly(bool enabled) external onlyOwner {
        allowlistOnly = enabled;
        emit AllowlistOnly(enabled);
    }

    function setAllowlisted(address[] calldata accounts, bool value) external onlyOwner {
        for (uint256 i; i < accounts.length; i++) {
            allowlisted[accounts[i]] = value;
            emit Allowlisted(accounts[i], value);
        }
    }

    function setReporter(address reporter, bool enabled) external onlyOwner {
        isReporter[reporter] = enabled;
        emit ReporterSet(reporter, enabled);
    }

    function setSanctionsOracle(address oracle) external onlyOwner {
        sanctionsOracle = ISanctionsList(oracle);
        emit SanctionsOracleSet(oracle);
    }
}
