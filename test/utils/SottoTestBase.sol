// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SottoVault} from "../../contracts/vault/SottoVault.sol";
import {VaultSwapAdapter} from "../../contracts/vault/VaultSwapAdapter.sol";
import {AnyTokenVerifier} from "../../contracts/AnyTokenVerifier.sol";
import {IVerifierVault} from "../../contracts/interfaces/IVerifier.sol";
import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";
import {TestHub} from "../mocks/TestHub.sol";
import {MockRouter} from "../mocks/Mocks.sol";
import {VaultHarness} from "../mocks/VaultHarness.sol";

/// @dev the admin entry point shared by VaultSwapAdapter, TicketSwapAdapter and the bridges
interface ITargetAllowlist {
    function setTarget(address target, bool allowed) external;
}

/// Shared test deployment: a TestHub (test-only hub mock) whose owner is `hubAdmin`, and the admin steps the tests
/// need (list tokens, register adapters, allow swap / bridge targets), done as `hubAdmin`.
abstract contract SottoTestBase is Test {
    address internal hubAdmin = makeAddr("test hub admin");
    address internal feeRecipient = makeAddr("fee recipient");

    TestHub private _hub;

    /// the adapter or bridge whose targets `_allowTarget` / `_disallowTarget` change (set by each test's setUp)
    address internal targetHolder;

    /// the test hub (deployed on first use, the same instance afterwards)
    function _testHub() internal returns (TestHub) {
        if (address(_hub) == address(0)) _hub = new TestHub(hubAdmin, feeRecipient);
        return _hub;
    }

    function _registerAdapter(address adapter) internal {
        TestHub h = _testHub();
        vm.prank(hubAdmin);
        h.setAdapter(adapter, true);
    }

    function _acceptToken(SottoVault vault, address token) internal {
        vm.prank(hubAdmin);
        vault.setToken(token, true, false);
    }

    /// any token with code, a non-zero supply and 18 decimals may enter `vault` (AnyTokenVerifier)
    function _acceptVerifiedTokens(SottoVault vault) internal {
        address v = address(new AnyTokenVerifier());
        vm.prank(hubAdmin);
        vault.setTokenVerifier(v);
    }

    function _allowTargetOn(address holder, address target) internal {
        vm.prank(hubAdmin);
        ITargetAllowlist(holder).setTarget(target, true);
    }

    function _allowTarget(address target) internal {
        _allowTargetOn(targetHolder, target);
    }

    function _disallowTarget(address target) internal {
        vm.prank(hubAdmin);
        ITargetAllowlist(targetHolder).setTarget(target, false);
    }

    /// The vault of SottoVault.t.sol: a VaultHarness (SottoVault + test-only gas entry points) with both real
    /// UltraHonk verifiers, a depth-32 tree and a 4096-root history; a MockRouter at `router` behind a
    /// VaultSwapAdapter at `adapter` (registered, router allowed); `token` and `whype` listed, any other token
    /// admitted by AnyTokenVerifier.
    function _deployVaultFixture(address token, address whype, address adapter, address router)
        internal
        returns (SottoVault vault)
    {
        TestHub h = _testHub();
        vault = new VaultHarness(
            IVerifierVault(_deployVerifier("VaultHonkVerifierOpt")),
            IVerifierVault(_deployVerifier("VaultHonkVerifier")),
            32,
            4096,
            ISottoHub(address(h)),
            IVerifierVault(address(0)),
            0
        );
        deployCodeTo("test/mocks/Mocks.sol:MockRouter", "", router);
        MockRouter(router).setTokenIn(IERC20(token));
        deployCodeTo(
            "contracts/vault/VaultSwapAdapter.sol:VaultSwapAdapter", abi.encode(address(h), address(vault), whype), adapter
        );
        _acceptToken(vault, token);
        _acceptToken(vault, whype);
        _acceptVerifiedTokens(vault);
        _registerAdapter(adapter);
        _allowTargetOn(adapter, router);
    }

    // ------------------------------------------------------------------ verifiers from the build output

    /// Deploys a verifier from its compiled artifact (out/), with its two external libraries (RelationsLib,
    /// ZKTranscriptLib) deployed and linked first. The verifiers are compiled with 10,000 optimizer runs
    /// (foundry.toml); deploying them from the artifact keeps this file, and the vault it deploys, in the default
    /// 200-runs profile the vault was deployed with.
    function _deployVerifier(string memory name) internal returns (address) {
        string memory dir = string.concat(vm.projectRoot(), "/out/", name, ".sol/");
        string memory code = vm.parseJsonString(vm.readFile(string.concat(dir, name, ".json")), ".bytecode.object");
        code = _linkLibrary(code, dir, name, "RelationsLib");
        code = _linkLibrary(code, dir, name, "ZKTranscriptLib");
        require(vm.indexOf(code, "__$") == type(uint256).max, "unlinked library left");
        return _create(vm.parseBytes(code));
    }

    function _linkLibrary(string memory code, string memory dir, string memory name, string memory lib)
        private
        returns (string memory)
    {
        string memory libCode = vm.parseJsonString(vm.readFile(string.concat(dir, lib, ".json")), ".bytecode.object");
        address libAddr = _create(vm.parseBytes(libCode));
        // solc placeholder: "__$" + first 17 bytes of keccak256("<source path>:<library>") in hex + "$__"
        string memory hash = vm.toString(keccak256(bytes(string.concat("contracts/verifiers/", name, ".sol:", lib))));
        string memory placeholder = string.concat("__$", _slice(hash, 2, 36), "$__");
        require(vm.indexOf(code, placeholder) != type(uint256).max, "library placeholder not found");
        return vm.replace(code, placeholder, _slice(vm.toString(libAddr), 2, 42));
    }

    function _slice(string memory s, uint256 from, uint256 to) private pure returns (string memory) {
        bytes memory b = bytes(s);
        bytes memory out = new bytes(to - from);
        for (uint256 i = from; i < to; i++) out[i - from] = b[i];
        return string(out);
    }

    function _create(bytes memory code) private returns (address a) {
        assembly {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0), "deploy failed");
    }
}
