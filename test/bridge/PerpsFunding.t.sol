// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SottoTestBase} from "../utils/SottoTestBase.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Poseidon2} from "../../contracts/vault/Poseidon2.sol";
import {TestHub} from "../mocks/TestHub.sol";
import {SottoVault} from "../../contracts/vault/SottoVault.sol";
import {IVerifierVault} from "../../contracts/interfaces/IVerifier.sol";
import {NoVerifier} from "../mocks/StubVerifier.sol";
import {ISottoVault} from "../../contracts/interfaces/ISotto.sol";
import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";
import {BridgeBase} from "../../contracts/bridge/BridgeBase.sol";
import {ElysiumBridge} from "../../contracts/bridge/ElysiumBridge.sol";
import {MockERC20} from "../mocks/Mocks.sol";
import {MockRelayDepository} from "./BridgeMocks.sol";

/// Perps variant A (docs/PERPS-A.md): the Elysium half of funding the user's own one-time Hyperliquid account and of
/// returning from it. No new contract: the Relay order (built and checked by the client library, packages/client/src/perpsFunding.ts)
/// names the HyperCore account as payee for funding and the In forwarder as payee for returns; on Elysium these are
/// the ordinary ElysiumBridge Out / In forwarders. The scenarios below use the client library defaults (nominal 500 USDC, keeper
/// fees 0.2 USDC, bridge fee 0.2%, In.minAmount = 97% - 0.10 USDC, Out window 20 min, In window 2 h) and show that
/// every step can be done by someone other than our keeper (here: the user's seed-derived `helper`, which gets its gas
/// through a Relay "gas drop" from the one-time account).
contract PerpsFundingTest is SottoTestBase {
    event NewCommitment(bytes32 commitment, uint256 index, bytes encryptedOutput);

    uint256 constant ELYSIUM = 99901;
    address keeper = makeAddr("keeper");
    address helper = makeAddr("helper"); // perpsTransferKeys(...).helper
    address fallbackAddr = makeAddr("fallback"); // perpsTransferKeys(...).fallback
    uint256 signerPk = 0x5EED;
    address signer;

    TestHub hub;
    SottoVault vault;
    MockERC20 usdc;
    MockRelayDepository relay;
    ElysiumBridge bridge;

    uint256 constant PUBKEY = 0xABCDEF;
    uint256 constant BLINDING = 0x123456;
    bytes enc = hex"beef";

    uint256 constant NOMINAL = 500e6;
    uint256 constant KEEPER_FEE = 0.2e6;

    function setUp() public {
        vm.chainId(ELYSIUM);
        vm.warp(1_800_000_000);
        signer = vm.addr(signerPk);
        hub = _testHub(); // test deployment: hub = registry of the adapters below
        usdc = new MockERC20("USD Coin", "USDC");
        vault = new SottoVault(IVerifierVault(address(new NoVerifier())), IVerifierVault(address(new NoVerifier())), 32, 1000, ISottoHub(address(hub)), IVerifierVault(address(0)), 0);
        relay = new MockRelayDepository();
        bridge = new ElysiumBridge(ISottoHub(address(hub)), ISottoVault(address(vault)));
        // test deployment: USDC accepted by the vault, the bridge registered as an adapter, the Relay depository allowed as its target
        _acceptToken(vault, address(usdc));
        _registerAdapter(address(bridge));
        targetHolder = address(bridge);
        _allowTarget(address(relay));
    }

    function _sink() internal view returns (bytes memory) {
        return abi.encode(PUBKEY, BLINDING, enc);
    }

    function _commitment(uint256 amount) internal view returns (bytes32) {
        return bytes32(Poseidon2.commitment(amount, PUBKEY, BLINDING, uint256(uint160(address(usdc)))));
    }

    /// planPerpsFunding: Out on Elysium, refunds into the one-time note
    function _fundingOut(uint256 amount) internal view returns (BridgeBase.Out memory) {
        return BridgeBase.Out({
            chainId: ELYSIUM,
            token: address(usdc),
            amount: amount,
            keeperFee: KEEPER_FEE,
            signer: signer,
            deadline: uint64(block.timestamp + 20 minutes),
            fallbackRecipient: fallbackAddr,
            sinkHash: keccak256(_sink())
        });
    }

    /// planPerpsReturn: In on Elysium, shields into the one-time note
    function _returnIn(uint256 sent) internal view returns (BridgeBase.In memory) {
        return BridgeBase.In({
            chainId: ELYSIUM,
            token: address(usdc),
            minAmount: (sent * 9700) / 10_000 - 0.1e6,
            keeperFee: KEEPER_FEE,
            openUntil: uint64(block.timestamp + 2 hours),
            fallbackRecipient: fallbackAddr,
            sinkHash: keccak256(_sink())
        });
    }

    /// the vault transaction (withdraw to the bridge as an adapter with adapterData = Out), as the vault calls it
    function _vaultFunds(BridgeBase.Out memory o) internal returns (address fwd) {
        uint256 total = o.amount + o.keeperFee + bridge.feeOf(o.amount);
        usdc.mint(address(bridge), total);
        vm.prank(address(vault));
        bridge.onUnshield(IERC20(address(usdc)), total, abi.encode(o));
        fwd = bridge.outAddress(o);
    }

    function _forward(BridgeBase.Out memory o, address fwd, address caller) internal {
        // the Relay order behind this id pays the one-time HyperCore account (checked by the client library, not on-chain)
        bytes memory data =
            abi.encodeCall(MockRelayDepository.depositErc20, (fwd, address(usdc), o.amount, keccak256("perps-order")));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, bridge.forwardDigest(fwd, address(relay), data));
        vm.prank(caller);
        bridge.forward(o, address(relay), data, abi.encodePacked(r, s, v));
    }

    // ------------------------------------------------------------------ scenarios

    function test_perpsRoundTrip_nominalFundingAndReturnIntoANote() public {
        // FUND 500: the note pays 500 + 0.2 keeper + 1.0 bridge fee; exactly 500 goes into Relay
        BridgeBase.Out memory o = _fundingOut(NOMINAL);
        address fwd = _vaultFunds(o);
        _forward(o, fwd, keeper);
        assertEq(usdc.balanceOf(address(relay)), NOMINAL);
        assertEq(usdc.balanceOf(keeper), KEEPER_FEE);

        // RETURN 812.34 from HyperCore (after a profit): Relay pays the In forwarder ~0.04 less
        uint256 sent = 812.34e6;
        BridgeBase.In memory i = _returnIn(sent);
        address inFwd = bridge.inAddress(i);
        uint256 arrival = sent - 0.04e6;
        usdc.mint(inFwd, arrival);
        uint256 net = arrival - KEEPER_FEE;
        uint256 fee = bridge.feeOf(net);
        uint256 idx = vault.nextIndex();
        bytes32 c = _commitment(net - fee);
        vm.expectEmit(address(vault));
        emit NewCommitment(c, idx, enc);
        vm.prank(helper); // not our keeper: anyone may complete
        bridge.complete(i, _sink());
        assertEq(usdc.balanceOf(helper), KEEPER_FEE, "whoever completes earns the keeper fee");
        assertEq(usdc.balanceOf(address(vault)), net - fee);
        assertEq(usdc.balanceOf(address(bridge)), 0, "bridge holds nothing");
    }

    function test_perpsFund_keeperDown_helperRefundsIntoTheNoteAfterTheWindow() public {
        BridgeBase.Out memory o = _fundingOut(NOMINAL);
        address fwd = _vaultFunds(o);
        vm.warp(o.deadline + 1);
        // too late to forward: nobody can send it to Relay any more
        bytes memory data =
            abi.encodeCall(MockRelayDepository.depositErc20, (fwd, address(usdc), o.amount, keccak256("perps-order")));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, bridge.forwardDigest(fwd, address(relay), data));
        vm.expectRevert(bytes("expired"));
        bridge.forward(o, address(relay), data, abi.encodePacked(r, s, v));

        uint256 idx = vault.nextIndex();
        bytes32 c = _commitment(NOMINAL);
        vm.expectEmit(address(vault));
        emit NewCommitment(c, idx, enc); // 500.2 - 0.2 keeper fee; no bridge fee on refunds
        vm.prank(helper);
        bridge.refund(o, _sink());
        assertEq(usdc.balanceOf(address(vault)), NOMINAL);
    }

    function test_perpsFund_relayRefundsOnElysium_backIntoTheNote() public {
        BridgeBase.Out memory o = _fundingOut(NOMINAL);
        address fwd = _vaultFunds(o);
        _forward(o, fwd, keeper);
        relay.refund(address(usdc), fwd, NOMINAL - 0.01e6); // e.g. HyperCore credit failed; Relay refunds refundTo
        vm.prank(helper);
        bridge.refund(o, _sink());
        assertEq(usdc.balanceOf(address(vault)), NOMINAL - 0.01e6 - KEEPER_FEE);
    }

    function test_perpsReturn_shortOrLateArrival_goesToTheSeedDerivedFallback() public {
        // Relay's destination-chain refund option also pays the In forwarder (the payee); below minAmount it waits
        uint256 sent = 100e6;
        BridgeBase.In memory i = _returnIn(sent);
        address inFwd = bridge.inAddress(i);
        usdc.mint(inFwd, 50e6);
        vm.expectRevert(bytes("below minAmount"));
        bridge.complete(i, _sink());
        vm.warp(i.openUntil + 1);
        vm.expectRevert(bytes("closed"));
        bridge.complete(i, _sink());
        vm.prank(helper);
        bridge.rescueIn(i, address(usdc));
        assertEq(usdc.balanceOf(fallbackAddr), 50e6, "only the user's own fallback address can receive it");
    }

}
