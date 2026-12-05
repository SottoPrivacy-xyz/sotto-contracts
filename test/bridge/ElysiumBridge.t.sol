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

/// Elysium side: vault -> one-time Out forwarder -> (mock) Relay, refunds into a note, returns via In forwarders.
contract ElysiumBridgeTest is SottoTestBase {
    event NewCommitment(bytes32 commitment, uint256 index, bytes encryptedOutput);

    uint256 constant ELYSIUM = 99901;
    address keeper = makeAddr("keeper");
    address fallbackAddr = makeAddr("fallback");
    uint256 signerPk = 0xA11CE;
    address signer;

    TestHub hub;
    SottoVault vault;
    MockERC20 usdc;
    MockRelayDepository relay;
    ElysiumBridge bridge;

    uint256 constant PUBKEY = 123456789;
    uint256 constant BLINDING = 987654321;
    bytes enc = hex"c0ffee";

    function setUp() public {
        vm.chainId(ELYSIUM);
        vm.warp(1_800_000_000);
        signer = vm.addr(signerPk);
        hub = _testHub(); // test deployment: hub = registry of the adapters below
        usdc = new MockERC20("USD Coin", "USDC");
        vault = new SottoVault(IVerifierVault(address(new NoVerifier())), IVerifierVault(address(new NoVerifier())), 32, 1000, ISottoHub(address(hub)), IVerifierVault(address(0)), 0); // shields need no verifier
        relay = new MockRelayDepository();
        bridge = new ElysiumBridge(ISottoHub(address(hub)), ISottoVault(address(vault)));
        // test deployment: USDC accepted by the vault, the bridge registered as an adapter, the Relay depository allowed as its target
        _acceptToken(vault, address(usdc));
        _registerAdapter(address(bridge));
        targetHolder = address(bridge);
        _allowTarget(address(relay));
    }

    // ------------------------------------------------------------------ helpers

    function _sinkData() internal view returns (bytes memory) {
        return abi.encode(PUBKEY, BLINDING, enc);
    }

    function _out(uint256 amount) internal view returns (BridgeBase.Out memory o) {
        o = BridgeBase.Out({
            chainId: ELYSIUM,
            token: address(usdc),
            amount: amount,
            keeperFee: 0.2e6,
            signer: signer,
            deadline: uint64(block.timestamp + 20 minutes),
            fallbackRecipient: fallbackAddr,
            sinkHash: keccak256(_sinkData())
        });
    }

    function _in(uint256 minAmount) internal view returns (BridgeBase.In memory i) {
        i = BridgeBase.In({
            chainId: ELYSIUM,
            token: address(usdc),
            minAmount: minAmount,
            keeperFee: 0.1e6,
            openUntil: uint64(block.timestamp + 2 hours),
            fallbackRecipient: fallbackAddr,
            sinkHash: keccak256(_sinkData())
        });
    }

    function _relayCall(address fwd, uint256 amount) internal view returns (bytes memory) {
        return abi.encodeCall(MockRelayDepository.depositErc20, (fwd, address(usdc), amount, keccak256("order")));
    }

    function _sign(address fwd, address target, bytes memory data) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, bridge.forwardDigest(fwd, target, data));
        return abi.encodePacked(r, s, v);
    }

    /// vault unshields to the bridge (adapter) -> Out forwarder is funded in the same transaction
    function _fund(BridgeBase.Out memory o) internal returns (address fwd) {
        uint256 total = o.amount + o.keeperFee + bridge.feeOf(o.amount);
        usdc.mint(address(bridge), total); // what the vault transfers before calling onUnshield
        vm.prank(address(vault));
        bridge.onUnshield(IERC20(address(usdc)), total, abi.encode(o));
        fwd = bridge.outAddress(o);
    }

    function _commitment(uint256 amount) internal view returns (bytes32) {
        return bytes32(Poseidon2.commitment(amount, PUBKEY, BLINDING, uint256(uint160(address(usdc)))));
    }

    // ------------------------------------------------------------------ funding + forward

    function test_fundAndForward() public {
        BridgeBase.Out memory o = _out(100e6);
        address fwd = _fund(o);
        assertEq(usdc.balanceOf(fwd), 100.2e6, "forwarder funded with amount + keeper fee");
        assertEq(fwd.code.length, 0, "not deployed until used");

        bytes memory data = _relayCall(fwd, 100e6);
        bytes memory sig = _sign(fwd, address(relay), data);
        vm.prank(keeper);
        bridge.forward(o, address(relay), data, sig);

        assertEq(usdc.balanceOf(address(relay)), 100e6, "exactly amount into Relay");
        assertEq(usdc.balanceOf(keeper), 0.2e6, "keeper fee");
        assertEq(usdc.balanceOf(fwd), 0);
        assertEq(usdc.allowance(fwd, address(relay)), 0, "approval reset");
        (address depositor,,,, address from) = relay.deposits(0);
        assertEq(depositor, fwd, "Relay depositor = one-time address (refunds come back here)");
        assertEq(from, fwd);
        assertTrue(bridge.forwarded(fwd));
    }

    function test_forwardRejectsAnythingNotSigned() public {
        BridgeBase.Out memory o = _out(100e6);
        address fwd = _fund(o);
        bytes memory data = _relayCall(fwd, 100e6);
        bytes memory sig = _sign(fwd, address(relay), data);

        // keeper swaps the Relay order (e.g. another recipient's orderId)
        bytes memory other = abi.encodeCall(MockRelayDepository.depositErc20, (fwd, address(usdc), 100e6, keccak256("evil")));
        vm.expectRevert(bytes("bad signature"));
        bridge.forward(o, address(relay), other, sig);

        // another allowed target
        MockRelayDepository relay2 = new MockRelayDepository();
        _allowTarget(address(relay2)); // test deployment: allowed bridge target
        vm.expectRevert(bytes("bad signature"));
        bridge.forward(o, address(relay2), data, sig);

        // a different struct (e.g. bigger keeper fee) is a different forwarder with no money
        BridgeBase.Out memory o2 = _out(100e6);
        o2.keeperFee = 50e6;
        vm.expectRevert(bytes("bad signature"));
        bridge.forward(o2, address(relay), data, sig);

        // a target that is not allowed, even when signed
        address rogue = makeAddr("rogue");
        bytes memory rogueSig = _sign(fwd, rogue, data);
        vm.expectRevert(bytes("target not allowed"));
        bridge.forward(o, rogue, data, rogueSig);

        // a valid one works once
        bridge.forward(o, address(relay), data, sig);
        vm.expectRevert(bytes("already forwarded"));
        bridge.forward(o, address(relay), data, sig);
    }

    function test_forwardRequiresExactRelayAmount() public {
        BridgeBase.Out memory o = _out(100e6);
        address fwd = _fund(o);
        relay.setShortBy(1);
        bytes memory data = _relayCall(fwd, 100e6);
        bytes memory sig = _sign(fwd, address(relay), data);
        vm.expectRevert(bytes("relay took a different amount"));
        bridge.forward(o, address(relay), data, sig);
    }

    function test_onlyVaultFundsAndAmountMustMatch() public {
        BridgeBase.Out memory o = _out(100e6);
        uint256 total = o.amount + o.keeperFee + bridge.feeOf(o.amount);
        usdc.mint(address(bridge), total);
        vm.expectRevert(bytes("only the vault"));
        bridge.onUnshield(IERC20(address(usdc)), total, abi.encode(o));
        vm.prank(address(vault));
        vm.expectRevert(bytes("amount != amount + keeperFee + fee"));
        bridge.onUnshield(IERC20(address(usdc)), total - 1, abi.encode(o));
        o.chainId = 999;
        vm.prank(address(vault));
        vm.expectRevert(bytes("wrong chain"));
        bridge.onUnshield(IERC20(address(usdc)), total, abi.encode(o));
    }

    // ------------------------------------------------------------------ refunds

    function test_refundAfterDeadlineShieldsIntoTheNote() public {
        BridgeBase.Out memory o = _out(100e6);
        address fwd = _fund(o);
        vm.expectRevert(bytes("not refundable yet"));
        bridge.refund(o, _sinkData());

        vm.warp(o.deadline + 1);
        vm.expectRevert(bytes("wrong sink"));
        bridge.refund(o, abi.encode(PUBKEY + 1, BLINDING, enc));

        uint256 idx = vault.nextIndex();
        bytes32 c = _commitment(100e6);
        vm.expectEmit(address(vault));
        emit NewCommitment(c, idx, enc); // balance 100.2 - keeper fee 0.2, no fee on refunds
        vm.prank(keeper);
        bridge.refund(o, _sinkData());
        assertEq(usdc.balanceOf(address(vault)), 100e6);
        assertEq(usdc.balanceOf(keeper), 0.2e6);
        assertEq(usdc.balanceOf(fwd), 0);
        assertEq(usdc.balanceOf(address(bridge)), 0, "bridge holds nothing");
    }

    function test_relayRefundAfterForwardComesBackAsNote() public {
        BridgeBase.Out memory o = _out(100e6);
        address fwd = _fund(o);
        bytes memory data = _relayCall(fwd, 100e6);
        bridge.forward(o, address(relay), data, _sign(fwd, address(relay), data));

        relay.refund(address(usdc), fwd, 99.9e6); // Relay refunds to refundTo = the Out forwarder, minus its gas
        uint256 idx = vault.nextIndex();
        bytes32 c = _commitment(99.7e6);
        vm.expectEmit(address(vault));
        emit NewCommitment(c, idx, enc);
        vm.prank(keeper);
        bridge.refund(o, _sinkData()); // allowed right away once forwarded
        assertEq(usdc.balanceOf(address(vault)), 99.7e6);
    }

    // ------------------------------------------------------------------ returns (HyperEVM -> Elysium)

    function test_returnCompletesIntoNoteWithBridgeFee() public {
        BridgeBase.In memory i = _in(40e6);
        address fwd = bridge.inAddress(i);
        usdc.mint(fwd, 49.87e6); // Relay solver pays the In address
        uint256 net = 49.87e6 - 0.1e6;
        uint256 fee = bridge.feeOf(net);
        uint256 idx = vault.nextIndex();
        bytes32 c = _commitment(net - fee);
        vm.expectEmit(address(vault));
        emit NewCommitment(c, idx, enc);
        vm.prank(keeper);
        bridge.complete(i, _sinkData());
        assertEq(usdc.balanceOf(keeper), 0.1e6);
        assertEq(usdc.balanceOf(address(vault)), net - fee);
    }

    function test_returnBelowMinWaitsThenLateArrivalGoesToFallback() public {
        BridgeBase.In memory i = _in(40e6);
        address fwd = bridge.inAddress(i);
        usdc.mint(fwd, 10e6);
        vm.expectRevert(bytes("below minAmount"));
        bridge.complete(i, _sinkData());
        vm.expectRevert(bytes("use complete"));
        bridge.rescueIn(i, address(usdc));

        vm.warp(i.openUntil + 1);
        usdc.mint(fwd, 40e6);
        vm.expectRevert(bytes("closed"));
        bridge.complete(i, _sinkData());
        bridge.rescueIn(i, address(usdc));
        assertEq(usdc.balanceOf(fallbackAddr), 50e6, "late arrivals go to the fallback address");
    }

    function test_addressIsDeterministicAndBoundToEveryField() public view {
        BridgeBase.Out memory o = _out(100e6);
        address a = bridge.outAddress(o);
        o.deadline += 1;
        assertTrue(bridge.outAddress(o) != a);
        o.deadline -= 1;
        o.fallbackRecipient = address(0xbeef);
        assertTrue(bridge.outAddress(o) != a);
        BridgeBase.In memory i = _in(100e6);
        assertTrue(bridge.inAddress(i) != a);
    }

}
