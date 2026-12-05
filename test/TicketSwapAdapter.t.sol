// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {stdJson, Vm} from "forge-std/Test.sol";
import {SottoTestBase} from "./utils/SottoTestBase.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Poseidon2} from "../contracts/vault/Poseidon2.sol";
import {SottoVault} from "../contracts/vault/SottoVault.sol";
import {VaultSwapAdapter} from "../contracts/vault/VaultSwapAdapter.sol";
import {TicketSwapAdapter} from "../contracts/vault/TicketSwapAdapter.sol";
import {SessionFundingAdapter} from "../contracts/vault/SessionFundingAdapter.sol";
import {TestHub} from "./mocks/TestHub.sol";
import {IVerifierVault} from "../contracts/interfaces/IVerifier.sol";
import {ISottoHub} from "../contracts/interfaces/ISottoHub.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {MockERC20, MockRouter, MockExactInRouter} from "./mocks/Mocks.sol";

/// @dev WHYPE that MockRouter can mint (sell output) AND that unwraps to native HYPE (session funding)
contract TicketTestWHYPE is ERC20 {
    constructor() ERC20("Wrapped HYPE", "WHYPE") {}

    receive() external payable {
        _mint(msg.sender, msg.value);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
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

/// Trade tickets on the REAL vault with REAL UltraHonk proofs from packages/client/scripts/fixtures-tickets.ts.
/// Orders are signed here at "click time" with the one-time order keys of the fixture (test seed).
contract TicketSwapAdapterTest is SottoTestBase {
    using stdJson for string;

    string json;
    address TICKET;
    address SWAP;
    address FUNDING;
    address ROUTER;
    address MEME;
    address WHYPE;
    address RELAYER;
    address SESSION;

    address alice = makeAddr("alice");
    address otherRelayer = makeAddr("otherRelayer");

    TestHub hub;
    SottoVault vault;
    TicketSwapAdapter adapter;

    function setUp() public {
        json = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/tickets.json"));
        TICKET = json.readAddress(".addresses.ticketAdapter");
        SWAP = json.readAddress(".addresses.swapAdapter");
        FUNDING = json.readAddress(".addresses.fundingAdapter");
        ROUTER = json.readAddress(".addresses.router");
        MEME = json.readAddress(".addresses.meme");
        WHYPE = json.readAddress(".addresses.whype");
        RELAYER = json.readAddress(".addresses.relayer");
        SESSION = json.readAddress(".addresses.session");

        hub = _testHub(); // test deployment: hub = registry of the adapters below
        deployCodeTo("test/mocks/Mocks.sol:MockERC20", abi.encode("Meme", "MEME"), MEME);
        deployCodeTo("test/TicketSwapAdapter.t.sol:TicketTestWHYPE", "", WHYPE);
        vm.deal(WHYPE, 100 ether); // backs WHYPE minted by MockRouter so it can be unwrapped

        vault = new SottoVault(IVerifierVault(_deployVerifier("VaultHonkVerifierOpt")), IVerifierVault(_deployVerifier("VaultHonkVerifier")), 32, 1000, ISottoHub(address(hub)), IVerifierVault(address(0)), 0);
        deployCodeTo("test/mocks/Mocks.sol:MockRouter", "", ROUTER);
        // EIP-712 name/version come from the client library constant (domains.ts TICKET_EIP712) through the fixture
        deployCodeTo(
            "contracts/vault/TicketSwapAdapter.sol:TicketSwapAdapter",
            abi.encode(address(hub), address(vault), WHYPE, json.readString(".eip712.name"), json.readString(".eip712.version")),
            TICKET
        );
        adapter = TicketSwapAdapter(payable(TICKET));
        deployCodeTo("contracts/vault/VaultSwapAdapter.sol:VaultSwapAdapter", abi.encode(address(hub), address(vault), WHYPE), SWAP);
        deployCodeTo(
            "contracts/vault/SessionFundingAdapter.sol:SessionFundingAdapter", abi.encode(address(hub), address(vault), WHYPE), FUNDING
        );

        // test deployment: WHYPE listed, any verified token accepted, ticket/swap/funding adapters registered, ROUTER allowed as swap target
        _acceptToken(vault, WHYPE);
        _acceptVerifiedTokens(vault);
        _registerAdapter(TICKET);
        _registerAdapter(SWAP);
        _registerAdapter(FUNDING);
        targetHolder = TICKET;
        _allowTarget(ROUTER);
        _allowTargetOn(SWAP, ROUTER);
        MockERC20(MEME).mint(address(0xb0b), 1); // non-zero supply for the token verifier

        TicketTestWHYPE(payable(WHYPE)).mint(alice, 10 ether);
        _shield("n1");
        _shield("g");
        _shield("n2");
        _shield("n3");
        _shield("n4");
        assertEq(vault.nextIndex(), 10);
    }

    // ------------------------------------------------------------ helpers

    function _shield(string memory k) internal {
        vm.startPrank(alice);
        IERC20(WHYPE).approve(address(vault), type(uint256).max);
        vault.shield(
            IERC20(WHYPE),
            json.readUint(string.concat(".", k, ".amount")),
            json.readUint(string.concat(".", k, ".notePubkey")),
            json.readUint(string.concat(".", k, ".blinding")),
            json.readBytes(string.concat(".", k, ".encryptedOutput"))
        );
        vm.stopPrank();
    }

    function _proof(string memory k) internal view returns (SottoVault.Proof memory p) {
        string memory a = string.concat(".", k, ".args");
        p.proof = json.readBytes(string.concat(a, ".proof"));
        p.root = json.readBytes32(string.concat(a, ".root"));
        bytes32[] memory n = json.readBytes32Array(string.concat(a, ".inputNullifiers"));
        bytes32[] memory oc = json.readBytes32Array(string.concat(a, ".outputCommitments"));
        p.inputNullifiers = [n[0], n[1], n[2]];
        p.outputCommitments = [oc[0], oc[1], oc[2]];
        p.publicAmount = json.readUint(string.concat(a, ".publicAmount"));
        p.extDataHash = json.readBytes32(string.concat(a, ".extDataHash"));
    }

    function _ext(string memory k) internal view returns (SottoVault.ExtData memory e) {
        string memory x = string.concat(".", k, ".extData");
        e.recipient = json.readAddress(string.concat(x, ".recipient"));
        e.extAmount = json.readInt(string.concat(x, ".extAmount"));
        e.token = json.readAddress(string.concat(x, ".token"));
        e.relayer = json.readAddress(string.concat(x, ".relayer"));
        e.fee = json.readUint(string.concat(x, ".fee"));
        e.gasToken = json.readAddress(string.concat(x, ".gasToken"));
        e.gasFee = json.readUint(string.concat(x, ".gasFee"));
        e.encryptedOutput1 = json.readBytes(string.concat(x, ".encryptedOutput1"));
        e.encryptedOutput2 = json.readBytes(string.concat(x, ".encryptedOutput2"));
        e.encryptedGasOutput = json.readBytes(string.concat(x, ".encryptedGasOutput"));
        e.adapterData = json.readBytes(string.concat(x, ".adapterData"));
    }

    function _key(string memory k) internal view returns (uint256) {
        return json.readUint(string.concat(".", k, ".orderKey"));
    }

    function _id(string memory k) internal view returns (bytes32) {
        return json.readBytes32(string.concat(".", k, ".ticketId"));
    }

    function _order(string memory k, address tokenIn, address tokenOut, uint256 minOut)
        internal
        returns (TicketSwapAdapter.Order memory o)
    {
        MockRouter(ROUTER).setTokenIn(IERC20(tokenIn));
        o.ticket = _id(k);
        o.target = ROUTER;
        o.callData = abi.encodeCall(MockRouter.swap, (address(0), tokenOut, 0));
        o.tokenOut = tokenOut;
        o.minOut = minOut;
        o.deadline = uint64(block.timestamp + 10);
        o.encryptedOutput = hex"c0ffee";
    }

    function _sign(uint256 pk, TicketSwapAdapter.Order memory o) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, adapter.hashOrder(o));
        return abi.encodePacked(r, s, v);
    }

    function _exec(string memory k, TicketSwapAdapter.Order memory o, bytes memory sig, address by)
        internal
        returns (uint256 out, uint256 gasUsed)
    {
        SottoVault.Proof memory p = _proof(k);
        SottoVault.ExtData memory e = _ext(k);
        vm.prank(by);
        uint256 g0 = gasleft();
        out = adapter.execute(p, e, o, sig);
        gasUsed = g0 - gasleft();
    }

    /// commitment the vault inserts for the ticket output: Poseidon2(out, ticket note key, ticket blinding, tokenOut)
    function _outCommitment(string memory k, uint256 amount, address token) internal view returns (bytes32) {
        return bytes32(
            Poseidon2.commitment(
                amount,
                json.readUint(string.concat(".", k, ".notePubkey")),
                json.readUint(string.concat(".", k, ".blinding")),
                uint256(uint160(token))
            )
        );
    }

    function _lastCommitments(Vm.Log[] memory logs) internal view returns (bytes32 last, uint256 count) {
        bytes32 sig = keccak256("NewCommitment(bytes32,uint256,bytes)");
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == sig) {
                (bytes32 c,,) = abi.decode(logs[i].data, (bytes32, uint256, bytes));
                if (uint256(c) != vault.ZERO_VALUE()) last = c;
                count++;
            }
        }
    }

    // ------------------------------------------------------------ buy tickets

    function test_buyTicket_executes_and_outputGoesToTicketNote() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1.9 ether);
        bytes memory sig = _sign(_key("ticketA"), o);
        vm.recordLogs();
        (uint256 out, uint256 gasUsed) = _exec("ticketA", o, sig, RELAYER);
        (bytes32 last, uint256 count) = _lastCommitments(vm.getRecordedLogs());

        uint256 expectedOut = json.readUint(".position.amount"); // (1 W - 0.3%) * 2
        assertEq(out, expectedOut);
        assertEq(count, 6); // 3 proof outputs + padding, shielded output + padding
        assertEq(last, json.readBytes32(".position.commitment")); // the note the client library expects
        assertEq(last, _outCommitment("ticketA", out, MEME));
        assertEq(vault.nextIndex(), 16);
        assertEq(IERC20(MEME).balanceOf(address(vault)), out);
        assertEq(IERC20(WHYPE).balanceOf(RELAYER), 0.01 ether); // relayer fee from the main note
        assertEq(IERC20(WHYPE).balanceOf(TICKET), 0);
        assertEq(IERC20(MEME).balanceOf(TICKET), 0);
        emit log_named_uint("gas: ticket buy (execute, incl. UltraHonk + one 4-leaf Poseidon2 tree update)", gasUsed);
    }

    function test_baseline_vaultSwapAdapter_gas() public {
        MockRouter(ROUTER).setTokenIn(IERC20(WHYPE));
        SottoVault.Proof memory p = _proof("baseline");
        SottoVault.ExtData memory e = _ext("baseline");
        vm.prank(RELAYER);
        uint256 g0 = gasleft();
        vault.transact(p, e);
        uint256 gasUsed = g0 - gasleft();
        assertEq(IERC20(MEME).balanceOf(address(vault)), 1.994 ether);
        emit log_named_uint("gas: baseline VaultSwapAdapter swap (same 1 W buy, proved at click)", gasUsed);
    }

    function test_openTicket_feeGoesToWhoeverExecutes() public {
        TicketSwapAdapter.Order memory o = _order("ticketB", WHYPE, MEME, 1);
        _exec("ticketB", o, _sign(_key("ticketB"), o), otherRelayer);
        assertEq(IERC20(WHYPE).balanceOf(otherRelayer), 0.01 ether);
        assertEq(IERC20(WHYPE).balanceOf(TICKET), 0);
    }

    function test_executorRestriction() public {
        TicketSwapAdapter.Order memory o = _order("ticketB", WHYPE, MEME, 1);
        o.executor = RELAYER;
        bytes memory sig = _sign(_key("ticketB"), o);
        SottoVault.Proof memory p = _proof("ticketB");
        SottoVault.ExtData memory e = _ext("ticketB");
        vm.prank(otherRelayer);
        vm.expectRevert("wrong executor");
        adapter.execute(p, e, o, sig);
        vm.prank(RELAYER);
        adapter.execute(p, e, o, sig);
        assertEq(IERC20(WHYPE).balanceOf(RELAYER), 0.01 ether);
    }

    function test_ticketProofAloneIsUseless() public {
        // the relayer (or anyone who saw the proof) submits it to the vault without a signed order
        MockRouter(ROUTER).setTokenIn(IERC20(WHYPE));
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.prank(RELAYER);
        vm.expectRevert("no signed order");
        vault.transact(p, e);
        // and calling onUnshield directly is refused too
        vm.expectRevert("only vault");
        adapter.onUnshield(IERC20(WHYPE), 1, e.adapterData);
    }

    function test_wrongKey_or_tamperedOrder_rejected() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1.9 ether);
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        // signed with ticket B's key
        bytes memory bad = _sign(_key("ticketB"), o);
        vm.expectRevert("bad order signature");
        adapter.execute(p, e, o, bad);
        // relayer lowers minOut after the user signed (to sandwich): signature no longer matches
        bytes memory sig = _sign(_key("ticketA"), o);
        o.minOut = 1;
        vm.expectRevert("bad order signature");
        adapter.execute(p, e, o, sig);
    }

    function test_malleableHighS_rejected() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key("ticketA"), adapter.hashOrder(o));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory flipped = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureS.selector, bytes32(n - uint256(s))));
        adapter.execute(p, e, o, flipped);
    }

    function test_orderForAnotherTicket_rejected() public {
        TicketSwapAdapter.Order memory o = _order("ticketB", WHYPE, MEME, 1); // order names ticket B
        bytes memory sig = _sign(_key("ticketA"), o);
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.expectRevert("order for another ticket");
        adapter.execute(p, e, o, sig);
    }

    function test_deadlines() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1);
        bytes memory sig = _sign(_key("ticketA"), o);
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.warp(o.deadline + 1);
        vm.expectRevert("order expired");
        adapter.execute(p, e, o, sig);
        // ticket expiry (proof-bound) beats any order deadline
        vm.warp(json.readUint(".expiry") + 1);
        o.deadline = uint64(block.timestamp + 10);
        sig = _sign(_key("ticketA"), o);
        vm.expectRevert("ticket expired");
        adapter.execute(p, e, o, sig);
    }

    function test_failedOrder_keepsTicket_and_replayFails() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 2 ether); // price moved: only 1.994 out
        bytes memory sig = _sign(_key("ticketA"), o);
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.expectRevert("slippage");
        adapter.execute(p, e, o, sig);
        assertFalse(vault.isSpent(p.inputNullifiers[0])); // ticket still valid
        // the user signs a new order once the first deadline has passed
        vm.warp(o.deadline + 1);
        o = _order("ticketA", WHYPE, MEME, 1.9 ether);
        sig = _sign(_key("ticketA"), o);
        adapter.execute(p, e, o, sig);
        // replay of the same ticket (any order) dies on the nullifier
        vm.expectRevert("Input is already spent");
        adapter.execute(p, e, o, sig);
    }

    function test_leakedOrderKey_cannotRedirectOutput() public {
        // attacker holding the ticket AND its order key picks everything the order allows ...
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1);
        o.encryptedOutput = hex"deadbeef"; // garbage ciphertext (griefing: note still re-derivable from the seed)
        vm.recordLogs();
        (uint256 out,) = _exec("ticketA", o, _sign(_key("ticketA"), o), makeAddr("attacker"));
        (bytes32 last,) = _lastCommitments(vm.getRecordedLogs());
        // ... but the output is still Alice's note: owner and blinding come from the proof
        assertEq(last, _outCommitment("ticketA", out, MEME));
        assertEq(IERC20(MEME).balanceOf(makeAddr("attacker")), 0);
        assertEq(IERC20(WHYPE).balanceOf(makeAddr("attacker")), 0); // fee went to the fixed relayer in extData
    }

    function test_nonAllowedTarget_rejected() public {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1);
        o.target = address(0xdead);
        bytes memory sig = _sign(_key("ticketA"), o);
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        vm.expectRevert("target not allowed");
        adapter.execute(p, e, o, sig);
    }

    // ------------------------------------------------------------ two-leg orders (Montra via KNTQ / MONTRA shape)

    MockERC20 kntq;
    MockExactInRouter leg1;
    MockExactInRouter leg2;

    function _twoLegSetup() internal {
        kntq = new MockERC20("Kinetiq", "KNTQ");
        leg1 = new MockExactInRouter();
        leg2 = new MockExactInRouter();
        _allowTarget(address(leg1)); // test deployment: both legs are allowed swap targets
        _allowTarget(address(leg2));
    }

    function _twoLeg(string memory k, address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut)
        internal
        view
        returns (TicketSwapAdapter.Order memory o)
    {
        o.ticket = _id(k);
        o.target = address(leg1);
        o.callData = abi.encodeCall(MockExactInRouter.swapExactIn, (tokenIn, address(kntq), amountIn, 0, TICKET));
        o.tokenOut = tokenOut;
        o.minOut = minOut;
        o.deadline = uint64(block.timestamp + 10);
        o.encryptedOutput = hex"c0ffee";
        o.mid = address(kntq);
        o.target2 = address(leg2);
        o.callData2 = abi.encodeCall(MockExactInRouter.swapExactIn, (address(kntq), tokenOut, 0, minOut, TICKET));
        o.amountOffset2 = 68;
    }

    function test_twoLegBuyTicket_executes() public {
        _twoLegSetup();
        leg1.setRate(280, 1);
        leg2.setRate(1, 140); // 2x overall
        uint256 net = 1 ether - 0.003 ether;
        TicketSwapAdapter.Order memory o = _twoLeg("ticketA", WHYPE, MEME, net, net * 2);
        vm.recordLogs();
        (uint256 out, uint256 gasUsed) = _exec("ticketA", o, _sign(_key("ticketA"), o), RELAYER);
        (bytes32 last,) = _lastCommitments(vm.getRecordedLogs());
        assertEq(out, net * 2);
        assertEq(out, json.readUint(".position.amount")); // same note the single-leg test produces
        assertEq(last, _outCommitment("ticketA", out, MEME));
        assertEq(IERC20(MEME).balanceOf(address(vault)), out);
        assertEq(kntq.balanceOf(address(leg2)), net * 280); // all of leg 1's output went into leg 2
        assertEq(IERC20(WHYPE).balanceOf(TICKET), 0);
        assertEq(kntq.balanceOf(TICKET), 0);
        assertEq(IERC20(MEME).balanceOf(TICKET), 0);
        assertEq(kntq.allowance(TICKET, address(leg2)), 0);
        assertEq(IERC20(WHYPE).allowance(TICKET, address(leg1)), 0);
        emit log_named_uint("gas: two-leg ticket buy (execute, mock routers)", gasUsed);
    }

    function test_twoLegSellTicket_executes() public {
        _buyA();
        _twoLegSetup();
        leg1.setRate(1, 1000);
        leg2.setRate(2000, 1); // 2x overall
        uint256 amount = json.readUint(".sell100.amount");
        uint256 net = amount - (amount * 30) / 10_000;
        uint256 expected = (net / 1000) * 2000;
        TicketSwapAdapter.Order memory o = _twoLeg("sell100", MEME, WHYPE, net, expected);
        (uint256 out,) = _exec("sell100", o, _sign(_key("sell100"), o), otherRelayer);
        assertEq(out, expected);
        assertEq(kntq.balanceOf(TICKET), 0);
    }

    function test_twoLegTicket_leg2NotWhitelisted_slippage_leftover_reentrancy() public {
        _twoLegSetup();
        SottoVault.Proof memory p = _proof("ticketA");
        SottoVault.ExtData memory e = _ext("ticketA");
        uint256 net = 1 ether - 0.003 ether;

        TicketSwapAdapter.Order memory o = _twoLeg("ticketA", WHYPE, MEME, net, 1);
        o.target2 = ROUTER;
        _disallowTarget(ROUTER); // test deployment: ROUTER is no longer an allowed swap target
        bytes memory sig = _sign(_key("ticketA"), o);
        vm.expectRevert("target not allowed");
        adapter.execute(p, e, o, sig);

        o = _twoLeg("ticketA", WHYPE, MEME, net, type(uint128).max);
        o.callData2 = abi.encodeCall(MockExactInRouter.swapExactIn, (address(kntq), MEME, 0, 0, TICKET));
        sig = _sign(_key("ticketA"), o);
        vm.expectRevert("slippage");
        adapter.execute(p, e, o, sig);

        leg2.setPullBps(5_000);
        o = _twoLeg("ticketA", WHYPE, MEME, net, 1);
        sig = _sign(_key("ticketA"), o);
        vm.expectRevert("mid leftover");
        adapter.execute(p, e, o, sig);
        leg2.setPullBps(10_000);

        leg2.setReenter(TICKET, abi.encodeCall(TicketSwapAdapter.execute, (p, e, o, sig)));
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        adapter.execute(p, e, o, sig);
        leg2.setReenter(address(0), "");

        // a signed two-leg order cannot be altered by the relayer (leg 2 is part of the EIP-712 order)
        TicketSwapAdapter.Order memory t = _twoLeg("ticketA", WHYPE, MEME, net, 1); // a copy (memory structs alias)
        t.amountOffset2 = 100;
        vm.expectRevert("bad order signature");
        adapter.execute(p, e, t, sig);
        t = _twoLeg("ticketA", WHYPE, MEME, net, 1);
        t.target2 = address(leg1);
        vm.expectRevert("bad order signature");
        adapter.execute(p, e, t, sig);

        // the ticket is still usable after all those failures
        (uint256 out,) = _exec("ticketA", o, sig, RELAYER);
        assertEq(out, net * 4); // mock legs pay 2x each
    }

    function test_clientSignedTwoLegOrder_hashMatches() public view {
        string memory k = ".clientOrder2.order";
        TicketSwapAdapter.Order memory o;
        o.ticket = json.readBytes32(string.concat(k, ".ticket"));
        o.executor = json.readAddress(string.concat(k, ".executor"));
        o.target = json.readAddress(string.concat(k, ".target"));
        o.callData = json.readBytes(string.concat(k, ".callData"));
        o.nativeIn = json.readBool(string.concat(k, ".nativeIn"));
        o.nativeOut = json.readBool(string.concat(k, ".nativeOut"));
        o.usePermit2 = json.readBool(string.concat(k, ".usePermit2"));
        o.tokenOut = json.readAddress(string.concat(k, ".tokenOut"));
        o.minOut = json.readUint(string.concat(k, ".minOut"));
        o.deadline = uint64(json.readUint(string.concat(k, ".deadline")));
        o.encryptedOutput = json.readBytes(string.concat(k, ".encryptedOutput"));
        o.mid = json.readAddress(string.concat(k, ".mid"));
        o.target2 = json.readAddress(string.concat(k, ".target2"));
        o.callData2 = json.readBytes(string.concat(k, ".callData2"));
        o.amountOffset2 = json.readUint(string.concat(k, ".amountOffset2"));
        o.usePermit2Leg2 = json.readBool(string.concat(k, ".usePermit2Leg2"));
        assertTrue(o.mid != address(0));
        assertEq(adapter.hashOrder(o), json.readBytes32(".clientOrder2.digest"));
        assertEq(
            ECDSA.recover(adapter.hashOrder(o), json.readBytes(".clientOrder2.signature")), json.readAddress(".ticketA.orderSigner")
        );
    }

    // ------------------------------------------------------------ sell tickets

    function _buyA() internal {
        TicketSwapAdapter.Order memory o = _order("ticketA", WHYPE, MEME, 1);
        _exec("ticketA", o, _sign(_key("ticketA"), o), RELAYER);
        assertEq(vault.nextIndex(), 16);
    }

    function test_sell100_afterBuy() public {
        _buyA();
        uint256 amount = json.readUint(".sell100.amount"); // 3 significant digits: 1.99 of 1.994
        TicketSwapAdapter.Order memory o = _order("sell100", MEME, WHYPE, 3.9 ether);
        vm.recordLogs();
        (uint256 out, uint256 gasUsed) = _exec("sell100", o, _sign(_key("sell100"), o), otherRelayer);
        (bytes32 last,) = _lastCommitments(vm.getRecordedLogs());
        uint256 fee = (amount * 30) / 10_000;
        assertEq(out, (amount - fee) * 2);
        assertEq(last, _outCommitment("sell100", out, WHYPE));
        assertEq(IERC20(WHYPE).balanceOf(otherRelayer), json.readUint(".gasFee")); // gas-note fee, open ticket
        assertEq(IERC20(MEME).balanceOf(address(vault)), json.readUint(".position.amount") - amount); // change note
        emit log_named_uint("gas: ticket sell (execute)", gasUsed);
    }

    function test_sellTicket_onlyWhypeOut() public {
        _buyA();
        TicketSwapAdapter.Order memory o = _order("sell100", MEME, MEME, 1);
        bytes memory sig = _sign(_key("sell100"), o);
        SottoVault.Proof memory p = _proof("sell100");
        SottoVault.ExtData memory e = _ext("sell100");
        vm.expectRevert("token not allowed by ticket");
        adapter.execute(p, e, o, sig);
    }

    function test_sell50_then_sell100_isDead() public {
        _buyA();
        TicketSwapAdapter.Order memory o = _order("sell50", MEME, WHYPE, 1);
        _exec("sell50", o, _sign(_key("sell50"), o), RELAYER);
        // both sell tickets spend the same position note: the 100% ticket died with the 50% sell
        o = _order("sell100", MEME, WHYPE, 1);
        bytes memory sig = _sign(_key("sell100"), o);
        SottoVault.Proof memory p = _proof("sell100");
        SottoVault.ExtData memory e = _ext("sell100");
        vm.expectRevert("Input is already spent");
        adapter.execute(p, e, o, sig);
    }

    // ------------------------------------------------------------ client library compatibility

    function test_clientSignedOrder_verifiesAndExecutes() public {
        string memory k = ".clientOrder.order";
        TicketSwapAdapter.Order memory o;
        o.ticket = json.readBytes32(string.concat(k, ".ticket"));
        o.executor = json.readAddress(string.concat(k, ".executor"));
        o.target = json.readAddress(string.concat(k, ".target"));
        o.callData = json.readBytes(string.concat(k, ".callData"));
        o.nativeIn = json.readBool(string.concat(k, ".nativeIn"));
        o.nativeOut = json.readBool(string.concat(k, ".nativeOut"));
        o.usePermit2 = json.readBool(string.concat(k, ".usePermit2"));
        o.tokenOut = json.readAddress(string.concat(k, ".tokenOut"));
        o.minOut = json.readUint(string.concat(k, ".minOut"));
        o.deadline = uint64(json.readUint(string.concat(k, ".deadline")));
        o.encryptedOutput = json.readBytes(string.concat(k, ".encryptedOutput"));
        o.mid = json.readAddress(string.concat(k, ".mid"));
        o.target2 = json.readAddress(string.concat(k, ".target2"));
        o.callData2 = json.readBytes(string.concat(k, ".callData2"));
        o.amountOffset2 = json.readUint(string.concat(k, ".amountOffset2"));
        o.usePermit2Leg2 = json.readBool(string.concat(k, ".usePermit2Leg2"));
        bytes memory sig = json.readBytes(".clientOrder.signature");

        assertEq(block.chainid, json.readUint(".chainId"));
        assertEq(adapter.hashOrder(o), json.readBytes32(".clientOrder.digest")); // client library EIP-712 == contract EIP-712
        assertEq(ECDSA.recover(adapter.hashOrder(o), sig), json.readAddress(".ticketA.orderSigner"));
        vm.warp(o.deadline - 5);
        MockRouter(ROUTER).setTokenIn(IERC20(WHYPE));
        (uint256 out,) = _exec("ticketA", o, sig, RELAYER);
        assertEq(out, json.readUint(".position.amount"));
    }

    // ------------------------------------------------------------ Fast mode: session funding

    function test_sessionFunding_paysNativeHype() public {
        SottoVault.Proof memory p = _proof("funding");
        SottoVault.ExtData memory e = _ext("funding");
        uint256 fee = hub.unshieldFee(SESSION, 1 ether);
        vm.prank(RELAYER);
        uint256 g0 = gasleft();
        vault.transact(p, e);
        uint256 gasUsed = g0 - gasleft();
        assertEq(SESSION.balance, 1 ether - fee); // native HYPE: the session can pay gas right away
        assertEq(IERC20(WHYPE).balanceOf(SESSION), 0);
        assertEq(IERC20(WHYPE).balanceOf(FUNDING), 0);
        emit log_named_uint("gas: session funding withdrawal", gasUsed);
        emit log_named_uint("unshield fee charged", fee);
    }

    function test_sessionFunding_onlyVault() public {
        vm.expectRevert("only vault");
        SessionFundingAdapter(payable(FUNDING)).onUnshield(IERC20(WHYPE), 1, abi.encode(SESSION));
    }
}
