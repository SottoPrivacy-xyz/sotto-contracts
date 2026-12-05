// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {stdJson, Vm} from "forge-std/Test.sol";
import {SottoTestBase} from "./utils/SottoTestBase.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SottoVault} from "../contracts/vault/SottoVault.sol";
import {VaultSwapAdapter} from "../contracts/vault/VaultSwapAdapter.sol";
import {ISottoHub} from "../contracts/interfaces/ISottoHub.sol";
import {IVerifierVault} from "../contracts/interfaces/IVerifier.sol";
import {MockERC20, MockRouter} from "./mocks/Mocks.sol";
import {VaultHarness} from "./mocks/VaultHarness.sol";

/// Multi-asset vault with REAL UltraHonk proofs from packages/client/scripts/fixtures-vault.ts
contract SottoVaultTest is SottoTestBase {
    using stdJson for string;

    address constant ADAPTER = 0x000000000000000000000000000000000000Ad02;
    address constant ROUTER = 0x000000000000000000000000000000000000B001;
    address constant TOKEN_A = 0x000000000000000000000000000000000000a0A0;
    address constant TOKEN_B = 0x000000000000000000000000000000000000b0b0;
    address constant WHYPE = 0x000000000000000000000000000000000000e3e3;
    address constant RELAYER = 0x0000000000000000000000000000000000007E1A;
    address constant RECIPIENT = 0x000000000000000000000000000000000000bEEF;

    address alice = makeAddr("alice");
    address carol = makeAddr("carol");

    SottoVault vault;
    MockERC20 tokenA;
    MockERC20 tokenB;
    MockERC20 whype;
    string json;

    function setUp() public {
        json = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/vault.json"));
        deployCodeTo("test/mocks/Mocks.sol:MockERC20", abi.encode("USD Coin", "USDC"), TOKEN_A);
        deployCodeTo("test/mocks/Mocks.sol:MockERC20", abi.encode("Meme", "MEME"), TOKEN_B);
        deployCodeTo("test/mocks/Mocks.sol:MockERC20", abi.encode("Wrapped HYPE", "WHYPE"), WHYPE);
        tokenA = MockERC20(TOKEN_A);
        tokenB = MockERC20(TOKEN_B);
        whype = MockERC20(WHYPE);

        // Test fixture: the vault (VaultHarness = SottoVault + test-only entry points for the gas breakdown) with
        // its UltraHonk verifier, depth-32 tree and 4096-root history; a mock router behind VaultSwapAdapter at
        // ADAPTER; TOKEN_A and WHYPE accepted, TOKEN_B accepted as a verified token.
        vault = _deployVaultFixture(TOKEN_A, WHYPE, ADAPTER, ROUTER);

        tokenA.mint(alice, 1000 ether);
        tokenA.mint(carol, 1000 ether);
        whype.mint(alice, 10 ether);
        tokenB.mint(address(0xb0b), 1); // non-zero supply for the token check
    }

    // ------------------------------------------------------------ helpers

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

    function _shield(address who, IERC20 token, string memory k) internal {
        vm.startPrank(who);
        token.approve(address(vault), type(uint256).max);
        vault.shield(
            token,
            json.readUint(string.concat(".", k, ".amount")),
            json.readUint(string.concat(".", k, ".notePubkey")),
            json.readUint(string.concat(".", k, ".blinding")),
            json.readBytes(string.concat(".", k, ".encryptedOutput"))
        );
        vm.stopPrank();
    }

    /// transact with a gas log: execution gas + EIP-2028 calldata gas (what the relayer pays on top of 21k)
    function _measured(string memory label, SottoVault.Proof memory p, SottoVault.ExtData memory e) internal {
        bytes memory cd = abi.encodeCall(SottoVault.transact, (p, e));
        uint256 cdGas;
        for (uint256 i; i < cd.length; i++) cdGas += cd[i] == 0 ? 4 : 16;
        vault.transact(p, e);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint(string.concat(label, " execution gas"), used);
        emit log_named_uint(string.concat(label, " calldata gas"), cdGas);
        emit log_named_uint(string.concat(label, " tx gas (21k + calldata + execution)"), 21_000 + cdGas + used);
        emit log_named_uint(string.concat(label, " calldata bytes"), cd.length);
    }

    function test_gasReport() public {
        _setup3();
        SottoVault.Proof memory p = _proof("transfer");
        SottoVault.ExtData memory e = _ext("transfer");
        assertTrue(vault.verifyProof(p, e));
        emit log_named_uint("verifyProof gas", vm.lastCallGas().gasTotalUsed);
        emit log_named_uint("proof bytes", p.proof.length);
        _measured("transfer", p, e);
        _measured("withdraw", _proof("withdraw"), _ext("withdraw"));
        _measured("swap", _proof("swap"), _ext("swap"));
    }

    function test_gasBreakdown() public {
        _setup3();
        VaultHarness h = VaultHarness(address(vault));
        string[3] memory ks = [string("transfer"), "withdraw", "swap"];
        for (uint256 i; i < 3; i++) {
            SottoVault.Proof memory p = _proof(ks[i]);
            SottoVault.ExtData memory e = _ext(ks[i]);
            uint256 snap = vm.snapshotState();
            h.gasChecks(p, e);
            emit log_named_uint(string.concat(ks[i], " checks (root, extDataHash, publicAmount)"), vm.lastCallGas().gasTotalUsed);
            vault.verifyProof(p, e);
            emit log_named_uint(string.concat(ks[i], " verifyProof"), vm.lastCallGas().gasTotalUsed);
            h.gasNullifiers(p.inputNullifiers);
            emit log_named_uint(string.concat(ks[i], " nullifiers (3 checks + writes + events)"), vm.lastCallGas().gasTotalUsed);
            h.gasTree(p.outputCommitments);
            emit log_named_uint(string.concat(ks[i], " tree (4 leaves, 1 root)"), vm.lastCallGas().gasTotalUsed);
            h.gasCommitmentEvents(p.outputCommitments, e);
            emit log_named_uint(string.concat(ks[i], " commitment events"), vm.lastCallGas().gasTotalUsed);
            vm.revertToState(snap);
            _measured(ks[i], p, e);
        }
    }

    function _deposit() internal {
        vm.startPrank(alice);
        tokenA.approve(address(vault), type(uint256).max);
        vault.transact(_proof("deposit"), _ext("deposit"));
        vm.stopPrank();
    }

    function _setup3() internal {
        _deposit();
        _shield(alice, IERC20(WHYPE), "shieldGas");
        _shield(carol, IERC20(TOKEN_A), "shield");
    }

    // ------------------------------------------------------------ tests

    function test_fullFlowOneTreeManyTokens() public {
        // 1. deposit 100 A with a proof: deposits are free
        _deposit();
        assertEq(tokenA.balanceOf(address(vault)), 100 ether);
        assertEq(vault.nextIndex(), 4); // 3 outputs + padding

        // 2-3. proofless shields of two different tokens into the same tree
        _shield(alice, IERC20(WHYPE), "shieldGas");
        _shield(carol, IERC20(TOKEN_A), "shield");
        assertEq(vault.nextIndex(), 8);
        assertEq(whype.balanceOf(address(vault)), 1 ether);
        assertEq(tokenA.balanceOf(address(vault)), 150 ether);

        // 4. hidden-asset transfer: the token is not in the transaction, the relayer is paid in WHYPE
        SottoVault.ExtData memory t = _ext("transfer");
        assertEq(t.token, address(0), "transfer must not name its token");
        assertEq(t.gasToken, WHYPE);
        vm.recordLogs();
        vm.prank(RELAYER);
        vault.transact(_proof("transfer"), t);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; i++) {
            for (uint256 j; j < logs[i].topics.length; j++) {
                assertTrue(logs[i].topics[j] != bytes32(uint256(uint160(TOKEN_A))), "token A appears in a log topic");
            }
        }
        assertEq(tokenA.balanceOf(address(vault)), 150 ether, "no A moved");
        assertEq(whype.balanceOf(RELAYER), 0.01 ether, "relayer paid from the gas note");

        // double spend fails
        vm.expectRevert("Input is already spent");
        vault.transact(_proof("transfer"), _ext("transfer"));

        // 5. Bob withdraws 40 A: relayer 1 A, protocol fee, recipient the rest
        vault.transact(_proof("withdraw"), _ext("withdraw"));
        assertEq(tokenA.balanceOf(RELAYER), 1 ether);
        assertEq(tokenA.balanceOf(RECIPIENT), 39 ether - 0.117 ether);
        assertEq(tokenA.balanceOf(address(vault)), 110 ether);

        // 6. Carol swaps 50 A -> B, the output goes back into the same vault
        vault.transact(_proof("swap"), _ext("swap"));
        assertEq(tokenA.balanceOf(address(vault)), 60 ether);
        assertEq(tokenB.balanceOf(address(vault)), 99.7 ether);
        assertEq(tokenA.balanceOf(ADAPTER), 0);
        assertEq(tokenB.balanceOf(ADAPTER), 0);
    }

    function test_cannotWithdrawAnotherToken() public {
        _setup3();
        vault.transact(_proof("transfer"), _ext("transfer"));
        vault.transact(_proof("withdraw"), _ext("withdraw"));
        vault.transact(_proof("swap"), _ext("swap"));
        // honest proof withdraws Alice's 60 A; relabelled as B the verifier refuses it
        SottoVault.Proof memory p = _proof("badAsset");
        SottoVault.ExtData memory e = _ext("badAsset");
        assertTrue(vault.verifyProof(p, e), "honest proof verifies");
        e.token = TOKEN_B;
        assertFalse(vault.verifyProof(p, e), "same notes cannot pay out another token");
        // and through transact the relabel is caught even earlier
        vm.expectRevert("Incorrect external data hash");
        vault.transact(p, e);
    }

    function test_tamperedExtDataRejected() public {
        _setup3();
        vault.transact(_proof("transfer"), _ext("transfer"));
        SottoVault.ExtData memory e = _ext("withdraw");
        e.recipient = makeAddr("attacker");
        SottoVault.Proof memory p = _proof("withdraw");
        vm.expectRevert("Incorrect external data hash");
        vault.transact(p, e);
    }

    function test_gasFeeCannotBeRaised() public {
        _setup3();
        SottoVault.ExtData memory e = _ext("transfer");
        e.gasFee = 0.5 ether; // relayer tries to take more WHYPE
        SottoVault.Proof memory p = _proof("transfer");
        vm.expectRevert("Incorrect external data hash");
        vault.transact(p, e);
    }

    function test_forgedProofRejected() public {
        _setup3();
        SottoVault.Proof memory p = _proof("transfer");
        p.proof[100] = p.proof[100] ^ 0x01;
        SottoVault.ExtData memory e = _ext("transfer");
        assertFalse(vault.verifyProof(p, e));
        vm.expectRevert("Invalid transaction proof");
        vault.transact(p, e);
        // a truncated proof is refused too
        p = _proof("transfer");
        bytes memory shortProof = new bytes(p.proof.length - 32);
        for (uint256 i; i < shortProof.length; i++) shortProof[i] = p.proof[i];
        p.proof = shortProof;
        assertFalse(vault.verifyProof(p, e));
    }

    function test_proofBoundToEveryPublicInput() public {
        _setup3();
        SottoVault.Proof memory p = _proof("transfer");
        SottoVault.ExtData memory e = _ext("transfer");
        assertTrue(vault.verifyProof(p, e), "honest proof verifies");
        SottoVault.Proof memory q = _proof("transfer");
        q.extDataHash = bytes32(uint256(q.extDataHash) ^ 1);
        assertFalse(vault.verifyProof(q, e), "extDataHash");
        q = _proof("transfer");
        q.root = vault.zeros(32);
        assertFalse(vault.verifyProof(q, e), "root");
        q = _proof("transfer");
        q.inputNullifiers[2] = bytes32(uint256(q.inputNullifiers[2]) ^ 1);
        assertFalse(vault.verifyProof(q, e), "gas nullifier");
        q = _proof("transfer");
        q.outputCommitments[0] = bytes32(uint256(q.outputCommitments[0]) ^ 1);
        assertFalse(vault.verifyProof(q, e), "output commitment");
        q = _proof("transfer");
        q.publicAmount = 1;
        assertFalse(vault.verifyProof(q, e), "public amount");
        SottoVault.ExtData memory f = _ext("transfer");
        f.gasToken = TOKEN_A;
        assertFalse(vault.verifyProof(p, f), "gas asset");
        f = _ext("transfer");
        f.gasFee = e.gasFee + 1;
        assertFalse(vault.verifyProof(p, f), "gas fee");
    }

    function test_nonCanonicalPublicInputRejected() public {
        _setup3();
        SottoVault.Proof memory p = _proof("transfer");
        SottoVault.ExtData memory e = _ext("transfer");
        // the same nullifier + p would be a second spend of the note if the verifier reduced it mod p
        p.inputNullifiers[0] = bytes32(uint256(p.inputNullifiers[0]) + vault.FIELD_SIZE());
        assertFalse(vault.verifyProof(p, e));
    }

    function test_rootHistoryWindow() public {
        SottoVault v = new SottoVault(vault.optimizedVerifier(), vault.stockVerifier(), 32, 3, ISottoHub(_testHub()), IVerifierVault(address(0)), 0);
        _acceptToken(v, TOKEN_A); // test deployment: TOKEN_A accepted by this vault
        bytes32 r0 = v.getLastRoot();
        assertEq(r0, v.zeros(32));
        assertTrue(v.isKnownRoot(r0));
        vm.startPrank(carol);
        tokenA.approve(address(v), type(uint256).max);
        v.shield(IERC20(TOKEN_A), 1 ether, 1, 1, "");
        bytes32 r1 = v.getLastRoot();
        v.shield(IERC20(TOKEN_A), 1 ether, 2, 2, "");
        assertTrue(v.isKnownRoot(r0), "still within the last 3 roots");
        v.shield(IERC20(TOKEN_A), 1 ether, 3, 3, "");
        vm.stopPrank();
        assertFalse(v.isKnownRoot(r0), "4th root back is too old");
        assertTrue(v.isKnownRoot(r1));
        assertFalse(v.isKnownRoot(bytes32(uint256(123))));
        assertFalse(v.isKnownRoot(0));
        assertEq(v.rootHistorySize(), 3);
    }

    function test_treeMatchesClient() public view {
        // Poseidon2 on-chain = client library poseidonV2 (@zkpassport/poseidon2) = Noir Poseidon2::hash
        assertEq(vault.hashLeftRight(bytes32(uint256(1)), bytes32(uint256(2))), json.readBytes32(".vectors.p2_1_2"));
        assertEq(vault.zeros(32), json.readBytes32(".vectors.emptyRoot"));
        for (uint256 i; i < 32; i++) assertEq(vault.hashLeftRight(vault.zeros(i), vault.zeros(i)), vault.zeros(i + 1));
    }

    function test_onlyVaultCanCallAdapter() public {
        vm.expectRevert("only vault");
        VaultSwapAdapter(payable(ADAPTER)).onUnshield(IERC20(TOKEN_A), 1, "");
    }

    function test_shieldTwoNotes() public {
        vm.startPrank(alice);
        whype.approve(address(vault), type(uint256).max);
        vault.shieldTwo(
            IERC20(WHYPE),
            SottoVault.ShieldNote(2 ether, 11, 12, hex"01"),
            SottoVault.ShieldNote(0.1 ether, 13, 14, hex"02")
        );
        vm.stopPrank();
        assertEq(whype.balanceOf(address(vault)), 2.1 ether);
        assertEq(vault.nextIndex(), 2);
        vm.expectRevert("bad amount");
        vault.shieldTwo(IERC20(WHYPE), SottoVault.ShieldNote(1, 1, 1, ""), SottoVault.ShieldNote(0, 1, 1, ""));
    }

    function test_shieldCommitmentMatchesClient() public {
        vm.recordLogs();
        _shield(carol, IERC20(TOKEN_A), "shield");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 expected = json.readBytes32(".shield.commitment");
        bool seen;
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("NewCommitment(bytes32,uint256,bytes)")) {
                (bytes32 c,,) = abi.decode(logs[i].data, (bytes32, uint256, bytes));
                if (c == expected) seen = true;
            }
        }
        assertTrue(seen, "on-chain P2(amount, pubkey, P2(blinding, token)) = client library commitment");
    }
}
