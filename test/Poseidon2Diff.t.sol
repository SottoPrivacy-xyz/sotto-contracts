// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Poseidon2} from "../contracts/vault/Poseidon2.sol";
import {VaultMerkleTree} from "../contracts/vault/VaultMerkleTree.sol";
import {LibPoseidon2} from "poseidon2-evm/src/bn254/solidity/LibPoseidon2.sol";
import {Field} from "poseidon2-evm/src/bn254/solidity/Field.sol";

contract TreeProbe is VaultMerkleTree {
    constructor() VaultMerkleTree(32, 1) {}
}

/// Differential test of the vault's Poseidon2 (contracts/vault/Poseidon2.sol = poseidon2-evm Yul, not audited) against the
/// vault circuit's own Noir code. test/fixtures/poseidon2-vectors.bin holds 10,000 items x (hash2, hash3, commitment)
/// = 30,000 outputs computed by packages/client/scripts/poseidon2-vectors.ts with the Noir sponge (noir/p2ref, executed
/// by noir_js) and checked there against zkpassport poseidon2 (Node.js) and Barretenberg (bb.js): all three agree.
/// Inputs are derived from the item index (`_inputOf`, the same function as the script's `inputOf`).
contract Poseidon2DiffTest is Test {
    uint256 constant P = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant ZERO_VALUE = 21663839004416932945382355908790599225266501822907911457504978515578255421292;
    uint256 constant ITEMS = 10_000;

    bytes vectors;
    uint256[16] edge;

    function setUp() public {
        vectors = vm.readFileBinary(string.concat(vm.projectRoot(), "/test/fixtures/poseidon2-vectors.bin"));
        edge = [
            0, 1, 2, 3, P - 1, P - 2, (P - 1) / 2, (P + 1) / 2,
            2 ** 64, 2 ** 128, 2 ** 160 - 1, 2 ** 248 - 1, 2 ** 252, 2 ** 253, ZERO_VALUE, P - 2 ** 128
        ];
    }

    /// k-th input of item i (mirror of inputOf in packages/client/scripts/poseidon2-vectors.ts)
    function _inputOf(uint256 i, uint256 k) internal view returns (uint256) {
        if (i < 4096 && k < 3) return edge[(i >> (4 * k)) & 15];
        uint256 r = uint256(keccak256(abi.encode(i, k)));
        uint256 s = uint256(keccak256(abi.encode(r)));
        uint256 shift = r >> 248;
        uint256 m = r % 8;
        if (m < 3) return s % P; // uniform field element
        if (m == 3) return edge[s % 16];
        if (m == 4) return (s >> shift) % P; // random bit length
        if (m == 5) return P - 1 - ((s >> shift) % P); // just below p
        if (m == 6) return s % 2 ** 160; // asset-like
        return s % 2 ** 248; // amount-like
    }

    function _word(bytes memory b, uint256 off) internal pure returns (uint256 w) {
        require(off + 32 <= b.length, "outside the fixture");
        assembly {
            w := mload(add(add(b, 0x20), off))
        }
    }

    function _check(uint256 from, uint256 to) internal view {
        bytes memory v = vectors;
        for (uint256 i = from; i < to; i++) {
            uint256 x0 = _inputOf(i, 0);
            uint256 x1 = _inputOf(i, 1);
            uint256 x2 = _inputOf(i, 2);
            uint256 x3 = _inputOf(i, 3);
            uint256 o = i * 96;
            if (Poseidon2.hash2(x0, x1) != _word(v, o)) revert(string.concat("CRITICAL hash2 mismatch, item ", vm.toString(i)));
            if (Poseidon2.hash3(x0, x1, x2) != _word(v, o + 32)) revert(string.concat("CRITICAL hash3 mismatch, item ", vm.toString(i)));
            if (Poseidon2.commitment(x0, x1, x2, x3) != _word(v, o + 64)) {
                revert(string.concat("CRITICAL commitment mismatch, item ", vm.toString(i)));
            }
        }
    }

    function test_fixtureShape() public view {
        assertEq(vectors.length, ITEMS * 96, "10,000 items x 3 outputs");
        // spot check against values pinned in the manifest (poseidon2-vectors.json "sample") and SottoVault.t.sol
        assertEq(Poseidon2.hash2(0, 0), _word(vectors, 0));
        assertEq(Poseidon2.hash2(1, 2), 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383);
    }

    // 4 x 2,500 items = 10,000 hash2 + 10,000 hash3 + 10,000 commitment vectors (items 0..4095: every edge pair/triple)
    function test_vectors_0() public view {
        _check(0, 2500);
    }

    function test_vectors_1() public view {
        _check(2500, 5000);
    }

    function test_vectors_2() public view {
        _check(5000, 7500);
    }

    function test_vectors_3() public view {
        _check(7500, ITEMS);
    }

    /// the vault's tree hash is the same function (with its range checks)
    function test_treeHashIsHash2() public {
        TreeProbe t = new TreeProbe();
        bytes memory v = vectors;
        for (uint256 i; i < 1000; i++) {
            uint256 j = i < 256 ? i : (i * 9 + 1700) % ITEMS; // items 0..255 = every hash2 edge pair, then mixed items
            assertEq(uint256(t.hashLeftRight(bytes32(_inputOf(j, 0)), bytes32(_inputOf(j, 1)))), _word(v, j * 96));
        }
    }

    // ---------------------------------------------------------------- invariants without the reference

    /// forge-config: default.fuzz.runs = 4096
    function testFuzz_inFieldAndDeterministic(uint256 a, uint256 b, uint256 c, uint256 d) public pure {
        a %= P;
        b %= P;
        c %= P;
        d %= P;
        uint256 h2 = Poseidon2.hash2(a, b);
        uint256 h3 = Poseidon2.hash3(a, b, c);
        uint256 cm = Poseidon2.commitment(a, b, c, d);
        assertLt(h2, P);
        assertLt(h3, P);
        assertLt(cm, P);
        assertEq(Poseidon2.hash2(a, b), h2);
        assertEq(Poseidon2.hash3(a, b, c), h3);
        assertEq(cm, Poseidon2.hash3(a, b, Poseidon2.hash2(c, d)), "commitment = P2(amount, pubkey, P2(blinding, asset))");
        // the message length is in the sponge IV: hash2(a, b) and hash3(a, b, 0) are different hashes
        assertTrue(h2 != Poseidon2.hash3(a, b, 0));
    }

    /// unbounded differential: the Yul library vs poseidon2-evm's plain Solidity version (memory, clean addmod /
    /// mulmod arithmetic, no "dirty" intermediate values)
    /// forge-config: default.fuzz.runs = 4096
    function testFuzz_yulEqualsPlainSolidity(uint256 a, uint256 b, uint256 c) public pure {
        a %= P;
        b %= P;
        c %= P;
        assertEq(
            Poseidon2.hash2(a, b),
            Field.toUint256(LibPoseidon2.hash_2(Field.toField(a), Field.toField(b))),
            "hash2"
        );
        assertEq(
            Poseidon2.hash3(a, b, c),
            Field.toUint256(LibPoseidon2.hash_3(Field.toField(a), Field.toField(b), Field.toField(c))),
            "hash3"
        );
    }

    /// near-p inputs (the "dirty" additions in the Yul linear layers are most stressed here)
    /// forge-config: default.fuzz.runs = 4096
    function testFuzz_nearModulus(uint64 da, uint64 db) public pure {
        uint256 a = P - 1 - da;
        uint256 b = P - 1 - db;
        assertEq(Poseidon2.hash2(a, b), Field.toUint256(LibPoseidon2.hash_2(Field.toField(a), Field.toField(b))));
    }

    /// Inputs >= p: the Noir circuit and bb.js REJECT them (they are not field elements), zkpassport poseidon2 and
    /// the Yul library REDUCE them mod p (poseidon2-vectors.json "nonCanonical"). So the library must never see one:
    /// every vault caller checks `< FIELD_SIZE` first (tree: hashLeftRight; shield: pubkey/blinding; amounts < 2^248;
    /// assets are 160-bit; proof outputs are range checked in verifyProof).
    function testFuzz_nonCanonicalInputsAreReducedByTheLibrary(uint256 a, uint256 b) public pure {
        assertEq(Poseidon2.hash2(a, b), Poseidon2.hash2(a % P, b % P));
    }

    function testFuzz_treeRejectsNonCanonical(uint256 a, uint256 b) public {
        TreeProbe t = new TreeProbe();
        a = bound(a, P, type(uint256).max);
        b %= P;
        vm.expectRevert("_left should be inside the field");
        t.hashLeftRight(bytes32(a), bytes32(b));
        vm.expectRevert("_right should be inside the field");
        t.hashLeftRight(bytes32(b), bytes32(a));
    }
}
