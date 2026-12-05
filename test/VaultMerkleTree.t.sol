// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {VaultMerkleTree} from "../contracts/vault/VaultMerkleTree.sol";

contract TreeHarness is VaultMerkleTree {
    constructor(uint32 levels_) VaultMerkleTree(levels_, 1000) {}

    function insertPair(bytes32 a, bytes32 b) external {
        _insert(a, b);
    }

    function insertMany(bytes32[] memory leaves) external {
        _insertMany(leaves);
    }
}

/// _insertMany (one pass, one root) must build exactly the tree that pair-by-pair _insert builds.
contract VaultMerkleTreeTest is Test {
    function _leaf(uint256 seed, uint256 i) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(seed, i))) % 21888242871839275222246405745257275088548364400416034343698204186575808495617);
    }

    /// random mix of 2-leaf (shield) and 4/6/8-leaf appends, small tree so it also fills up
    function testFuzz_insertManyEqualsPairInserts(uint256 seed, uint8 ops) public {
        TreeHarness a = new TreeHarness(6);
        TreeHarness b = new TreeHarness(6);
        uint256 n;
        for (uint256 op; op < bound(ops, 1, 12); op++) {
            uint256 k = 2 * (1 + (uint256(keccak256(abi.encode(seed, "k", op))) % 4)); // 2, 4, 6 or 8 leaves
            if (n + k > 64) break;
            bytes32[] memory leaves = new bytes32[](k);
            for (uint256 j; j < k; j++) leaves[j] = _leaf(seed, n + j);
            for (uint256 j; j < k; j += 2) a.insertPair(leaves[j], leaves[j + 1]);
            b.insertMany(leaves);
            n += k;
            assertEq(b.getLastRoot(), a.getLastRoot(), "same root");
            assertEq(b.nextIndex(), a.nextIndex());
            assertTrue(b.isKnownRoot(a.getLastRoot()));
            // filledSubtrees may differ where a left node is never read again; every later root still matches
        }
    }

    function test_fullTree() public {
        TreeHarness t = new TreeHarness(3);
        bytes32[] memory leaves = new bytes32[](8);
        for (uint256 j; j < 8; j++) leaves[j] = _leaf(1, j);
        t.insertMany(leaves);
        bytes32[] memory two = new bytes32[](2);
        vm.expectRevert("Merkle tree is full");
        t.insertMany(two);
        bytes32[] memory odd = new bytes32[](3);
        vm.expectRevert("bad leaf count");
        t.insertMany(odd);
    }

    function test_insertGas() public {
        TreeHarness a = new TreeHarness(32);
        TreeHarness b = new TreeHarness(32);
        bytes32[] memory leaves = new bytes32[](4);
        // warm up both trees to a steady state (filled subtrees non-zero), aligned and unaligned positions
        for (uint256 r; r < 6; r++) {
            for (uint256 j; j < 4; j++) leaves[j] = _leaf(r, j);
            a.insertPair(leaves[0], leaves[1]);
            uint256 ga = vm.lastCallGas().gasTotalUsed;
            a.insertPair(leaves[2], leaves[3]);
            ga += vm.lastCallGas().gasTotalUsed;
            b.insertMany(leaves);
            uint256 gb = vm.lastCallGas().gasTotalUsed;
            if (r == 5) {
                emit log_named_uint("two pair inserts gas", ga);
                emit log_named_uint("4-leaf insertMany gas", gb);
            }
        }
        a.insertPair(_leaf(9, 0), _leaf(9, 1)); // a shield: now unaligned
        b.insertPair(_leaf(9, 0), _leaf(9, 1));
        for (uint256 j; j < 4; j++) leaves[j] = _leaf(7, j);
        b.insertMany(leaves);
        emit log_named_uint("4-leaf insertMany gas, unaligned", vm.lastCallGas().gasTotalUsed);
        a.insertPair(leaves[0], leaves[1]);
        a.insertPair(leaves[2], leaves[3]);
        assertEq(a.getLastRoot(), b.getLastRoot());
    }
}
