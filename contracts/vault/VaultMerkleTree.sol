// SPDX-License-Identifier: MIT
// Merkle tree of the multi-asset vault. Same insert logic as MerkleTreeWithHistory (adapted from Tornado Nova,
// MIT, https://github.com/tornadocash/tornado-nova), with two changes:
//   * nodes are hashed with Poseidon2 (as in the UltraHonk vault circuit) instead of circomlib Poseidon
//   * the root history length is a constructor parameter and the lookup is O(1): every root remembers the insert
//     number that produced it, so a proof against any of the last `rootHistorySize` roots is accepted without
//     scanning a ring buffer (old proofs, e.g. proofs prepared in advance, stay cheap to check)
pragma solidity ^0.8.24;

import {Poseidon2} from "./Poseidon2.sol";

abstract contract VaultMerkleTree {
    uint256 public constant FIELD_SIZE = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // keccak256("tornado") % FIELD_SIZE. Nobody knows a preimage of it, so it is also an unspendable leaf.
    uint256 public constant ZERO_VALUE = 21663839004416932945382355908790599225266501822907911457504978515578255421292;

    uint32 public immutable levels;
    /// @notice how many of the latest roots a proof may use (roots, not transactions: a transaction adds two)
    uint32 public immutable rootHistorySize;

    mapping(uint256 => bytes32) public filledSubtrees;
    /// @notice root => number of the insert that produced it (the empty tree is insert 1); 0 = never a root
    mapping(bytes32 => uint256) public rootSeq;
    /// @notice number of the latest insert (= rootSeq of the current root)
    uint64 public rootCount;
    uint32 public nextIndex;
    bytes32 internal currentRoot;

    constructor(uint32 _levels, uint32 _rootHistorySize) {
        require(_levels > 0 && _levels <= 32, "bad levels");
        require(_rootHistorySize > 0, "bad root history");
        levels = _levels;
        rootHistorySize = _rootHistorySize;
        for (uint32 i = 0; i < _levels; i++) {
            filledSubtrees[i] = zeros(i);
        }
        bytes32 root = zeros(_levels);
        currentRoot = root;
        rootCount = 1;
        rootSeq[root] = 1;
    }

    function hashLeftRight(bytes32 _left, bytes32 _right) public pure returns (bytes32) {
        require(uint256(_left) < FIELD_SIZE, "_left should be inside the field");
        require(uint256(_right) < FIELD_SIZE, "_right should be inside the field");
        return bytes32(Poseidon2.hash2(uint256(_left), uint256(_right)));
    }

    // Inserts pairs of leaves (Tornado Nova design)
    function _insert(bytes32 _leaf1, bytes32 _leaf2) internal returns (uint32 index) {
        uint32 _nextIndex = nextIndex;
        require(uint256(_nextIndex) + 2 <= _capacity(), "Merkle tree is full");
        uint32 currentIndex = _nextIndex / 2;
        bytes32 currentLevelHash = hashLeftRight(_leaf1, _leaf2);
        bytes32 left;
        bytes32 right;

        for (uint32 i = 1; i < levels; i++) {
            if (currentIndex % 2 == 0) {
                left = currentLevelHash;
                right = zeros(i);
                filledSubtrees[i] = currentLevelHash;
            } else {
                left = filledSubtrees[i];
                right = currentLevelHash;
            }
            currentLevelHash = hashLeftRight(left, right);
            currentIndex /= 2;
        }

        uint64 seq = rootCount + 1;
        rootCount = seq;
        nextIndex = _nextIndex + 2;
        currentRoot = currentLevelHash;
        rootSeq[currentLevelHash] = seq;
        return _nextIndex;
    }

    /// @dev Appends an even number of leaves in one pass and records ONE new root. Upper levels shared by the new
    ///      leaves are hashed once: a 4-leaf transaction costs ~25 Poseidon2 hashes instead of 46 for two pair
    ///      inserts. Same resulting tree as calling _insert for each pair (checked by the tree tests).
    function _insertMany(bytes32[] memory leaves) internal returns (uint32 index) {
        uint256 k = leaves.length;
        uint32 _nextIndex = nextIndex;
        require(k > 0 && k % 2 == 0, "bad leaf count");
        require(uint256(_nextIndex) + k <= _capacity(), "Merkle tree is full");

        uint256 m = k / 2; // nodes at the current level
        bytes32[] memory nodes = new bytes32[](m);
        for (uint256 j = 0; j < m; j++) {
            nodes[j] = hashLeftRight(leaves[2 * j], leaves[2 * j + 1]);
        }
        uint256 start = _nextIndex / 2; // index of nodes[0] at level 1

        for (uint32 i = 1; i < levels; i++) {
            uint256 end = start + m - 1;
            // remember the newest left (even) node of this level: the next insert reads it when it recomputes the
            // last node here (odd) or appends right after it (even)
            bool keep = end % 2 == 0 || m >= 2;
            bytes32 lastLeft = end % 2 == 0 ? nodes[m - 1] : (m >= 2 ? nodes[m - 2] : bytes32(0));
            uint256 first = start / 2;
            uint256 count = end / 2 - first + 1;
            // parents, computed in place (reads always stay ahead of writes)
            for (uint256 p = 0; p < count; p++) {
                uint256 li = (first + p) * 2;
                bytes32 left = li < start ? filledSubtrees[i] : nodes[li - start];
                bytes32 right = li + 1 > end ? zeros(i) : nodes[li + 1 - start];
                nodes[p] = hashLeftRight(left, right);
            }
            if (keep) filledSubtrees[i] = lastLeft;
            m = count;
            start = first;
        }

        bytes32 root = nodes[0];
        uint64 seq = rootCount + 1;
        rootCount = seq;
        nextIndex = _nextIndex + uint32(k);
        currentRoot = root;
        rootSeq[root] = seq;
        return _nextIndex;
    }

    /// @dev leaves the tree can take: 2^levels, but `nextIndex` is a uint32, so a depth-32 tree stops one pair short
    ///      of 2^32 (security review MEDIUM-3: depth 32 makes filling the tree cost ~2^31 shields)
    function _capacity() internal view returns (uint256) {
        uint256 c = uint256(1) << levels;
        return c > type(uint32).max ? type(uint32).max - 1 : c;
    }

    /// @notice true for the current root and the `rootHistorySize - 1` roots before it
    function isKnownRoot(bytes32 _root) public view returns (bool) {
        if (_root == 0) return false;
        uint256 seq = rootSeq[_root];
        return seq != 0 && rootCount - seq < rootHistorySize;
    }

    function getLastRoot() public view returns (bytes32) {
        return currentRoot;
    }

    /// @dev Zero (empty) subtree roots, levels 0..32: zeros(0) = ZERO_VALUE, zeros(i+1) = Poseidon2(zeros(i), zeros(i)).
    ///      Generated off-chain and checked against the contract by the tree tests.
    function zeros(uint256 i) public pure returns (bytes32) {
        if (i == 0) return bytes32(0x2fe54c60d3acabf3343a35b6eba15db4821b340f76e741e2249685ed4899af6c);
        else if (i == 1) return bytes32(0x23a68130b6eaf098ac9787f6db712fedac1a6e61131b8f1910882fd97ac9640c);
        else if (i == 2) return bytes32(0x104e499fe6e3a6db4c5d162e5bbadafa710350a88e9597f2ef9c7676df71f105);
        else if (i == 3) return bytes32(0x2f2b87271d226b4b46711b9678d3c7a6bb062e97c2f689132da519ca98dc8366);
        else if (i == 4) return bytes32(0x201d1cdf7deef2edc5c0a29ca0be2a090bd67ba8d9af89c3ab346a41c3695ae8);
        else if (i == 5) return bytes32(0x1ada60ac49b96655764cd021f0841f0d44e6c2fbf97bc8b41d9c9c93c4ce8418);
        else if (i == 6) return bytes32(0x1d58d460adb56c8f6ad8fe91512b0f5f81d69b16a1f828e5e25b3cfacddf812f);
        else if (i == 7) return bytes32(0x2ea62368d4712d562f3f9484206878fd038cbfeacd755e5b86a3c9b56fc184ca);
        else if (i == 8) return bytes32(0x20a3823e80100830efa9ea08e6c847d90f111922329668f7240f57708c533f1c);
        else if (i == 9) return bytes32(0x08426508015c3ee6f74cf7f55389ca579f9cdd46494bb93953984428ece81b97);
        else if (i == 10) return bytes32(0x2fb1a3a3dca3309b8363385b0af21782520eaa874a3cc499175065a7e1a2d12d);
        else if (i == 11) return bytes32(0x2e802d629926b5246d1a13f8988d0b3a09eee69ae463fddd221666bc6f440616);
        else if (i == 12) return bytes32(0x0700feb0288941fd323de28a639af903642f8499f80d2a84c41938ba0457f9a6);
        else if (i == 13) return bytes32(0x0398181ebe313c0ed828f87cf4780a3183b1dd55af42fac81e8d6d410847b826);
        else if (i == 14) return bytes32(0x2d942af183a5c9c54c2df28d2091b0effd726d4d227a38b8261f632bbe4ee84c);
        else if (i == 15) return bytes32(0x1c06fdc8e9920dd297fa61108935e41a08082393892da82015fbe17dcb3a4819);
        else if (i == 16) return bytes32(0x125e586ffbf3b6e03fe28fe84b2527de217486f197762fa7a1a7da950eec0c4f);
        else if (i == 17) return bytes32(0x2487288d5ef0130a9daeb2562585af147460eda1b54bdcb10f4e066d065effc6);
        else if (i == 18) return bytes32(0x12e8e40c0a6d4c3c68d33221cbce4a48ab608acae7681b0ed489de1559da8dce);
        else if (i == 19) return bytes32(0x1833d80a4d72124231120403abf0efa9ede8bcf37322ff82fe09703a6f49793e);
        else if (i == 20) return bytes32(0x2cc3565c2891c2801315cdad225a2ba97028ade69f99c71549f6a89d63cce5f8);
        else if (i == 21) return bytes32(0x06ab15002081d0d4e16c00a95d6f69a79344a0c8d983f8d40ecd552871f8e291);
        else if (i == 22) return bytes32(0x2654bb4b0f08b8c9e1bd8ea8b7b6f78b9663427426bb909ddc2765b8dfe9acd4);
        else if (i == 23) return bytes32(0x08e3ae3a17598651ad3fd1c71ec9933e474610edf1471babb7dfe53752201d00);
        else if (i == 24) return bytes32(0x15420fa1c989ac2309b95db7670e34e9bef83b2bf176c3031e1b3b6bcddc9baa);
        else if (i == 25) return bytes32(0x24854e3aeb79a123e6ea62ad9e9a696b3f4ca8255ef50daa04c7cb966e7f895a);
        else if (i == 26) return bytes32(0x11dbb9718fe630b545d5576ec5ed212aabb8c08718e8bf98255cb8fd497cdc00);
        else if (i == 27) return bytes32(0x090329659a36040238f44130d4436293bf50e3e9924626ab34f04843876c2ded);
        else if (i == 28) return bytes32(0x0153f8800b68c632af702ab0a284b170a31d547940b6cfe8f80cd0ed574640c6);
        else if (i == 29) return bytes32(0x1fc372a1ce5a6db26f3eb01438d8979342add6972785602a19da563d276b0688);
        else if (i == 30) return bytes32(0x1a09ee6fe8581957e27414ec9e78c4641cd544e483b612db17285764f19b4b27);
        else if (i == 31) return bytes32(0x2736d6451be553b640627683a12a4e886f061a4666e91819f8d1bbc0293ecda5);
        else if (i == 32) return bytes32(0x1f14b46be1aee521d5ebcdbdd0ec0f16dae2c43b4a56780d3fab2be2c6b539ba);
        else revert("Index out of bounds");
    }
}
