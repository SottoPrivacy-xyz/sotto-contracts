// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, stdJson} from "forge-std/Test.sol";
import {VaultHonkVerifier} from "../contracts/verifiers/VaultHonkVerifier.sol";
import {VaultHonkVerifierOpt} from "../contracts/verifiers/VaultHonkVerifierOpt.sol";
import {IVerifierVault} from "../contracts/interfaces/IVerifier.sol";

/// Differential test: the batch-inversion verifier (VaultHonkVerifierOpt, scripts/optimize-verifier.mjs) must accept
/// and reject exactly what the stock bb verifier does: real proofs, tampered proofs, tampered public inputs, proofs
/// paired with another transaction's inputs, random bytes.
contract VaultVerifierDiffTest is Test {
    using stdJson for string;

    IVerifierVault stock;
    IVerifierVault opt;
    string json;
    string[5] keys = ["deposit", "transfer", "withdraw", "swap", "badAsset"];
    uint256 constant FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        stock = IVerifierVault(address(new VaultHonkVerifier()));
        opt = IVerifierVault(address(new VaultHonkVerifierOpt()));
        json = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/vault.json"));
    }

    /// proof + the 12 public inputs exactly as SottoVault.verifyProof builds them
    function _load(uint256 k) internal view returns (bytes memory proof, bytes32[] memory pub) {
        string memory a = string.concat(".", keys[k % 5], ".args");
        string memory x = string.concat(".", keys[k % 5], ".extData");
        proof = json.readBytes(string.concat(a, ".proof"));
        bytes32[] memory n = json.readBytes32Array(string.concat(a, ".inputNullifiers"));
        bytes32[] memory c = json.readBytes32Array(string.concat(a, ".outputCommitments"));
        pub = new bytes32[](12);
        pub[0] = json.readBytes32(string.concat(a, ".root"));
        pub[1] = bytes32(json.readUint(string.concat(a, ".publicAmount")));
        pub[2] = bytes32(uint256(uint160(json.readAddress(string.concat(x, ".token")))));
        pub[3] = bytes32(json.readUint(string.concat(x, ".gasFee")));
        pub[4] = bytes32(uint256(uint160(json.readAddress(string.concat(x, ".gasToken")))));
        pub[5] = json.readBytes32(string.concat(a, ".extDataHash"));
        for (uint256 i; i < 3; i++) {
            pub[6 + i] = n[i];
            pub[9 + i] = c[i];
        }
    }

    function _ok(IVerifierVault v, bytes memory proof, bytes32[] memory pub) internal view returns (bool) {
        try v.verify(proof, pub) returns (bool r) {
            return r;
        } catch {
            return false;
        }
    }

    function _same(bytes memory proof, bytes32[] memory pub) internal view returns (bool) {
        bool a = _ok(stock, proof, pub);
        bool b = _ok(opt, proof, pub);
        assertEq(a, b, "stock and optimized verifier disagree");
        return a;
    }

    function test_validProofsAgreeAndGas() public {
        for (uint256 k; k < 5; k++) {
            (bytes memory proof, bytes32[] memory pub) = _load(k);
            assertTrue(stock.verify(proof, pub));
            uint256 gs = vm.lastCallGas().gasTotalUsed;
            assertTrue(opt.verify(proof, pub));
            uint256 go = vm.lastCallGas().gasTotalUsed;
            if (k == 1) {
                emit log_named_uint("stock verify gas", gs);
                emit log_named_uint("optimized verify gas", go);
                emit log_named_uint("saved", gs - go);
            }
        }
    }

    function testFuzz_tamperedProofByte(uint256 k, uint256 pos, uint8 x) public view {
        x = uint8(bound(x, 1, 255));
        (bytes memory proof, bytes32[] memory pub) = _load(k);
        pos = bound(pos, 0, proof.length - 1);
        proof[pos] = proof[pos] ^ bytes1(x);
        assertFalse(_same(proof, pub));
    }

    function testFuzz_tamperedProofWord(uint256 k, uint256 word, uint256 value) public view {
        (bytes memory proof, bytes32[] memory pub) = _load(k);
        word = bound(word, 0, proof.length / 32 - 1);
        bytes32 old;
        assembly {
            old := mload(add(add(proof, 0x20), mul(word, 0x20)))
        }
        vm.assume(bytes32(value) != old);
        assembly {
            mstore(add(add(proof, 0x20), mul(word, 0x20)), value)
        }
        assertFalse(_same(proof, pub));
    }

    function testFuzz_tamperedPublicInput(uint256 k, uint256 idx, uint256 value) public view {
        (bytes memory proof, bytes32[] memory pub) = _load(k);
        idx = bound(idx, 0, 11);
        value = bound(value, 0, FIELD - 1);
        vm.assume(bytes32(value) != pub[idx]);
        pub[idx] = bytes32(value);
        assertFalse(_same(proof, pub));
    }

    function testFuzz_otherTransactionsInputs(uint256 i, uint256 j) public view {
        i = bound(i, 0, 4);
        j = bound(j, 0, 4);
        vm.assume(i != j);
        (bytes memory proof,) = _load(i);
        (, bytes32[] memory pub) = _load(j);
        assertFalse(_same(proof, pub));
    }

    function testFuzz_randomProof(bytes32 seed) public view {
        (bytes memory proof, bytes32[] memory pub) = _load(uint256(seed));
        for (uint256 w; w < proof.length / 32; w++) {
            bytes32 r = keccak256(abi.encode(seed, w));
            assembly {
                mstore(add(add(proof, 0x20), mul(w, 0x20)), r)
            }
        }
        assertFalse(_same(proof, pub));
    }

    function test_wrongLengthAndInputCount() public view {
        (bytes memory proof, bytes32[] memory pub) = _load(1);
        bytes memory shortProof = new bytes(proof.length - 32);
        assertFalse(_same(shortProof, pub));
        bytes32[] memory fewer = new bytes32[](11);
        for (uint256 i; i < 11; i++) fewer[i] = pub[i];
        assertFalse(_same(proof, fewer));
        pub[3] = bytes32(FIELD); // non-canonical
        assertFalse(_same(proof, pub));
    }
}
