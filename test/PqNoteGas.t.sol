// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, stdJson} from "forge-std/Test.sol";
import {SottoVault} from "../contracts/vault/SottoVault.sol";

/// the length-dependent pieces of SottoVault.transact, measured inside the call (gasleft), so the numbers are execution
/// gas only (a test's vm.lastCallGas also counts the call's own calldata)
contract NoteGasProbe {
    event NewCommitment(bytes32 commitment, uint256 index, bytes encryptedOutput);

    /// the NewCommitment events of one transaction (SottoVault._transact)
    function events(bytes32[3] calldata c, SottoVault.ExtData calldata e) external returns (uint256 used) {
        uint256 g = gasleft();
        emit NewCommitment(c[0], 1, e.encryptedOutput1);
        emit NewCommitment(c[1], 2, e.encryptedOutput2);
        emit NewCommitment(c[2], 3, e.encryptedGasOutput);
        emit NewCommitment(bytes32(0), 4, "");
        used = g - gasleft();
    }

    /// SottoVault.hashExtData
    function hash(SottoVault.ExtData calldata e) external view returns (uint256 used) {
        uint256 g = gasleft();
        bytes32 hsh = keccak256(abi.encode(e));
        used = g - gasleft();
        if (hsh == bytes32(0)) used = 0;
    }
}

/// Gas of post-quantum (hybrid x25519 + ML-KEM-768) notes: what changes in a vault transaction when its three
/// encrypted outputs are 1224 bytes instead of 159 (packages/client/src/encryption.ts). The proof, tree and nullifier
/// work do not depend on the note length; calldata, the extData hash and the NewCommitment events do.
///   forge test --match-contract PqNoteGasTest -vv
contract PqNoteGasTest is Test {
    using stdJson for string;

    NoteGasProbe probe;
    string json;

    function setUp() public {
        json = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/vault.json"));
        probe = new NoteGasProbe();
    }

    function _proof() internal view returns (SottoVault.Proof memory p) {
        string memory a = ".transfer.args";
        p.proof = json.readBytes(string.concat(a, ".proof"));
        p.root = json.readBytes32(string.concat(a, ".root"));
        bytes32[] memory n = json.readBytes32Array(string.concat(a, ".inputNullifiers"));
        bytes32[] memory c = json.readBytes32Array(string.concat(a, ".outputCommitments"));
        for (uint256 i; i < 3; i++) {
            p.inputNullifiers[i] = n[i];
            p.outputCommitments[i] = c[i];
        }
    }

    function _ext(uint256 noteLen, uint256 salt) internal pure returns (SottoVault.ExtData memory e) {
        e.recipient = address(0);
        e.token = address(0);
        e.relayer = address(0x7E1A);
        e.fee = 0;
        e.gasToken = address(0xe3e3);
        e.gasFee = 1e15;
        e.encryptedOutput1 = _random(noteLen, salt);
        e.encryptedOutput2 = _random(noteLen, salt + 1);
        e.encryptedGasOutput = _random(noteLen, salt + 2);
        e.adapterData = "";
    }

    /// ciphertext-like bytes (no zero bytes in practice, like real ciphertexts: 16 gas each)
    function _random(uint256 n, uint256 salt) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; i++) b[i] = bytes1(uint8(uint256(keccak256(abi.encode(salt, i))) % 255) + 1);
    }

    function _calldataGas(bytes memory cd) internal pure returns (uint256 g) {
        for (uint256 i; i < cd.length; i++) g += cd[i] == 0 ? 4 : 16;
    }

    function test_pqNoteGas() public {
        SottoVault.Proof memory p = _proof();
        uint256[2] memory lens = [uint256(159), 1224];
        uint256[2] memory cdBytes;
        uint256[2] memory cdGas;
        uint256[2] memory evGas;
        uint256[2] memory hashGas;
        for (uint256 k; k < 2; k++) {
            SottoVault.ExtData memory e = _ext(lens[k], 7);
            bytes memory cd = abi.encodeCall(SottoVault.transact, (p, e));
            cdBytes[k] = cd.length;
            cdGas[k] = _calldataGas(cd);
            evGas[k] = probe.events(p.outputCommitments, e);
            hashGas[k] = probe.hash(e);
        }
        emit log_named_uint("transact calldata bytes, 159-byte notes", cdBytes[0]);
        emit log_named_uint("transact calldata bytes, 1224-byte notes", cdBytes[1]);
        emit log_named_uint("delta calldata bytes", cdBytes[1] - cdBytes[0]);
        emit log_named_uint("delta calldata gas (EIP-2028)", cdGas[1] - cdGas[0]);
        emit log_named_uint("NewCommitment events gas, 159", evGas[0]);
        emit log_named_uint("NewCommitment events gas, 1224", evGas[1]);
        emit log_named_uint("delta events gas", evGas[1] - evGas[0]);
        emit log_named_uint("delta extData hash gas", hashGas[1] - hashGas[0]);
        uint256 delta = (cdGas[1] - cdGas[0]) + (evGas[1] - evGas[0]) + (hashGas[1] - hashGas[0]);
        emit log_named_uint("delta L2 gas per hybrid transaction (calldata + events + hash)", delta);
        // 3 x 1065 more note bytes, plus ABI padding
        assertEq(cdBytes[1] - cdBytes[0], 3 * (1248 - 160));
        assertLt(delta, 100_000);
    }
}
