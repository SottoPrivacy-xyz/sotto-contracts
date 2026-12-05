// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BridgeBase} from "../../contracts/bridge/BridgeBase.sol";
import {ElysiumBridge} from "../../contracts/bridge/ElysiumBridge.sol";

/// The client library (packages/client/src/bridge.ts) and the contracts must agree on salts and the EIP-712 digest, otherwise
/// wallets would fund addresses nobody controls. Same vectors as packages/client/test/bridge.test.ts.
contract BridgeVectorsTest is Test {
    address constant BRIDGE = address(0xb12d);

    function setUp() public {
        vm.chainId(99901);
        // test deployment: salts and the EIP-712 digest are BridgeBase code, the same in every bridge built on it
        deployCodeTo("contracts/bridge/ElysiumBridge.sol:ElysiumBridge", abi.encode(address(0), address(0)), BRIDGE);
    }

    function test_saltsMatchClient() public pure {
        BridgeBase.Out memory o = BridgeBase.Out({
            chainId: 99901,
            token: address(1),
            amount: 100e6,
            keeperFee: 0.2e6,
            signer: address(2),
            deadline: 1800001200,
            fallbackRecipient: address(3),
            sinkHash: keccak256("sink")
        });
        BridgeBase.In memory i = BridgeBase.In({
            chainId: 999,
            token: address(1),
            minAmount: 90e6,
            keeperFee: 0.05e6,
            openUntil: 1800007200,
            fallbackRecipient: address(3),
            sinkHash: keccak256("sink")
        });
        assertEq(keccak256(abi.encode(keccak256("sotto.bridge.out.v1"), o)), 0x8e7939901ef2da64de1e0bd5640bf73ae4257bf2b73eb575b592f4d9c46ed556);
        assertEq(keccak256(abi.encode(keccak256("sotto.bridge.in.v1"), i)), 0x589a7e95924430d33414eb947a5181704bff635466cbe9327fdcd115efe9fcc4);
    }

    function test_contractSaltsAndDigestMatchClient() public view {
        BridgeBase.Out memory o = BridgeBase.Out(99901, address(1), 100e6, 0.2e6, address(2), 1800001200, address(3), keccak256("sink"));
        assertEq(ElysiumBridge(BRIDGE).outSalt(o), 0x8e7939901ef2da64de1e0bd5640bf73ae4257bf2b73eb575b592f4d9c46ed556);
        BridgeBase.In memory i = BridgeBase.In(999, address(1), 90e6, 0.05e6, 1800007200, address(3), keccak256("sink"));
        assertEq(ElysiumBridge(BRIDGE).inSalt(i), 0x589a7e95924430d33414eb947a5181704bff635466cbe9327fdcd115efe9fcc4);
        assertEq(
            ElysiumBridge(BRIDGE).forwardDigest(address(4), address(5), hex"deadbeef"),
            0xf32907e1aa44e564f59b0ffef04d6db18cafc24746827266d92b5b71afcebe38
        );
    }
}
