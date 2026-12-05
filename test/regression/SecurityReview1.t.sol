// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Regression tests from the first security review (see security/review-1.md): the reviewer's proofs of concept,
// replayed against the fixes. Each test passes on the fixed code.
import {console2} from "forge-std/Test.sol";
import {SottoTestBase} from "../utils/SottoTestBase.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {SottoVault} from "../../contracts/vault/SottoVault.sol";
import {TestHub} from "../mocks/TestHub.sol";
import {IVerifierVault} from "../../contracts/interfaces/IVerifier.sol";
import {ISottoHub} from "../../contracts/interfaces/ISottoHub.sol";
import {MockERC20, MockWHYPE} from "../mocks/Mocks.sol";

contract YesVerifierPoC {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}

/// An ERC-20 any user can create and deposit.
/// transfer() succeeds cheaply when there is a lot of gas and burns all gas below `threshold`.
contract GasTrapToken is ERC20 {
    uint256 public immutable threshold;

    constructor(uint256 t) ERC20("Trap", "TRAP") {
        threshold = t;
        _mint(msg.sender, 1e30);
    }

    function transfer(address to, uint256 v) public override returns (bool) {
        if (gasleft() < threshold) {
            while (true) {} // out of gas
        }
        return super.transfer(to, v);
    }
}

abstract contract PoCBase is SottoTestBase {
    /// vault Merkle tree depth (security review MEDIUM-3: 23 -> 32)
    uint32 internal constant LEVELS = 32;

    address user = makeAddr("user");
    address attackerEOA = makeAddr("attacker");

    TestHub hub;
    SottoVault vault;
    MockWHYPE whype;
    MockERC20 usdc;
    uint256 salt;

    function _setUp() internal {
        hub = _testHub(); // test deployment: hub = registry of the vault's adapters
        vault = new SottoVault(
            IVerifierVault(address(new YesVerifierPoC())), IVerifierVault(address(new YesVerifierPoC())), LEVELS, 1000, ISottoHub(address(hub)), IVerifierVault(address(0)), 0
        );
        whype = new MockWHYPE();
        usdc = new MockERC20("USD Coin", "USDC");
        // test deployment: WHYPE and USDC accepted; any token with code and a non-zero supply accepted as well
        _acceptToken(vault, address(whype));
        _acceptToken(vault, address(usdc));
        _acceptVerifiedTokens(vault);
    }

    function _field() internal returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(salt++))) % vault.FIELD_SIZE());
    }

    function _withdrawTo(address token, uint256 amount, address to, bytes memory adapterData)
        internal
        returns (SottoVault.Proof memory p, SottoVault.ExtData memory e)
    {
        e.recipient = to;
        e.extAmount = -int256(amount);
        e.token = token;
        e.adapterData = adapterData;
        p.root = vault.getLastRoot();
        p.inputNullifiers = [_field(), _field(), _field()];
        p.outputCommitments = [_field(), _field(), _field()];
        p.publicAmount = vault.calculatePublicAmount(e.extAmount, 0);
        p.extDataHash = vault.hashExtData(e);
    }
}

/// HIGH-1 (relayer side, services/relayer/test): the relayer now simulates with EXACTLY the gas limit it sends.
/// This test shows why that closes the grief: with the same gas the simulation fails exactly like the real tx.
contract Fix_RelayerGasGrief is PoCBase {
    GasTrapToken trap;

    function setUp() public {
        _setUp();
        trap = new GasTrapToken(8_000_000);
        trap.approve(address(vault), type(uint256).max);
        vault.shield(IERC20(address(trap)), 1e24, 1, 1, "");
    }

    function test_fix_simulationAtTheSentGasLimitCatchesTheTrap() public {
        (SottoVault.Proof memory p, SottoVault.ExtData memory e) = _withdrawTo(address(trap), 1e18, attackerEOA, "");
        bytes memory call = abi.encodeCall(SottoVault.transact, (p, e));
        // relayer: L = VAULT_GAS.withdraw (3.2M) x SIM_GAS_MARGIN (1.5); simulated AND sent with gas L
        uint256 limit = (3_200_000 * 15) / 10;
        uint256 snap = vm.snapshotState();
        (bool okSim,) = address(vault).call{gas: limit}(call);
        vm.revertToState(snap);
        assertFalse(okSim, "the bounded simulation fails: the relayer refuses and sends nothing");
        // (the old unbounded simulation at the RPC cap passes: the reason the relayer could be drained)
        (bool okCap,) = address(vault).call{gas: 30_000_000}(call);
        assertTrue(okCap);
    }
}

/// MEDIUM-3: the tree is 32 levels deep (2^32 leaves): filling it costs 512x what depth 23 did.
contract Fix_TreeFill is PoCBase {
    function setUp() public {
        _setUp();
        vm.deal(address(this), 1 ether);
        whype.deposit{value: 1 ether}();
        whype.approve(address(vault), type(uint256).max);
        vault.shield(IERC20(address(whype)), 1, 1, 1, ""); // warm slots
    }

    function test_costOfFillingTheTree() public {
        uint256 g0 = gasleft();
        vault.shield(IERC20(address(whype)), 1, 1, 1, "");
        uint256 perShield = g0 - gasleft();
        uint256 shields = uint256(2) ** (LEVELS - 1);
        console2.log("tree depth", uint256(LEVELS));
        console2.log("gas per 1-wei shield (2 leaves)", perShield);
        console2.log("total gas to fill (millions)", (perShield * shields) / 1e6);
        assertEq(vault.levels(), 32);
        // at a 0.1 gwei floor price that is > 2^31 * 100k gas * 1e8 wei ~ 21,000 HYPE of gas, plus 2^31 deposits
        assertGt(perShield * shields, 2 ** 31 * 100_000);
    }
}

contract DeepTreeHarness is SottoVault {
    constructor(TestHub h)
        SottoVault(
            IVerifierVault(address(new YesVerifierPoC())), IVerifierVault(address(new YesVerifierPoC())), 32, 1000,
            ISottoHub(address(h)), IVerifierVault(address(0)), 0
        )
    {}

    function insertMany(bytes32[] memory leaves) external {
        _insertMany(leaves);
    }

    function insertPair(bytes32 a, bytes32 b) external {
        _insert(a, b);
    }
}

/// MEDIUM-3: a depth-32 tree works up to its last pair without overflowing the uint32 leaf index.
contract Fix_TreeDepth is PoCBase {
    function setUp() public {
        _setUp();
    }

    function test_fix_depth32CapacityEdge() public {
        DeepTreeHarness t = new DeepTreeHarness(hub);
        assertEq(t.getLastRoot(), t.zeros(32));
        // jump to 4 leaves before the end: nextIndex shares slot with rootCount (uint64 low bits, then uint32)
        uint256 slot = 2; // `forge inspect SottoVault storage-layout`: rootCount (8 B) then nextIndex (4 B)
        bytes32 raw = vm.load(address(t), bytes32(slot));
        assertEq(uint64(uint256(raw)), t.rootCount(), "layout: rootCount");
        uint256 v = (uint256(raw) & ~(uint256(type(uint32).max) << 64)) | (uint256(2 ** 32 - 4) << 64);
        vm.store(address(t), bytes32(slot), bytes32(v));
        assertEq(t.nextIndex(), 2 ** 32 - 4);
        t.insertPair(bytes32(uint256(1)), bytes32(uint256(2)));
        assertEq(t.nextIndex(), 2 ** 32 - 2);
        vm.expectRevert("Merkle tree is full");
        t.insertPair(bytes32(uint256(3)), bytes32(uint256(4)));
        bytes32[] memory two = new bytes32[](2);
        vm.expectRevert("Merkle tree is full");
        t.insertMany(two);
    }
}
