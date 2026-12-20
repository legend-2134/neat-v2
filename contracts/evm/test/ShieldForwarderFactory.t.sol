// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {TestBase, Vm} from "./TestBase.sol";
import {ShieldForwarder, ShieldForwarderFactory} from "../src/ShieldForwarderFactory.sol";
import {IERC20, IRailgunSmartWallet} from "../src/interfaces/ExternalInterfaces.sol";

contract MockUSDC {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MockRailgunShield {
    uint256 public shieldCount;
    bytes32 public lastNpk;
    address public lastToken;
    uint120 public lastValue;

    event Shield(
        uint256 treeNumber,
        uint256 startPosition,
        IRailgunSmartWallet.CommitmentPreimage[] commitments,
        IRailgunSmartWallet.ShieldCiphertext[] shieldCiphertext,
        uint256[] fees
    );

    function shield(IRailgunSmartWallet.ShieldRequest[] calldata reqs) external payable {
        require(reqs.length == 1, "len");
        IRailgunSmartWallet.CommitmentPreimage memory pre = reqs[0].preimage;
        require(pre.token.tokenType == IRailgunSmartWallet.TokenType.ERC20, "erc20");
        require(MockUSDC(pre.token.tokenAddress).transferFrom(msg.sender, address(this), pre.value), "pull");

        shieldCount += 1;
        lastNpk = pre.npk;
        lastToken = pre.token.tokenAddress;
        lastValue = pre.value;

        IRailgunSmartWallet.CommitmentPreimage[] memory comms = new IRailgunSmartWallet.CommitmentPreimage[](1);
        comms[0] = pre;
        IRailgunSmartWallet.ShieldCiphertext[] memory cts = new IRailgunSmartWallet.ShieldCiphertext[](1);
        cts[0] = reqs[0].ciphertext;
        uint256[] memory fees = new uint256[](1);
        fees[0] = (uint256(pre.value) * 25) / 10_000;
        emit Shield(0, shieldCount, comms, cts, fees);
    }
}

contract ShieldForwarderFactoryTest is TestBase {
    MockUSDC internal mockUsdc;
    MockRailgunShield internal mockRailgun;
    ShieldForwarderFactory internal factory;

    address internal constant RECOVERY = address(0x0000000000000000000000000000000000001001);
    address internal constant KEEPER = address(0x0000000000000000000000000000000000001002);

    // Railgun V2_PoseidonMerkle Shield event topic0
    bytes32 internal constant RAILGUN_SHIELD_TOPIC0 = keccak256(
        "Shield(uint256,uint256,(bytes32,(uint8,address,uint256),uint120)[],(bytes32[3],bytes32)[],uint256[])"
    );

    function setUp() public {
        mockUsdc = new MockUSDC();
        mockRailgun = new MockRailgunShield();
        factory = new ShieldForwarderFactory(address(mockUsdc), address(mockRailgun));
    }

    function _sampleParams(uint64 refundAfter, uint256 maxTip)
        internal
        pure
        returns (ShieldForwarderFactory.ShieldParams memory)
    {
        return ShieldForwarderFactory.ShieldParams({
            // Valid BN254 field element (< SNARK_SCALAR_FIELD)
            npk: bytes32(uint256(0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef)),
            encryptedBundle: [bytes32(uint256(1)), bytes32(uint256(2)), bytes32(uint256(3))],
            shieldKey: bytes32(uint256(0xabcdef1234567890)),
            recoveryAddr: RECOVERY,
            refundAfter: refundAfter,
            maxKeeperTipUsdc: maxTip
        });
    }

    function testPredictAddressAndDeployAndShield() public {
        vm.warp(1_797_800_000);
        ShieldForwarderFactory.ShieldParams memory p = _sampleParams(uint64(block.timestamp + 86_400), 1_000_000);

        address predicted = factory.predictAddress(p);
        assertEq(predicted.code.length, 0, "must be counterfactual");

        // Deposit 100 USDC + accidental 0.01 ETH to counterfactual address
        mockUsdc.mint(predicted, 100_000_000);
        vm.deal(predicted, 0.01 ether);

        (address deployed, uint256 shielded, uint256 tip) = factory.deployAndShield(p, KEEPER);
        assertEq(deployed, predicted, "CREATE2 address mismatch");
        assertEq(tip, 1_000_000, "tip should equal maxKeeperTipUsdc");
        assertEq(shielded, 99_000_000, "shielded amount mismatch");
        assertEq(mockUsdc.balanceOf(KEEPER), 1_000_000, "keeper balance mismatch");
        assertEq(mockUsdc.balanceOf(address(mockRailgun)), 99_000_000, "railgun balance mismatch");
        assertEq(mockUsdc.balanceOf(deployed), 0, "forwarder USDC must be 0");
        assertEq(deployed.balance, 0, "forwarder ETH must be 0");
        assertEq(RECOVERY.balance, 0.01 ether, "accidental ETH must sweep to recovery");
        assertEq(mockRailgun.lastNpk(), p.npk, "npk mismatch");
    }

    function testTipCappedAtFivePercent() public {
        vm.warp(1_797_800_000);
        // maxTip = 5 USDC, deposit = 20 USDC -> 5% cap = 1 USDC
        ShieldForwarderFactory.ShieldParams memory p = _sampleParams(uint64(block.timestamp + 86_400), 5_000_000);
        address predicted = factory.predictAddress(p);
        mockUsdc.mint(predicted, 20_000_000);

        (, uint256 shielded, uint256 tip) = factory.deployAndShield(p, KEEPER);
        assertEq(tip, 1_000_000, "tip must be capped at 5%");
        assertEq(shielded, 19_000_000, "shielded must be 95%");
    }

    function testRevertsWhenBalanceDoesNotExceedTip() public {
        vm.warp(1_797_800_000);
        ShieldForwarderFactory.ShieldParams memory p = _sampleParams(uint64(block.timestamp + 86_400), 1_000_000);
        address predicted = factory.predictAddress(p);
        mockUsdc.mint(predicted, 1_000_000);

        vm.expectRevert(ShieldForwarder.InsufficientBalance.selector);
        factory.deployAndShield(p, KEEPER);
    }

    function testEmergencyRefundLockedUntil24hThenSweepsAll() public {
        vm.warp(1_797_800_000);
        uint64 refundAfter = uint64(block.timestamp + 86_400);
        ShieldForwarderFactory.ShieldParams memory p = _sampleParams(refundAfter, 1_000_000);
        address predicted = factory.predictAddress(p);
        mockUsdc.mint(predicted, 50_000_000);
        vm.deal(predicted, 0.05 ether);

        // Before 24h -> must revert
        vm.warp(refundAfter - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                ShieldForwarderFactory.RefundNotYetAvailable.selector, block.timestamp, refundAfter
            )
        );
        factory.emergencyRefund(p);

        // At 24h -> permissionless sweep of 100% USDC + ETH to recoveryAddr
        vm.warp(refundAfter);
        (address fwd, uint256 usdcOut, uint256 ethOut) = factory.emergencyRefund(p);
        assertEq(fwd, predicted, "forwarder address mismatch");
        assertEq(usdcOut, 50_000_000, "usdc refund mismatch");
        assertEq(ethOut, 0.05 ether, "eth refund mismatch");
        assertEq(mockUsdc.balanceOf(RECOVERY), 50_000_000, "recovery USDC mismatch");
        assertEq(RECOVERY.balance, 0.05 ether, "recovery ETH mismatch");
        assertEq(mockUsdc.balanceOf(fwd), 0, "forwarder USDC must be 0");
        assertEq(fwd.balance, 0, "forwarder ETH must be 0");
    }

    /// @notice Live Arbitrum One Fork: CREATE2 counterfactual USDC deposit -> live Railgun V2_PoseidonMerkle `shield()`.
    function testForkArbitrum_DeployAndShieldLiveRailgun() public {
        vm.createSelectFork("https://arb1.arbitrum.io/rpc");

        ShieldForwarderFactory liveFactory = new ShieldForwarderFactory(ARB_USDC, RAILGUN_PROXY);
        ShieldForwarderFactory.ShieldParams memory p =
            _sampleParams(uint64(block.timestamp + 86_400), 100_000); // $0.10 max tip

        address predicted = liveFactory.predictAddress(p);
        dealUsdc(ARB_USDC, predicted, 100_000_000, ARB_USDC_BAL_SLOT); // $100 native Arbitrum USDC
        vm.deal(predicted, 0.002 ether); // accidental ETH

        uint256 railgunBalBefore = IERC20(ARB_USDC).balanceOf(RAILGUN_PROXY);
        uint256 keeperBalBefore = IERC20(ARB_USDC).balanceOf(KEEPER);
        uint256 recoveryEthBefore = RECOVERY.balance;

        vm.recordLogs();
        (address fwd, uint256 shielded, uint256 tip) = liveFactory.deployAndShield(p, KEEPER);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(fwd, predicted, "arb CREATE2 mismatch");
        assertEq(tip, 100_000, "arb keeper tip mismatch");
        assertEq(shielded, 99_900_000, "arb shielded mismatch");
        assertEq(IERC20(ARB_USDC).balanceOf(fwd), 0, "arb forwarder must hold 0 USDC");
        assertEq(fwd.balance, 0, "arb forwarder must hold 0 ETH");
        assertEq(IERC20(ARB_USDC).balanceOf(KEEPER) - keeperBalBefore, 100_000, "arb keeper tip not received");
        assertEq(RECOVERY.balance - recoveryEthBefore, 0.002 ether, "arb accidental ETH not swept");
        assertTrue(IERC20(ARB_USDC).balanceOf(RAILGUN_PROXY) > railgunBalBefore, "arb Railgun USDC did not increase");

        bool sawRailgunShield = false;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == RAILGUN_PROXY && logs[i].topics.length > 0 && logs[i].topics[0] == RAILGUN_SHIELD_TOPIC0) {
                sawRailgunShield = true;
                break;
            }
        }
        assertTrue(sawRailgunShield, "live Arbitrum Railgun Shield event not emitted");
    }

    /// @notice Live Ethereum Mainnet Fork: CREATE2 counterfactual USDC deposit -> live Railgun V2_PoseidonMerkle `shield()` + 24h refund.
    function testForkEthereum_DeployAndShieldAndRefundLiveRailgun() public {
        vm.createSelectFork("https://ethereum-rpc.publicnode.com");

        ShieldForwarderFactory liveFactory = new ShieldForwarderFactory(ETH_USDC, RAILGUN_PROXY);
        ShieldForwarderFactory.ShieldParams memory p =
            _sampleParams(uint64(block.timestamp + 86_400), 1_000_000); // $1.00 max tip

        address predicted = liveFactory.predictAddress(p);
        dealUsdc(ETH_USDC, predicted, 500_000_000, ETH_USDC_BAL_SLOT); // $500 native Ethereum USDC

        vm.recordLogs();
        (address fwd, uint256 shielded, uint256 tip) = liveFactory.deployAndShield(p, KEEPER);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(fwd, predicted, "eth CREATE2 mismatch");
        assertEq(tip, 1_000_000, "eth keeper tip mismatch");
        assertEq(shielded, 499_000_000, "eth shielded mismatch");
        assertEq(IERC20(ETH_USDC).balanceOf(fwd), 0, "eth forwarder must hold 0 USDC");

        bool sawRailgunShield = false;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == RAILGUN_PROXY && logs[i].topics.length > 0 && logs[i].topics[0] == RAILGUN_SHIELD_TOPIC0) {
                sawRailgunShield = true;
                break;
            }
        }
        assertTrue(sawRailgunShield, "live Ethereum Railgun Shield event not emitted");

        // Also test 24h emergencyRefund on a second counterfactual address on Ethereum Mainnet
        ShieldForwarderFactory.ShieldParams memory p2 =
            _sampleParams(uint64(block.timestamp + 86_400), 2_000_000);
        address predicted2 = liveFactory.predictAddress(p2);
        dealUsdc(ETH_USDC, predicted2, 250_000_000, ETH_USDC_BAL_SLOT);

        uint256 recoveryBalBefore = IERC20(ETH_USDC).balanceOf(RECOVERY);
        vm.warp(p2.refundAfter);
        (address fwd2, uint256 refunded,) = liveFactory.emergencyRefund(p2);
        assertEq(fwd2, predicted2, "eth refund CREATE2 mismatch");
        assertEq(refunded, 250_000_000, "eth refunded mismatch");
        assertEq(IERC20(ETH_USDC).balanceOf(RECOVERY) - recoveryBalBefore, 250_000_000, "eth recovery balance mismatch");
        assertEq(IERC20(ETH_USDC).balanceOf(fwd2), 0, "eth forwarder2 USDC must be 0");
    }
}
