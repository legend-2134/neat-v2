// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {TestBase, Vm} from "./TestBase.sol";
import {NeatExitRouter} from "../src/NeatExitRouter.sol";
import {
    IAggregatorV3,
    IERC20,
    IMayanForwarder,
    IMayanSwiftV2,
    IRailgunSmartWallet,
    IUSDC
} from "../src/interfaces/ExternalInterfaces.sol";

contract MockEip3009USDC {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    bytes32 public immutable DOMAIN_SEPARATOR;

    bytes32 internal constant TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("USD Coin"),
                keccak256("2"),
                block.chainid,
                address(this)
            )
        );
    }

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

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore, "auth_window");
        require(!authorizationState[from][nonce], "auth_used");
        bytes32 structHash =
            keccak256(abi.encode(TRANSFER_WITH_AUTH_TYPEHASH, from, to, value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        require(ecrecover(digest, v, r, s) == from, "bad_auth_sig");
        authorizationState[from][nonce] = true;
        require(balanceOf[from] >= value, "bal");
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

contract MockAggregator is IAggregatorV3 {
    uint8 public override decimals;
    uint80 public roundId = 10;
    int256 public answer;
    uint256 public startedAt;
    uint256 public updatedAt;
    uint80 public answeredInRound = 10;

    constructor(uint8 dec_, int256 ans_, uint256 started_, uint256 updated_) {
        decimals = dec_;
        answer = ans_;
        startedAt = started_;
        updatedAt = updated_;
    }

    function setRound(uint80 rId, int256 ans, uint256 sAt, uint256 uAt, uint80 ansInR) external {
        roundId = rId;
        answer = ans;
        startedAt = sAt;
        updatedAt = uAt;
        answeredInRound = ansInR;
    }

    function latestRoundData() external view override returns (uint80, int256, uint256, uint256, uint80) {
        return (roundId, answer, startedAt, updatedAt, answeredInRound);
    }
}

contract MockRailgunTransact {
    MockEip3009USDC public immutable usdc;
    uint256 public unshieldNetAmount;

    constructor(MockEip3009USDC usdc_) {
        usdc = usdc_;
    }

    function setUnshieldNetAmount(uint256 amt) external {
        unshieldNetAmount = amt;
    }

    function transact(IRailgunSmartWallet.Transaction[] calldata) external {
        usdc.mint(msg.sender, unshieldNetAmount);
    }
}

contract MockMayanSwiftV2 is IMayanSwiftV2 {
    address public lastTokenIn;
    uint256 public lastAmountIn;
    OrderParams public lastParams;
    bytes public lastCustomPayload;
    bytes32 public lastOrderHash;

    event OrderCreated(bytes32 key);

    function createOrderWithToken(
        address tokenIn,
        uint256 amountIn,
        OrderParams memory params,
        bytes memory customPayload
    ) external override returns (bytes32 orderHash) {
        require(MockEip3009USDC(tokenIn).transferFrom(msg.sender, address(this), amountIn), "pull");
        lastTokenIn = tokenIn;
        lastAmountIn = amountIn;
        lastParams = params;
        lastCustomPayload = customPayload;
        orderHash = keccak256(abi.encode(tokenIn, amountIn, params.random));
        lastOrderHash = orderHash;
        emit OrderCreated(orderHash);
    }

    function orders(bytes32) external view override returns (Status status, uint64 amountIn, uint16 destChainId) {
        return (Status.CREATED, uint64(lastAmountIn), lastParams.destChainId);
    }
}

contract MockMayanForwarder is IMayanForwarder {
    event ForwardedERC20(address token, uint256 amount, address mayanProtocol, bytes protocolData);

    function forwardERC20(
        address tokenIn,
        uint256 amountIn,
        PermitParams calldata,
        address mayanProtocol,
        bytes calldata protocolData
    ) external payable override {
        require(MockEip3009USDC(tokenIn).transferFrom(msg.sender, address(this), amountIn), "fwd_pull");
        require(MockEip3009USDC(tokenIn).approve(mayanProtocol, amountIn), "fwd_approve");
        (bool ok, bytes memory ret) = mayanProtocol.call(protocolData);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        emit ForwardedERC20(tokenIn, amountIn, mayanProtocol, protocolData);
    }
}

contract NeatExitRouterTest is TestBase {
    MockEip3009USDC internal mockUsdc;
    MockAggregator internal mockSolFeed;
    MockAggregator internal mockSeqFeed;
    MockRailgunTransact internal mockRailgun;
    MockMayanForwarder internal mockForwarder;
    MockMayanSwiftV2 internal mockMayan;
    NeatExitRouter internal router;

    uint256 internal constant EXIT_EOA_PK = 0xA11CE00000000000000000000000000000000000000000000000000000000001;
    uint256 internal constant ATTACKER_PK = 0xBAD0000000000000000000000000000000000000000000000000000000000002;
    address internal constant EXIT_RECOVERY = address(0x3333333333333333333333333333333333333333);
    address internal constant KEEPER = address(0x4444444444444444444444444444444444444444);
    // 32-byte raw Solana pubkey (2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg)
    bytes32 internal constant DEST_SOL_WALLET =
        0x1bd38e15a58374b542dc0500450f4b86a9304318873031523f6fb3a05ff10b99;

    bytes32 internal constant MAYAN_ORDER_CREATED_TOPIC0 = keccak256("OrderCreated(bytes32)");
    bytes32 internal constant MAYAN_FORWARDED_ERC20_TOPIC0 =
        keccak256("ForwardedERC20(address,uint256,address,bytes)");

    function setUp() public {
        vm.warp(1_797_810_000);
        mockUsdc = new MockEip3009USDC();
        // SOL = $60.00 (8 decimals)
        mockSolFeed = new MockAggregator(8, 6_000_000_000, block.timestamp - 60, block.timestamp - 60);
        // Sequencer UP (0) since 2 hours ago
        mockSeqFeed = new MockAggregator(0, 0, block.timestamp - 7_200, block.timestamp - 7_200);
        mockRailgun = new MockRailgunTransact(mockUsdc);
        mockForwarder = new MockMayanForwarder();
        mockMayan = new MockMayanSwiftV2();

        router = new NeatExitRouter(
            address(mockUsdc),
            address(mockRailgun),
            address(mockForwarder),
            address(mockMayan),
            address(mockSolFeed),
            address(mockSeqFeed),
            3_600
        );
    }

    function _sampleExitParams(uint64 notBefore) internal pure returns (NeatExitRouter.ExitParams memory) {
        return NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL_WALLET,
            exitRecoveryEOA: EXIT_RECOVERY,
            maxSlippageBps: 300, // 3%
            notBefore: notBefore,
            auctionDuration: 300,
            maxKeeperTipUsdc: 100_000, // $0.10
            gasDropSol: 0,
            salt: keccak256("neat-v2-exit-salt")
        });
    }

    function _dummyRailgunTx(address adaptContract, bytes32 adaptParams)
        internal
        pure
        returns (IRailgunSmartWallet.Transaction[] memory txs)
    {
        txs = new IRailgunSmartWallet.Transaction[](1);
        txs[0].boundParams.adaptContract = adaptContract;
        txs[0].boundParams.adaptParams = adaptParams;
    }

    function _signEip3009(
        address usdc,
        uint256 pk,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (NeatExitRouter.EIP3009Auth memory) {
        address from = vm.addr(pk);
        bytes32 structHash =
            keccak256(abi.encode(TRANSFER_WITH_AUTH_TYPEHASH, from, to, value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", IUSDC(usdc).DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return NeatExitRouter.EIP3009Auth({
            validAfter: validAfter,
            validBefore: validBefore,
            nonce: nonce,
            v: v,
            r: r,
            s: s
        });
    }

    function _signExitIntent(
        NeatExitRouter target,
        uint256 pk,
        address exitEoa,
        uint256 usdcAmount,
        NeatExitRouter.ExitParams memory p
    ) internal view returns (bytes memory) {
        bytes32 digest = target.hashExitIntent(exitEoa, usdcAmount, keccak256(abi.encode(p)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    // --- Mode A Unit Tests ---

    function testModeA_HappyPathAndZeroFingerprintInvariants() public {
        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        mockRailgun.setUnshieldNetAmount(100_000_000); // $100 USDC

        IRailgunSmartWallet.Transaction[] memory txs = _dummyRailgunTx(address(router), keccak256(abi.encode(p)));

        vm.prank(KEEPER);
        bytes32 orderRef = router.executeFromRailgun(txs, p);
        assertTrue(orderRef != bytes32(0), "orderRef zero");
        assertTrue(mockMayan.lastOrderHash() != bytes32(0), "mayan orderHash zero");

        assertEq(mockUsdc.balanceOf(address(router)), 0, "router must hold 0 USDC");
        assertEq(mockUsdc.allowance(address(router), address(mockForwarder)), 0, "forwarder allowance must be 0");
        assertEq(mockUsdc.balanceOf(KEEPER), 100_000, "keeper tip mismatch");
        assertEq(mockUsdc.balanceOf(address(mockMayan)), 99_900_000, "mayan amount mismatch");

        (
            uint8 payloadType,
            bytes32 trader,
            bytes32 destAddr,
            uint16 destChainId,
            bytes32 referrerAddr,
            bytes32 tokenOut,
            uint64 minAmountOut,
            uint64 gasDrop,
            ,
            ,
            uint64 deadline,
            uint8 referrerBps,
            uint8 auctionMode,
        ) = mockMayan.lastParams();

        assertEq(payloadType, 1, "payloadType must be 1");
        assertEq(trader, bytes32(uint256(uint160(EXIT_RECOVERY))), "refund trader must be exitRecoveryEOA");
        assertEq(destAddr, DEST_SOL_WALLET, "destAddr mismatch");
        assertEq(destChainId, 1, "destChainId must be Solana (1)");
        assertEq(referrerAddr, bytes32(0), "referrerAddr MUST be 0x0");
        assertEq(referrerBps, 0, "referrerBps MUST be 0");
        assertEq(tokenOut, bytes32(0), "tokenOut MUST be native SOL (0x0)");
        assertEq(gasDrop, 0, "gasDrop mismatch");
        assertEq(auctionMode, 2, "auctionMode must be 2 (English)");
        assertEq(deadline, uint64(block.timestamp + 300), "deadline mismatch");
        // $99.90 / $60.00 = 1.665 SOL = 166,500,000 (1e8); -3% = 161,505,000
        assertEq(minAmountOut, 161_505_000, "minAmountOut1e8 math mismatch");
    }

    function testModeA_RejectsAdaptParamsTamperAndEarlyNotBefore() public {
        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        mockRailgun.setUnshieldNetAmount(100_000_000);

        // Wrong adaptParams
        IRailgunSmartWallet.Transaction[] memory badParamsTx = _dummyRailgunTx(address(router), keccak256("tampered"));
        vm.expectRevert(NeatExitRouter.InvalidAdaptParams.selector);
        router.executeFromRailgun(badParamsTx, p);

        // Wrong adaptContract
        IRailgunSmartWallet.Transaction[] memory badContractTx = _dummyRailgunTx(address(0x9999), keccak256(abi.encode(p)));
        vm.expectRevert(NeatExitRouter.InvalidAdaptContract.selector);
        router.executeFromRailgun(badContractTx, p);

        // Early notBefore
        NeatExitRouter.ExitParams memory futureP = _sampleExitParams(uint64(block.timestamp + 600));
        IRailgunSmartWallet.Transaction[] memory futureTx = _dummyRailgunTx(address(router), keccak256(abi.encode(futureP)));
        vm.expectRevert(
            abi.encodeWithSelector(NeatExitRouter.NotYetExecutable.selector, block.timestamp, futureP.notBefore)
        );
        router.executeFromRailgun(futureTx, futureP);
    }

    function testOracleGuards_StalePriceAndSequencerDownAndGracePeriod() public {
        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        mockRailgun.setUnshieldNetAmount(100_000_000);
        IRailgunSmartWallet.Transaction[] memory txs = _dummyRailgunTx(address(router), keccak256(abi.encode(p)));

        // 1. Stale SOL/USD (> 3600s heartbeat)
        mockSolFeed.setRound(10, 6_000_000_000, block.timestamp - 3_601, block.timestamp - 3_601, 10);
        vm.expectRevert(NeatExitRouter.StaleOraclePrice.selector);
        router.executeFromRailgun(txs, p);

        // 2. Zero/negative SOL/USD
        mockSolFeed.setRound(10, 0, block.timestamp - 10, block.timestamp - 10, 10);
        vm.expectRevert(NeatExitRouter.InvalidOraclePrice.selector);
        router.executeFromRailgun(txs, p);

        // Restore valid SOL/USD
        mockSolFeed.setRound(10, 6_000_000_000, block.timestamp - 10, block.timestamp - 10, 10);

        // 3. L2 Sequencer DOWN (answer = 1)
        mockSeqFeed.setRound(10, 1, block.timestamp - 7_200, block.timestamp - 10, 10);
        vm.expectRevert(NeatExitRouter.SequencerDown.selector);
        router.executeFromRailgun(txs, p);

        // 4. L2 Sequencer UP but within 1h grace period
        mockSeqFeed.setRound(10, 0, block.timestamp - 1_800, block.timestamp - 1_800, 10);
        vm.expectRevert(NeatExitRouter.SequencerGracePeriodNotOver.selector);
        router.executeFromRailgun(txs, p);
    }

    // --- Fuzz Test ---

    function testFuzz_ComputeMinAmountOut1e8(uint256 usdcAmount, uint256 solUsdPrice, uint16 slippageBps) public view {
        // Bound realistic trade range ($1 .. $10,000,000 USDC), SOL price ($1 .. $100,000), slippage (0..1000 bps)
        usdcAmount = 1_000_000 + (usdcAmount % 10_000_000_000_000);
        solUsdPrice = 100_000_000 + (solUsdPrice % 9_999_900_000_000);
        slippageBps = uint16(slippageBps % 1_001);

        uint64 minOut = router.computeMinAmountOut1e8(usdcAmount, solUsdPrice, 8, slippageBps);
        uint64 fairOut = router.computeMinAmountOut1e8(usdcAmount, solUsdPrice, 8, 0);

        assertTrue(minOut > 0, "minOut must be > 0");
        assertTrue(minOut <= fairOut, "minOut must be <= fairOut");
        // Verify exact 1e8 relationship within rounding (1 unit)
        uint256 expectedMin = (uint256(fairOut) * (10_000 - uint256(slippageBps))) / 10_000;
        assertEq(uint256(minOut), expectedMin, "slippage scaling mismatch");
    }

    // --- Mode B Unit Tests ---

    function testModeB_ZeroEthExitEoaTamperAndReplayRejected() public {
        address exitEoa = vm.addr(EXIT_EOA_PK);
        assertEq(exitEoa.balance, 0, "exitEOA must have 0 ETH");

        uint256 usdcAmount = 100_000_000;
        mockUsdc.mint(exitEoa, usdcAmount);

        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        bytes32 nonce = keccak256("mode-b-nonce-1");
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(address(mockUsdc), EXIT_EOA_PK, address(router), usdcAmount, 0, block.timestamp + 3_600, nonce);
        bytes memory sig = _signExitIntent(router, EXIT_EOA_PK, exitEoa, usdcAmount, p);

        // 1. Tamper destSolanaWallet -> InvalidIntentSignature (fresh struct copy; Solidity memory assignment aliases!)
        NeatExitRouter.ExitParams memory tampered = _sampleExitParams(uint64(block.timestamp));
        tampered.destSolanaWallet = bytes32(uint256(0xDEAD));
        vm.expectRevert(NeatExitRouter.InvalidIntentSignature.selector);
        router.executeWithAuth(exitEoa, usdcAmount, tampered, auth, sig);

        // 2. Wrong signer -> InvalidIntentSignature
        bytes memory badSig = _signExitIntent(router, ATTACKER_PK, exitEoa, usdcAmount, p);
        vm.expectRevert(NeatExitRouter.InvalidIntentSignature.selector);
        router.executeWithAuth(exitEoa, usdcAmount, p, auth, badSig);

        // 3. Valid Mode B execution
        vm.prank(KEEPER);
        bytes32 orderRef = router.executeWithAuth(exitEoa, usdcAmount, p, auth, sig);
        assertTrue(orderRef != bytes32(0), "mode B orderRef zero");
        assertTrue(mockMayan.lastOrderHash() != bytes32(0), "mode B mayan orderHash zero");
        assertEq(exitEoa.balance, 0, "exitEOA still 0 ETH");
        assertEq(mockUsdc.balanceOf(exitEoa), 0, "exitEOA USDC must be 0");
        assertEq(mockUsdc.balanceOf(address(router)), 0, "router USDC must be 0");
        assertEq(mockUsdc.allowance(address(router), address(mockForwarder)), 0, "forwarder allowance must be 0");

        // 4. Replay with same nonce -> AuthNonceAlreadyUsed
        mockUsdc.mint(exitEoa, usdcAmount);
        vm.expectRevert(NeatExitRouter.AuthNonceAlreadyUsed.selector);
        router.executeWithAuth(exitEoa, usdcAmount, p, auth, sig);

        // 5. Replay same intent digest with fresh auth nonce -> IntentAlreadyUsed
        NeatExitRouter.EIP3009Auth memory auth2 = _signEip3009(
            address(mockUsdc), EXIT_EOA_PK, address(router), usdcAmount, 0, block.timestamp + 3_600, keccak256("nonce-2")
        );
        vm.expectRevert(NeatExitRouter.IntentAlreadyUsed.selector);
        router.executeWithAuth(exitEoa, usdcAmount, p, auth2, sig);
    }

    // --- Live Dual-Chain Fork Tests ---

    /// @notice Live Arbitrum One Fork: 0-ETH exitEOA -> real USDC EIP-3009 -> Chainlink SOL/USD + Sequencer -> MayanForwarder2 -> MayanSwift V2.
    function testForkArbitrum_ModeB_LiveUsdcAndMayanSwiftV2() public {
        vm.createSelectFork("https://arb1.arbitrum.io/rpc");
        assertTrue(MAYAN_FORWARDER.code.length > 0, "arb MayanForwarder2 must have code");

        NeatExitRouter liveRouter = new NeatExitRouter(
            ARB_USDC, RAILGUN_PROXY, MAYAN_FORWARDER, MAYAN_SWIFT_V2, ARB_SOL_USD_FEED, ARB_SEQUENCER_FEED, 86_400
        );

        address exitEoa = vm.addr(EXIT_EOA_PK);
        vm.deal(exitEoa, 0);
        uint256 usdcAmount = 100_000_000; // $100 native Arbitrum USDC
        dealUsdc(ARB_USDC, exitEoa, usdcAmount, ARB_USDC_BAL_SLOT);

        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        bytes32 nonce = keccak256("arb-live-mode-b-nonce-1");
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(ARB_USDC, EXIT_EOA_PK, address(liveRouter), usdcAmount, 0, block.timestamp + 3_600, nonce);
        bytes memory sig = _signExitIntent(liveRouter, EXIT_EOA_PK, exitEoa, usdcAmount, p);

        uint256 keeperBalBefore = IERC20(ARB_USDC).balanceOf(KEEPER);
        vm.recordLogs();
        vm.prank(KEEPER);
        bytes32 orderRef = liveRouter.executeWithAuth(exitEoa, usdcAmount, p, auth, sig);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertTrue(orderRef != bytes32(0), "arb orderRef zero");
        assertEq(exitEoa.balance, 0, "arb exitEOA must remain 0 ETH");
        assertEq(IERC20(ARB_USDC).balanceOf(exitEoa), 0, "arb exitEOA USDC must be 0");
        assertEq(IERC20(ARB_USDC).balanceOf(address(liveRouter)), 0, "arb router USDC must be 0");
        assertEq(IERC20(ARB_USDC).allowance(address(liveRouter), MAYAN_FORWARDER), 0, "arb forwarder allowance must be 0");
        assertEq(IERC20(ARB_USDC).balanceOf(KEEPER) - keeperBalBefore, 100_000, "arb keeper tip mismatch");

        bool sawForwarded = false;
        bytes32 orderHash = bytes32(0);
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == MAYAN_FORWARDER && logs[i].topics.length > 0
                    && logs[i].topics[0] == MAYAN_FORWARDED_ERC20_TOPIC0
            ) {
                sawForwarded = true;
            }
            if (
                logs[i].emitter == MAYAN_SWIFT_V2 && logs[i].topics.length > 0
                    && logs[i].topics[0] == MAYAN_ORDER_CREATED_TOPIC0
            ) {
                orderHash = abi.decode(logs[i].data, (bytes32));
            }
        }
        assertTrue(sawForwarded, "live Arbitrum MayanForwarder2 ForwardedERC20 event not emitted");
        assertTrue(orderHash != bytes32(0), "live Arbitrum MayanSwift V2 OrderCreated event not emitted");

        (IMayanSwiftV2.Status st, uint64 amtIn, uint16 destChain) = IMayanSwiftV2(MAYAN_SWIFT_V2).orders(orderHash);
        assertEq(uint256(st), uint256(IMayanSwiftV2.Status.CREATED), "arb Mayan order not CREATED");
        assertEq(uint256(amtIn), 99_900_000, "arb Mayan order amountIn mismatch");
        assertEq(uint256(destChain), 1, "arb Mayan order destChainId must be Solana (1)");
    }

    /// @notice Live Ethereum Mainnet Fork: 0-ETH exitEOA -> real USDC EIP-3009 -> Chainlink SOL/USD (L1) -> MayanForwarder2 -> MayanSwift V2.
    function testForkEthereum_ModeB_LiveUsdcAndMayanSwiftV2() public {
        vm.createSelectFork("https://ethereum-rpc.publicnode.com");
        assertTrue(MAYAN_FORWARDER.code.length > 0, "eth MayanForwarder2 must have code");

        NeatExitRouter liveRouter = new NeatExitRouter(
            ETH_USDC, RAILGUN_PROXY, MAYAN_FORWARDER, MAYAN_SWIFT_V2, ETH_SOL_USD_FEED, address(0), 86_400
        );

        address exitEoa = vm.addr(EXIT_EOA_PK);
        vm.deal(exitEoa, 0);
        uint256 usdcAmount = 500_000_000; // $500 native Ethereum USDC
        dealUsdc(ETH_USDC, exitEoa, usdcAmount, ETH_USDC_BAL_SLOT);

        NeatExitRouter.ExitParams memory p = _sampleExitParams(uint64(block.timestamp));
        p.maxKeeperTipUsdc = 1_000_000; // $1.00 L1 keeper tip
        bytes32 nonce = keccak256("eth-live-mode-b-nonce-1");
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(ETH_USDC, EXIT_EOA_PK, address(liveRouter), usdcAmount, 0, block.timestamp + 3_600, nonce);
        bytes memory sig = _signExitIntent(liveRouter, EXIT_EOA_PK, exitEoa, usdcAmount, p);

        uint256 keeperBalBefore = IERC20(ETH_USDC).balanceOf(KEEPER);
        vm.recordLogs();
        vm.prank(KEEPER);
        bytes32 orderRef = liveRouter.executeWithAuth(exitEoa, usdcAmount, p, auth, sig);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertTrue(orderRef != bytes32(0), "eth orderRef zero");
        assertEq(exitEoa.balance, 0, "eth exitEOA must remain 0 ETH");
        assertEq(IERC20(ETH_USDC).balanceOf(exitEoa), 0, "eth exitEOA USDC must be 0");
        assertEq(IERC20(ETH_USDC).balanceOf(address(liveRouter)), 0, "eth router USDC must be 0");
        assertEq(IERC20(ETH_USDC).allowance(address(liveRouter), MAYAN_FORWARDER), 0, "eth forwarder allowance must be 0");
        assertEq(IERC20(ETH_USDC).balanceOf(KEEPER) - keeperBalBefore, 1_000_000, "eth keeper tip mismatch");

        bool sawForwarded = false;
        bytes32 orderHash = bytes32(0);
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == MAYAN_FORWARDER && logs[i].topics.length > 0
                    && logs[i].topics[0] == MAYAN_FORWARDED_ERC20_TOPIC0
            ) {
                sawForwarded = true;
            }
            if (
                logs[i].emitter == MAYAN_SWIFT_V2 && logs[i].topics.length > 0
                    && logs[i].topics[0] == MAYAN_ORDER_CREATED_TOPIC0
            ) {
                orderHash = abi.decode(logs[i].data, (bytes32));
            }
        }
        assertTrue(sawForwarded, "live Ethereum MayanForwarder2 ForwardedERC20 event not emitted");
        assertTrue(orderHash != bytes32(0), "live Ethereum MayanSwift V2 OrderCreated event not emitted");

        (IMayanSwiftV2.Status st, uint64 amtIn, uint16 destChain) = IMayanSwiftV2(MAYAN_SWIFT_V2).orders(orderHash);
        assertEq(uint256(st), uint256(IMayanSwiftV2.Status.CREATED), "eth Mayan order not CREATED");
        assertEq(uint256(amtIn), 499_000_000, "eth Mayan order amountIn mismatch");
        assertEq(uint256(destChain), 1, "eth Mayan order destChainId must be Solana (1)");
    }

    // --- Canonical Cross-Language Vector Export for `crates/neat-rofl` ---

    function testExportCanonicalExitIntentVector() public {
        vm.chainId(42161);
        vm.warp(1_797_810_000);

        // Fresh router under chainId = 42161 so DOMAIN_SEPARATOR matches Arbitrum One
        NeatExitRouter arbRouter = new NeatExitRouter(
            address(mockUsdc),
            address(mockRailgun),
            address(mockForwarder),
            address(mockMayan),
            address(mockSolFeed),
            address(mockSeqFeed),
            3_600
        );

        address exitEoa = vm.addr(EXIT_EOA_PK);
        uint256 usdcAmount = 100_000_000;
        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL_WALLET,
            exitRecoveryEOA: EXIT_RECOVERY,
            maxSlippageBps: 300,
            notBefore: 1_797_810_000,
            auctionDuration: 300,
            maxKeeperTipUsdc: 100_000,
            gasDropSol: 0,
            salt: bytes32(uint256(0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20))
        });

        NeatExitRouter.EIP3009Auth memory auth = NeatExitRouter.EIP3009Auth({
            validAfter: 0,
            validBefore: 1_797_813_600,
            nonce: bytes32(uint256(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)),
            v: 27,
            r: bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)),
            s: bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222))
        });

        bytes32 domainSep = arbRouter.DOMAIN_SEPARATOR();
        bytes32 exitParamsHash = arbRouter.hashExitParams(p);
        bytes32 intentDigest = arbRouter.hashExitIntent(exitEoa, usdcAmount, exitParamsHash);
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(EXIT_EOA_PK, intentDigest);
        bytes memory intentSig = abi.encodePacked(ir, is_, iv);

        bytes memory calldataBytes = abi.encodeCall(
            NeatExitRouter.executeWithAuth, (exitEoa, usdcAmount, p, auth, intentSig)
        );

        string memory json = string.concat(
            "{\n",
            '  "chain_id": ', vm.toString(uint256(42161)), ",\n",
            '  "verifying_contract": "', vm.toString(address(arbRouter)), '",\n',
            '  "exit_eoa": "', vm.toString(exitEoa), '",\n',
            '  "usdc_amount": ', vm.toString(usdcAmount), ",\n",
            '  "exit_params": {\n',
            '    "dest_solana_wallet": "', vm.toString(p.destSolanaWallet), '",\n',
            '    "exit_recovery_eoa": "', vm.toString(p.exitRecoveryEOA), '",\n',
            '    "max_slippage_bps": ', vm.toString(uint256(p.maxSlippageBps)), ",\n",
            '    "not_before": ', vm.toString(uint256(p.notBefore)), ",\n",
            '    "auction_duration": ', vm.toString(uint256(p.auctionDuration)), ",\n",
            '    "max_keeper_tip_usdc": ', vm.toString(p.maxKeeperTipUsdc), ",\n",
            '    "gas_drop_sol": ', vm.toString(uint256(p.gasDropSol)), ",\n",
            '    "salt": "', vm.toString(p.salt), '"\n',
            "  },\n",
            '  "eip3009_auth": {\n',
            '    "valid_after": ', vm.toString(auth.validAfter), ",\n",
            '    "valid_before": ', vm.toString(auth.validBefore), ",\n",
            '    "nonce": "', vm.toString(auth.nonce), '",\n',
            '    "v": ', vm.toString(uint256(auth.v)), ",\n",
            '    "r": "', vm.toString(auth.r), '",\n',
            '    "s": "', vm.toString(auth.s), '"\n',
            "  },\n",
            '  "domain_separator": "', vm.toString(domainSep), '",\n',
            '  "exit_params_hash": "', vm.toString(exitParamsHash), '",\n',
            '  "exit_intent_digest": "', vm.toString(intentDigest), '",\n',
            '  "intent_sig": "', vm.toString(intentSig), '",\n',
            '  "execute_with_auth_calldata": "', vm.toString(calldataBytes), '"\n',
            "}\n"
        );

        vm.writeFile("./test/vectors/exit_intent_v2.json", json);
    }
}
