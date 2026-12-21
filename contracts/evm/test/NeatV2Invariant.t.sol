// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {TestBase} from "./TestBase.sol";
import {ShieldForwarderFactory} from "../src/ShieldForwarderFactory.sol";
import {NeatExitRouter} from "../src/NeatExitRouter.sol";
import {
    IAggregatorV3,
    IERC20,
    IMayanForwarder,
    IMayanSwiftV2,
    IRailgunSmartWallet,
    IUSDC
} from "../src/interfaces/ExternalInterfaces.sol";

contract InvMockUsdc is IUSDC {
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public override allowance;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    bytes32 public immutable override DOMAIN_SEPARATOR;

    bytes32 internal constant TWA_TYPEHASH = keccak256(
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

    function approve(address spender, uint256 amount) external override returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "usdc_bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "usdc_bal");
        require(allowance[from][msg.sender] >= amount, "usdc_allow");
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
    ) external override {
        require(block.timestamp > validAfter, "not_valid_yet");
        require(block.timestamp < validBefore, "expired");
        require(!authorizationState[from][nonce], "nonce_used");
        bytes32 structHash = keccak256(abi.encode(TWA_TYPEHASH, from, to, value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        require(ecrecover(digest, v, r, s) == from, "bad_eip3009_sig");
        authorizationState[from][nonce] = true;
        require(balanceOf[from] >= value, "usdc_bal");
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

contract InvMockAggregator is IAggregatorV3 {
    uint8 public immutable override decimals;
    int256 public answer;
    uint256 public startedAt;
    uint256 public updatedAt;

    constructor(uint8 dec_, int256 ans_, uint256 started_, uint256 updated_) {
        decimals = dec_;
        answer = ans_;
        startedAt = started_;
        updatedAt = updated_;
    }

    function setRound(int256 ans_, uint256 started_, uint256 updated_) external {
        answer = ans_;
        startedAt = started_;
        updatedAt = updated_;
    }

    function latestRoundData() external view override returns (uint80, int256, uint256, uint256, uint80) {
        return (1, answer, startedAt, updatedAt, 1);
    }
}

contract InvMockRailgun {
    InvMockUsdc public immutable usdc;
    uint256 public shieldCount;

    constructor(InvMockUsdc usdc_) {
        usdc = usdc_;
    }

    function shield(IRailgunSmartWallet.ShieldRequest[] calldata reqs) external payable {
        for (uint256 i = 0; i < reqs.length; i++) {
            uint256 amt = uint256(reqs[i].preimage.value);
            require(usdc.transferFrom(msg.sender, address(this), amt), "rg_pull");
            shieldCount++;
        }
    }
}

contract InvMockMayanSwift is IMayanSwiftV2 {
    InvMockUsdc public immutable usdc;
    uint256 public orderCount;
    bool public badReferrerObserved;

    constructor(InvMockUsdc usdc_) {
        usdc = usdc_;
    }

    function createOrderWithToken(
        address tokenIn,
        uint256 amountIn,
        OrderParams memory params,
        bytes memory
    ) external override returns (bytes32 orderHash) {
        require(InvMockUsdc(tokenIn).transferFrom(msg.sender, address(this), amountIn), "swift_pull");
        if (params.referrerAddr != bytes32(0) || params.referrerBps != 0) {
            badReferrerObserved = true;
        }
        orderCount++;
        orderHash = keccak256(abi.encode(tokenIn, amountIn, params.random));
    }

    function orders(bytes32) external pure override returns (Status, uint64, uint16) {
        return (Status.CREATED, 0, 1);
    }
}

contract InvMockMayanForwarder is IMayanForwarder {
    bool public badForwarderReferrerObserved;
    uint256 public forwardedCount;

    function forwardERC20(
        address tokenIn,
        uint256 amountIn,
        PermitParams calldata,
        address mayanProtocol,
        bytes calldata protocolData
    ) external payable override {
        require(InvMockUsdc(tokenIn).transferFrom(msg.sender, address(this), amountIn), "fwd_pull");
        require(InvMockUsdc(tokenIn).approve(mayanProtocol, amountIn), "fwd_approve");

        // Independently decode `createOrderWithToken(address,uint256,OrderParams,bytes)` calldata
        // to assert `referrerAddr == bytes32(0)` and `referrerBps == 0` at the forwarder boundary.
        bytes4 sel = bytes4(protocolData[:4]);
        if (sel == IMayanSwiftV2.createOrderWithToken.selector) {
            (,, IMayanSwiftV2.OrderParams memory p,) =
                abi.decode(protocolData[4:], (address, uint256, IMayanSwiftV2.OrderParams, bytes));
            if (p.referrerAddr != bytes32(0) || p.referrerBps != 0) {
                badForwarderReferrerObserved = true;
            }
        }

        (bool ok, bytes memory ret) = mayanProtocol.call(protocolData);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        forwardedCount++;
    }
}

contract NeatV2InvariantHandler is TestBase {
    InvMockUsdc public immutable usdc;
    InvMockAggregator public immutable solFeed;
    InvMockAggregator public immutable seqFeed;
    InvMockRailgun public immutable railgun;
    InvMockMayanSwift public immutable mayanSwift;
    InvMockMayanForwarder public immutable mayanForwarder;
    ShieldForwarderFactory public immutable factory;
    NeatExitRouter public immutable router;

    uint256 internal constant EXIT_PK = 0xA11CE00000000000000000000000000000000000000000000000000000000001;
    uint256 internal constant ATTACKER_PK = 0xBAD0000000000000000000000000000000000000000000000000000000000002;
    address internal constant KEEPER = address(0x4444444444444444444444444444444444444444);
    address internal constant RECOVERY = address(0x3333333333333333333333333333333333333333);
    bytes32 internal constant DEST_SOL =
        0x1bd38e15a58374b542dc0500450f4b86a9304318873031523f6fb3a05ff10b99;

    struct SpentRecord {
        address exitEoa;
        uint256 usdcAmount;
        NeatExitRouter.ExitParams params;
        NeatExitRouter.EIP3009Auth auth;
        bytes intentSig;
        bytes32 intentDigest;
    }

    address[] public deployedForwarders;
    SpentRecord[] internal spentRecords;

    bool public conservationViolated;
    bool public replaySucceeded;
    bool public badSigSucceeded;
    bool public staleOracleSucceeded;
    bool public edgeBypassSucceeded;
    uint256 public seqCounter;

    constructor(
        InvMockUsdc usdc_,
        InvMockAggregator solFeed_,
        InvMockAggregator seqFeed_,
        InvMockRailgun railgun_,
        InvMockMayanSwift swift_,
        InvMockMayanForwarder fwd_,
        ShieldForwarderFactory factory_,
        NeatExitRouter router_
    ) {
        usdc = usdc_;
        solFeed = solFeed_;
        seqFeed = seqFeed_;
        railgun = railgun_;
        mayanSwift = swift_;
        mayanForwarder = fwd_;
        factory = factory_;
        router = router_;
    }

    function deployedForwardersCount() external view returns (uint256) {
        return deployedForwarders.length;
    }

    function spentRecordsCount() external view returns (uint256) {
        return spentRecords.length;
    }

    function getSpentMeta(uint256 idx) external view returns (address exitEoa, bytes32 nonce, bytes32 digest) {
        SpentRecord storage r = spentRecords[idx];
        return (r.exitEoa, r.auth.nonce, r.intentDigest);
    }

    function actDeployAndShield(uint256 rawDeposit, uint256 rawMaxTip, uint256 rawEth, uint256 seed) external {
        uint256 maxTip = rawMaxTip % 5_000_001; // 0..$5
        uint256 deposit = maxTip + 1_000_000 + (rawDeposit % 5_000_000_000); // > maxTip, up to ~$5,006
        uint256 ethDust = rawEth % 0.05 ether;

        seqCounter++;
        ShieldForwarderFactory.ShieldParams memory p = ShieldForwarderFactory.ShieldParams({
            npk: keccak256(abi.encode("npk", seed, seqCounter)),
            encryptedBundle: [bytes32(uint256(1)), bytes32(uint256(2)), bytes32(uint256(3))],
            shieldKey: keccak256(abi.encode("sk", seed, seqCounter)),
            recoveryAddr: RECOVERY,
            refundAfter: uint64(block.timestamp + 86_400),
            maxKeeperTipUsdc: maxTip
        });

        address predicted = factory.predictAddress(p);
        usdc.mint(predicted, deposit);
        if (ethDust > 0) vm.deal(predicted, ethDust);

        uint256 recEthBefore = RECOVERY.balance;
        (address fwd, uint256 usdcShielded, uint256 keeperTip) = factory.deployAndShield(p, KEEPER);
        deployedForwarders.push(fwd);

        if (
            fwd != predicted || usdcShielded + keeperTip != deposit || keeperTip > deposit / 20
                || keeperTip > maxTip || RECOVERY.balance - recEthBefore != ethDust
        ) {
            conservationViolated = true;
        }
    }

    function actEmergencyRefund(uint256 rawDeposit, uint256 rawEth, uint256 seed) external {
        uint256 deposit = 1_000_000 + (rawDeposit % 5_000_000_000);
        uint256 ethDust = rawEth % 0.05 ether;

        seqCounter++;
        uint64 refundAfter = uint64(block.timestamp + 86_400);
        ShieldForwarderFactory.ShieldParams memory p = ShieldForwarderFactory.ShieldParams({
            npk: keccak256(abi.encode("refund-npk", seed, seqCounter)),
            encryptedBundle: [bytes32(uint256(4)), bytes32(uint256(5)), bytes32(uint256(6))],
            shieldKey: keccak256(abi.encode("refund-sk", seed, seqCounter)),
            recoveryAddr: RECOVERY,
            refundAfter: refundAfter,
            maxKeeperTipUsdc: 100_000
        });

        address predicted = factory.predictAddress(p);
        usdc.mint(predicted, deposit);
        if (ethDust > 0) vm.deal(predicted, ethDust);

        // Early refund MUST revert
        try factory.emergencyRefund(p) {
            edgeBypassSucceeded = true;
            return;
        } catch {}

        vm.warp(uint256(refundAfter) + 1);
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);

        uint256 recUsdcBefore = usdc.balanceOf(RECOVERY);
        uint256 recEthBefore = RECOVERY.balance;
        (address fwd, uint256 usdcRef, uint256 ethRef) = factory.emergencyRefund(p);
        deployedForwarders.push(fwd);

        if (
            usdcRef != deposit || ethRef != ethDust || usdc.balanceOf(RECOVERY) - recUsdcBefore != deposit
                || RECOVERY.balance - recEthBefore != ethDust
        ) {
            conservationViolated = true;
        }
    }

    function actExecuteWithAuth(
        uint256 rawUsdc,
        uint256 rawMaxTip,
        uint16 rawSlippage,
        uint64 rawAuctionDur,
        uint256 seed
    ) external {
        uint256 maxTip = rawMaxTip % 5_000_001;
        uint256 usdcAmt = maxTip + 5_000_000 + (rawUsdc % 4_990_000_000); // $5..$5,000
        uint16 slippage = uint16(1 + (rawSlippage % 1000)); // 1..1000 bps
        uint64 auctionDur = uint64(60 + (rawAuctionDur % 3541)); // 60..3600s

        // Refresh oracle timestamps relative to current warped block.timestamp
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);

        seqCounter++;
        address exitEoa = vm.addr(EXIT_PK);
        vm.deal(exitEoa, 0);
        usdc.mint(exitEoa, usdcAmt);

        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL,
            exitRecoveryEOA: RECOVERY,
            maxSlippageBps: slippage,
            notBefore: uint64(block.timestamp),
            auctionDuration: auctionDur,
            maxKeeperTipUsdc: maxTip,
            gasDropSol: 0,
            salt: keccak256(abi.encode("salt", seed, seqCounter))
        });

        bytes32 nonce = keccak256(abi.encode("nonce", seed, seqCounter));
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(EXIT_PK, usdcAmt, 0, block.timestamp + 3_600, nonce);
        bytes32 digest = router.hashExitIntent(exitEoa, usdcAmt, router.hashExitParams(p));
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(EXIT_PK, digest);
        bytes memory sig = abi.encodePacked(ir, is_, iv);

        uint256 keeperBefore = usdc.balanceOf(KEEPER);
        vm.prank(KEEPER);
        router.executeWithAuth(exitEoa, usdcAmt, p, auth, sig);

        uint256 paidTip = usdc.balanceOf(KEEPER) - keeperBefore;
        if (paidTip > usdcAmt / 20 || paidTip > maxTip || exitEoa.balance != 0) {
            conservationViolated = true;
        }

        if (spentRecords.length < 32) {
            spentRecords.push(
                SpentRecord({
                    exitEoa: exitEoa,
                    usdcAmount: usdcAmt,
                    params: p,
                    auth: auth,
                    intentSig: sig,
                    intentDigest: digest
                })
            );
        }
    }

    function actReplayAttempt(uint256 rawIdx) external {
        if (spentRecords.length == 0) return;
        SpentRecord memory rec = spentRecords[rawIdx % spentRecords.length];
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);

        // 1. Exact replay (same nonce & same digest) MUST revert
        usdc.mint(rec.exitEoa, rec.usdcAmount);
        try router.executeWithAuth(rec.exitEoa, rec.usdcAmount, rec.params, rec.auth, rec.intentSig) {
            replaySucceeded = true;
        } catch {}

        // 2. Fresh EIP-3009 nonce with replayed intentSig MUST also revert
        seqCounter++;
        bytes32 freshNonce = keccak256(abi.encode("replay-fresh", seqCounter));
        NeatExitRouter.EIP3009Auth memory auth2 =
            _signEip3009(EXIT_PK, rec.usdcAmount, 0, block.timestamp + 3_600, freshNonce);
        try router.executeWithAuth(rec.exitEoa, rec.usdcAmount, rec.params, auth2, rec.intentSig) {
            replaySucceeded = true;
        } catch {}
    }

    function actMalformedSignatureAttempt(uint256 rawUsdc, uint256 seed) external {
        uint256 usdcAmt = 10_000_000 + (rawUsdc % 100_000_000);
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);

        seqCounter++;
        address exitEoa = vm.addr(EXIT_PK);
        usdc.mint(exitEoa, usdcAmt);
        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL,
            exitRecoveryEOA: RECOVERY,
            maxSlippageBps: 300,
            notBefore: uint64(block.timestamp),
            auctionDuration: 300,
            maxKeeperTipUsdc: 100_000,
            gasDropSol: 0,
            salt: keccak256(abi.encode("badsig", seed, seqCounter))
        });
        bytes32 nonce = keccak256(abi.encode("badsig-n", seed, seqCounter));
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(EXIT_PK, usdcAmt, 0, block.timestamp + 3_600, nonce);
        bytes32 digest = router.hashExitIntent(exitEoa, usdcAmt, router.hashExitParams(p));
        // Signed by ATTACKER_PK instead of EXIT_PK
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(ATTACKER_PK, digest);
        bytes memory badSig = abi.encodePacked(ir, is_, iv);

        try router.executeWithAuth(exitEoa, usdcAmt, p, auth, badSig) {
            badSigSucceeded = true;
        } catch {}
    }

    function actStaleOracleAttempt(uint256 seed) external {
        uint256 usdcAmt = 25_000_000;
        // Make SOL/USD oracle older than 3600s heartbeat
        solFeed.setRound(6_000_000_000, block.timestamp - 4_000, block.timestamp - 4_000);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);

        seqCounter++;
        address exitEoa = vm.addr(EXIT_PK);
        usdc.mint(exitEoa, usdcAmt);
        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL,
            exitRecoveryEOA: RECOVERY,
            maxSlippageBps: 300,
            notBefore: uint64(block.timestamp),
            auctionDuration: 300,
            maxKeeperTipUsdc: 100_000,
            gasDropSol: 0,
            salt: keccak256(abi.encode("stale", seed, seqCounter))
        });
        bytes32 nonce = keccak256(abi.encode("stale-n", seed, seqCounter));
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(EXIT_PK, usdcAmt, 0, block.timestamp + 3_600, nonce);
        bytes32 digest = router.hashExitIntent(exitEoa, usdcAmt, router.hashExitParams(p));
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(EXIT_PK, digest);

        try router.executeWithAuth(exitEoa, usdcAmt, p, auth, abi.encodePacked(ir, is_, iv)) {
            staleOracleSucceeded = true;
        } catch {}

        // Restore fresh oracle
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
    }

    function actEdgeCaseAmounts(uint256 seed) external {
        solFeed.setRound(6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed.setRound(0, block.timestamp - 7_200, block.timestamp - 7_200);
        seqCounter++;
        address exitEoa = vm.addr(EXIT_PK);
        usdc.mint(exitEoa, 10_000_000);

        // Slippage > 1000 bps MUST revert
        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: DEST_SOL,
            exitRecoveryEOA: RECOVERY,
            maxSlippageBps: 1001,
            notBefore: uint64(block.timestamp),
            auctionDuration: 300,
            maxKeeperTipUsdc: 100_000,
            gasDropSol: 0,
            salt: keccak256(abi.encode("edge", seed, seqCounter))
        });
        bytes32 nonce = keccak256(abi.encode("edge-n", seed, seqCounter));
        NeatExitRouter.EIP3009Auth memory auth =
            _signEip3009(EXIT_PK, 10_000_000, 0, block.timestamp + 3_600, nonce);
        bytes32 digest = router.hashExitIntent(exitEoa, 10_000_000, router.hashExitParams(p));
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(EXIT_PK, digest);

        try router.executeWithAuth(exitEoa, 10_000_000, p, auth, abi.encodePacked(ir, is_, iv)) {
            edgeBypassSucceeded = true;
        } catch {}
    }

    function _signEip3009(uint256 pk, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce)
        internal
        view
        returns (NeatExitRouter.EIP3009Auth memory)
    {
        address from = vm.addr(pk);
        bytes32 structHash =
            keccak256(abi.encode(TRANSFER_WITH_AUTH_TYPEHASH, from, address(router), value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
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
}

contract NeatV2InvariantTest is TestBase {
    InvMockUsdc internal usdc;
    InvMockAggregator internal solFeed;
    InvMockAggregator internal seqFeed;
    InvMockRailgun internal railgun;
    InvMockMayanSwift internal mayanSwift;
    InvMockMayanForwarder internal mayanForwarder;
    ShieldForwarderFactory internal factory;
    NeatExitRouter internal router;
    NeatV2InvariantHandler internal handler;

    address[] internal targets;

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new InvMockUsdc();
        solFeed = new InvMockAggregator(8, 6_000_000_000, block.timestamp - 30, block.timestamp - 30);
        seqFeed = new InvMockAggregator(0, 0, block.timestamp - 7_200, block.timestamp - 7_200);
        railgun = new InvMockRailgun(usdc);
        mayanSwift = new InvMockMayanSwift(usdc);
        mayanForwarder = new InvMockMayanForwarder();

        factory = new ShieldForwarderFactory(address(usdc), address(railgun));
        router = new NeatExitRouter(
            address(usdc),
            address(railgun),
            address(mayanForwarder),
            address(mayanSwift),
            address(solFeed),
            address(seqFeed),
            3_600
        );
        handler = new NeatV2InvariantHandler(
            usdc, solFeed, seqFeed, railgun, mayanSwift, mayanForwarder, factory, router
        );
        targets.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return targets;
    }

    /// @notice Hard zero-TVL-at-rest & zero-residual-allowance invariant across factory, router, and every forwarder.
    function invariant_zeroTvlAndResidualAllowance() public view {
        assertEq(usdc.balanceOf(address(factory)), 0, "factory USDC must be 0");
        assertEq(usdc.balanceOf(address(router)), 0, "router USDC must be 0");
        assertEq(address(factory).balance, 0, "factory ETH must be 0");
        assertEq(address(router).balance, 0, "router ETH must be 0");
        assertEq(usdc.allowance(address(router), address(mayanForwarder)), 0, "router forwarder allowance must be 0");

        uint256 n = handler.deployedForwardersCount();
        for (uint256 i = 0; i < n; i++) {
            address fwd = handler.deployedForwarders(i);
            assertEq(usdc.balanceOf(fwd), 0, "forwarder USDC must be 0");
            assertEq(fwd.balance, 0, "forwarder ETH must be 0");
            assertEq(usdc.allowance(fwd, address(railgun)), 0, "forwarder railgun allowance must be 0");
        }
    }

    /// @notice Zero Mayan referrer fingerprint invariant across every bridged order.
    function invariant_zeroReferrerFingerprint() public view {
        assertTrue(!mayanForwarder.badForwarderReferrerObserved(), "forwarder saw non-zero referrer");
        assertTrue(!mayanSwift.badReferrerObserved(), "MayanSwift saw non-zero referrer");
    }

    /// @notice Replay protection, conservation, signature authenticity, oracle freshness & bounds invariants.
    function invariant_replayAndSecurityGuardsHold() public view {
        assertTrue(!handler.conservationViolated(), "USDC/ETH conservation violated");
        assertTrue(!handler.replaySucceeded(), "replay succeeded");
        assertTrue(!handler.badSigSucceeded(), "attacker signature succeeded");
        assertTrue(!handler.staleOracleSucceeded(), "stale oracle succeeded");
        assertTrue(!handler.edgeBypassSucceeded(), "edge case bypass succeeded");

        uint256 n = handler.spentRecordsCount();
        for (uint256 i = 0; i < n; i++) {
            (address exitEoa, bytes32 nonce, bytes32 digest) = handler.getSpentMeta(i);
            assertTrue(router.usedAuthNonces(exitEoa, nonce), "spent nonce not marked");
            assertTrue(router.usedIntentDigests(digest), "spent digest not marked");
        }
    }
}
