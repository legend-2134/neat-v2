// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {
    IAggregatorV3,
    IERC20,
    IMayanForwarder,
    IMayanSwiftV2,
    IRailgunSmartWallet,
    IUSDC
} from "./interfaces/ExternalInterfaces.sol";

/// @title NeatExitRouter
/// @notice Ownerless, immutable, zero-custody Native USDC exit router for Neat v2 supporting:
///         - Mode A (`executeFromRailgun`): atomic Railgun `adaptContract` unshield -> MayanSwift V2
///         - Mode B (`executeWithAuth`, default): decoupled stealth exit via EIP-3009
///           `transferWithAuthorization` + EIP-712 `ExitIntent` from a 0-ETH `exitEOA` -> MayanSwift V2
///         Hard invariants:
///         - ZERO admin/owner/upgrade keys, ZERO pause switches, ZERO TVL at rest (ETH == 0 & USDC == 0).
///         - ZERO Neat fingerprint on Mayan SWIFT (`referrerAddr = bytes32(0)`, `referrerBps = 0`).
///         - Refunds strictly route to `p.exitRecoveryEOA` (never the router or `entryEOA`).
///         - Chainlink L2 Sequencer Uptime (+1h grace) & `SOL/USD` freshness enforce on-chain `minAmountOut`
///           in Mayan SWIFT V2's verified 1e8 normalized SOL scale.
contract NeatExitRouter {
    // --- Verified protocol constants ---
    uint16 public constant MAX_ALLOWED_SLIPPAGE_BPS = 1_000; // 10.00% hard cap
    uint64 public constant MIN_AUCTION_DURATION = 60; // 1 minute
    uint64 public constant MAX_AUCTION_DURATION = 3_600; // 1 hour
    uint256 public constant SEQUENCER_GRACE_PERIOD = 3_600; // 1 hour post-sequencer-recovery
    uint16 public constant SOLANA_WORMHOLE_CHAIN_ID = 1;
    uint8 public constant SWIFT_PAYLOAD_TYPE_DEFAULT = 1;
    uint8 public constant SWIFT_AUCTION_MODE_ENGLISH = 2;
    bytes32 public constant NATIVE_SOL_TOKEN_OUT = bytes32(0);

    // Bounded relayer compensation fees in 6-decimal USDC so expired orders are auto-refunded to `exitRecoveryEOA`.
    uint64 public constant DEFAULT_CANCEL_FEE_USDC = 2_000; // $0.002 USDC
    uint64 public constant ARB_DEFAULT_REFUND_FEE_USDC = 25_000; // $0.025 USDC
    uint64 public constant ETH_DEFAULT_REFUND_FEE_USDC = 250_000; // $0.250 USDC

    // --- EIP-712 constants ---
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EIP712_NAME_HASH = keccak256("NeatExitRouter");
    bytes32 public constant EIP712_VERSION_HASH = keccak256("2");
    bytes32 public constant EXIT_INTENT_TYPEHASH =
        keccak256("ExitIntent(address exitEOA,uint256 usdcAmount,bytes32 exitParamsHash)");
    uint256 private constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // --- Immutables ---
    address public immutable USDC;
    address public immutable RAILGUN_PROXY;
    address public immutable MAYAN_FORWARDER;
    address public immutable MAYAN_SWIFT;
    address public immutable SOL_USD_FEED;
    address public immutable SEQUENCER_UPTIME_FEED; // address(0) on Ethereum L1
    uint256 public immutable SOL_USD_HEARTBEAT;
    uint8 public immutable SOL_USD_DECIMALS;

    uint256 private immutable _CACHED_CHAIN_ID;
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;

    // --- Replay & reentrancy guards ---
    uint256 private _reentrancyLock = 1;
    mapping(address => mapping(bytes32 => bool)) public usedAuthNonces;
    mapping(bytes32 => bool) public usedIntentDigests;

    struct ExitParams {
        bytes32 destSolanaWallet;
        address exitRecoveryEOA;
        uint16 maxSlippageBps;
        uint64 notBefore;
        uint64 auctionDuration;
        uint256 maxKeeperTipUsdc;
        uint64 gasDropSol; // 1e8 normalized SOL scale (0 for direct native SOL)
        bytes32 salt;
    }

    struct EIP3009Auth {
        uint256 validAfter;
        uint256 validBefore;
        bytes32 nonce;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    event ExitOrderCreated(
        bytes32 indexed orderHash, uint256 usdcBridged, uint256 keeperTipUsdc, uint64 minAmountOut1e8
    );

    error ZeroAddress();
    error InvalidHeartbeat();
    error InvalidFeedDecimals();
    error Reentrancy();
    error NotYetExecutable(uint256 currentTime, uint64 notBefore);
    error InvalidTransactionBatch();
    error InvalidAdaptContract();
    error InvalidAdaptParams();
    error ZeroAmount();
    error InvalidDestSolanaWallet();
    error InvalidExitRecoveryEOA();
    error SlippageTooHigh(uint16 slippageBps);
    error InvalidAuctionDuration(uint64 duration);
    error InsufficientUsdcAfterTip();
    error AuthNonceAlreadyUsed();
    error IntentAlreadyUsed();
    error InvalidIntentSignature();
    error SequencerDown();
    error SequencerGracePeriodNotOver();
    error InvalidOraclePrice();
    error StaleOraclePrice();
    error MinAmountOutInvalid();
    error InvalidGasDrop();
    error TokenTransferFailed();
    error TokenApproveFailed();
    error NonZeroResidualBalance();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert Reentrancy();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(
        address usdc_,
        address railgunProxy_,
        address mayanForwarder_,
        address mayanSwift_,
        address solUsdFeed_,
        address sequencerUptimeFeed_,
        uint256 solUsdHeartbeat_
    ) {
        if (
            usdc_ == address(0) || railgunProxy_ == address(0) || mayanForwarder_ == address(0)
                || mayanSwift_ == address(0) || solUsdFeed_ == address(0)
        ) {
            revert ZeroAddress();
        }
        if (solUsdHeartbeat_ == 0) revert InvalidHeartbeat();

        uint8 feedDec = IAggregatorV3(solUsdFeed_).decimals();
        if (feedDec == 0 || feedDec > 18) revert InvalidFeedDecimals();

        USDC = usdc_;
        RAILGUN_PROXY = railgunProxy_;
        MAYAN_FORWARDER = mayanForwarder_;
        MAYAN_SWIFT = mayanSwift_;
        SOL_USD_FEED = solUsdFeed_;
        SEQUENCER_UPTIME_FEED = sequencerUptimeFeed_;
        SOL_USD_HEARTBEAT = solUsdHeartbeat_;
        SOL_USD_DECIMALS = feedDec;

        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _computeDomainSeparator();
    }

    /// @notice EIP-712 domain separator (dynamically recomputed if chain ID ever forks).
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID ? _CACHED_DOMAIN_SEPARATOR : _computeDomainSeparator();
    }

    /// @notice Canonical hash of `ExitParams`, used both as Mode A `adaptParams` and Mode B `exitParamsHash`.
    function hashExitParams(ExitParams calldata p) public pure returns (bytes32) {
        return keccak256(abi.encode(p));
    }

    /// @notice Canonical EIP-712 digest signed by `exitEOA` for Mode B (`executeWithAuth`).
    function hashExitIntent(address exitEOA, uint256 usdcAmount, bytes32 exitParamsHash)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(EXIT_INTENT_TYPEHASH, exitEOA, usdcAmount, exitParamsHash));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
    }

    /// @notice Pure oracle-backed `minAmountOut` calculation in Mayan SWIFT V2's verified 1e8 normalized SOL scale.
    ///         Inputs: `usdcAmount` (6 dec), `solUsdPrice` (`feedDecimals`, e.g. 8), `maxSlippageBps` (`<= 1000`).
    ///         Formula: `fairSol1e8 = floor(usdcAmount * 10^(feedDecimals + 2) / solUsdPrice)`,
    ///                  `minOut1e8  = floor(fairSol1e8 * (10_000 - maxSlippageBps) / 10_000)`.
    function computeMinAmountOut1e8(
        uint256 usdcAmount,
        uint256 solUsdPrice,
        uint8 feedDecimals,
        uint16 maxSlippageBps
    ) public pure returns (uint64) {
        if (usdcAmount == 0 || solUsdPrice == 0) revert MinAmountOutInvalid();
        if (maxSlippageBps > MAX_ALLOWED_SLIPPAGE_BPS) revert SlippageTooHigh(maxSlippageBps);

        uint256 scale = 10 ** (uint256(feedDecimals) + 2);
        uint256 fairSol1e8 = _mulDiv(usdcAmount, scale, solUsdPrice);
        uint256 minOut = _mulDiv(fairSol1e8, 10_000 - uint256(maxSlippageBps), 10_000);
        if (minOut == 0 || minOut > type(uint64).max) revert MinAmountOutInvalid();
        return uint64(minOut);
    }

    /// @notice Mode A — Atomic Railgun `adaptContract` exit:
    ///         Verifies `adaptContract == address(this)` and `adaptParams == hashExitParams(p)`, executes
    ///         `RailgunSmartWallet.transact(txs)`, and immediately bridges the received USDC via MayanSwift V2.
    function executeFromRailgun(IRailgunSmartWallet.Transaction[] calldata txs, ExitParams calldata p)
        external
        nonReentrant
        returns (bytes32 orderHash)
    {
        if (block.timestamp < p.notBefore) revert NotYetExecutable(block.timestamp, p.notBefore);
        if (txs.length != 1) revert InvalidTransactionBatch();
        if (txs[0].boundParams.adaptContract != address(this)) revert InvalidAdaptContract();
        if (txs[0].boundParams.adaptParams != hashExitParams(p)) revert InvalidAdaptParams();

        uint256 balBefore = IERC20(USDC).balanceOf(address(this));
        IRailgunSmartWallet(RAILGUN_PROXY).transact(txs);
        uint256 balAfter = IERC20(USDC).balanceOf(address(this));

        if (balAfter <= balBefore) revert ZeroAmount();
        uint256 usdcReceived = balAfter - balBefore;

        orderHash = _bridgeUsdcToSolana(usdcReceived, p, msg.sender);
    }

    /// @notice Mode B (Default) — Decoupled stealth exit from a 0-ETH `exitEOA`:
    ///         Verifies EIP-712 `ExitIntent` signed by `exitEOA` (with replay protection tied to `auth.nonce`),
    ///         pulls `usdcAmount` via USDC EIP-3009 `transferWithAuthorization`, and bridges via MayanSwift V2
    ///         with `referrerAddr = bytes32(0)`, `referrerBps = 0`.
    function executeWithAuth(
        address exitEOA,
        uint256 usdcAmount,
        ExitParams calldata p,
        EIP3009Auth calldata auth,
        bytes calldata intentSig
    ) external nonReentrant returns (bytes32 orderHash) {
        if (block.timestamp < p.notBefore) revert NotYetExecutable(block.timestamp, p.notBefore);
        if (exitEOA == address(0)) revert ZeroAddress();
        if (usdcAmount == 0) revert ZeroAmount();

        bytes32 exitParamsHash = hashExitParams(p);
        bytes32 digest = hashExitIntent(exitEOA, usdcAmount, exitParamsHash);

        if (usedAuthNonces[exitEOA][auth.nonce]) revert AuthNonceAlreadyUsed();
        if (usedIntentDigests[digest]) revert IntentAlreadyUsed();
        if (_recoverSigner(digest, intentSig) != exitEOA) revert InvalidIntentSignature();

        usedAuthNonces[exitEOA][auth.nonce] = true;
        usedIntentDigests[digest] = true;

        IUSDC(USDC).transferWithAuthorization(
            exitEOA,
            address(this),
            usdcAmount,
            auth.validAfter,
            auth.validBefore,
            auth.nonce,
            auth.v,
            auth.r,
            auth.s
        );

        orderHash = _bridgeUsdcToSolana(usdcAmount, p, msg.sender);
    }

    function _bridgeUsdcToSolana(uint256 usdcAmount, ExitParams calldata p, address keeper)
        internal
        returns (bytes32 orderHash)
    {
        if (p.destSolanaWallet == bytes32(0)) revert InvalidDestSolanaWallet();
        if (p.exitRecoveryEOA == address(0) || p.exitRecoveryEOA == address(this)) {
            revert InvalidExitRecoveryEOA();
        }
        if (p.maxSlippageBps > MAX_ALLOWED_SLIPPAGE_BPS) revert SlippageTooHigh(p.maxSlippageBps);
        if (p.auctionDuration < MIN_AUCTION_DURATION || p.auctionDuration > MAX_AUCTION_DURATION) {
            revert InvalidAuctionDuration(p.auctionDuration);
        }
        if (usdcAmount == 0 || usdcAmount <= p.maxKeeperTipUsdc) revert InsufficientUsdcAfterTip();

        // 1. Pay bounded USDC keeper tip: min(maxKeeperTipUsdc, 5% of usdcAmount).
        uint256 capTip = usdcAmount / 20;
        uint256 keeperTip = p.maxKeeperTipUsdc < capTip ? p.maxKeeperTipUsdc : capTip;
        uint256 usdcForMayan = usdcAmount - keeperTip;
        if (usdcForMayan == 0) revert InsufficientUsdcAfterTip();

        if (keeperTip > 0) {
            if (!IERC20(USDC).transfer(keeper, keeperTip)) revert TokenTransferFailed();
        }

        // 2. Verify Chainlink L2 Sequencer Uptime (if deployed on L2) & SOL/USD freshness.
        uint256 solUsdPrice = _readVerifiedSolUsdPrice();
        uint64 minAmountOut1e8 = computeMinAmountOut1e8(
            usdcForMayan, solUsdPrice, SOL_USD_DECIMALS, p.maxSlippageBps
        );
        if (p.gasDropSol > minAmountOut1e8) revert InvalidGasDrop();

        // 3. Compute bounded Mayan SWIFT V2 cancel & refund relayer fees in 6-dec USDC.
        uint64 cancelFee = DEFAULT_CANCEL_FEE_USDC;
        uint256 maxCancel = usdcForMayan / 200; // <= 0.5%
        if (cancelFee > maxCancel) cancelFee = uint64(maxCancel);

        uint64 refundFee = block.chainid == 1 ? ETH_DEFAULT_REFUND_FEE_USDC : ARB_DEFAULT_REFUND_FEE_USDC;
        uint256 maxRefund = usdcForMayan / 50; // <= 2.0%
        if (refundFee > maxRefund) refundFee = uint64(maxRefund);

        bytes32 randomKey = keccak256(
            abi.encode(p.salt, block.chainid, address(this), usdcForMayan, p.destSolanaWallet, p.exitRecoveryEOA)
        );

        // 4. Approve exact amount to MayanForwarder2 and forward into MayanSwift V2 with ZERO Neat referrer fingerprint.
        //    Routing through MayanForwarder2 emits `ForwardedERC20(..., protocolData)` so Mayan's off-chain
        //    Explorer and SWIFT V2 solver network index `OrderParams` immediately.
        if (!IERC20(USDC).approve(MAYAN_FORWARDER, usdcForMayan)) revert TokenApproveFailed();

        bytes memory swiftCalldata = abi.encodeCall(
            IMayanSwiftV2.createOrderWithToken,
            (
                USDC,
                usdcForMayan,
                IMayanSwiftV2.OrderParams({
                    payloadType: SWIFT_PAYLOAD_TYPE_DEFAULT,
                    trader: bytes32(uint256(uint160(p.exitRecoveryEOA))),
                    destAddr: p.destSolanaWallet,
                    destChainId: SOLANA_WORMHOLE_CHAIN_ID,
                    referrerAddr: bytes32(0),
                    tokenOut: NATIVE_SOL_TOKEN_OUT,
                    minAmountOut: minAmountOut1e8,
                    gasDrop: p.gasDropSol,
                    cancelFee: cancelFee,
                    refundFee: refundFee,
                    deadline: uint64(block.timestamp + p.auctionDuration),
                    referrerBps: 0,
                    auctionMode: SWIFT_AUCTION_MODE_ENGLISH,
                    random: randomKey
                }),
                ""
            )
        );

        IMayanForwarder(MAYAN_FORWARDER).forwardERC20(
            USDC,
            usdcForMayan,
            IMayanForwarder.PermitParams({value: 0, deadline: 0, v: 0, r: bytes32(0), s: bytes32(0)}),
            MAYAN_SWIFT,
            swiftCalldata
        );

        // 5. Hard zero-TVL-at-rest & zero-residual-allowance invariants.
        if (
            IERC20(USDC).balanceOf(address(this)) != 0 || address(this).balance != 0
                || IERC20(USDC).allowance(address(this), MAYAN_FORWARDER) != 0
        ) {
            revert NonZeroResidualBalance();
        }

        orderHash = randomKey;
        emit ExitOrderCreated(orderHash, usdcForMayan, keeperTip, minAmountOut1e8);
    }

    function _readVerifiedSolUsdPrice() internal view returns (uint256) {
        if (SEQUENCER_UPTIME_FEED != address(0)) {
            (, int256 seqAnswer, uint256 startedAt,,) = IAggregatorV3(SEQUENCER_UPTIME_FEED).latestRoundData();
            if (seqAnswer != 0) revert SequencerDown();
            if (startedAt == 0 || block.timestamp < startedAt + SEQUENCER_GRACE_PERIOD) {
                revert SequencerGracePeriodNotOver();
            }
        }

        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
            IAggregatorV3(SOL_USD_FEED).latestRoundData();
        if (answer <= 0) revert InvalidOraclePrice();
        if (updatedAt == 0 || block.timestamp < updatedAt || block.timestamp - updatedAt > SOL_USD_HEARTBEAT) {
            revert StaleOraclePrice();
        }
        if (answeredInRound < roundId) revert StaleOraclePrice();

        return uint256(answer);
    }

    function _computeDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert InvalidIntentSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidIntentSignature();
        if (uint256(s) > SECP256K1N_HALF) revert InvalidIntentSignature();

        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidIntentSignature();
        return signer;
    }

    /// @dev Full-precision 512-bit `floor(x * y / denominator)` (adapted from OpenZeppelin Math.mulDiv).
    function _mulDiv(uint256 x, uint256 y, uint256 denominator) internal pure returns (uint256 result) {
        unchecked {
            uint256 prod0;
            uint256 prod1;
            assembly {
                let mm := mulmod(x, y, not(0))
                prod0 := mul(x, y)
                prod1 := sub(sub(mm, prod0), lt(mm, prod0))
            }
            if (prod1 == 0) {
                return prod0 / denominator;
            }
            require(denominator > prod1, "mulDiv overflow");
            uint256 remainder;
            assembly {
                remainder := mulmod(x, y, denominator)
                prod1 := sub(prod1, gt(remainder, prod0))
                prod0 := sub(prod0, remainder)
            }
            uint256 twos = denominator & (~denominator + 1);
            assembly {
                denominator := div(denominator, twos)
                prod0 := div(prod0, twos)
                twos := add(div(sub(0, twos), twos), 1)
            }
            prod0 |= prod1 * twos;
            uint256 inverse = (3 * denominator) ^ 2;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            result = prod0 * inverse;
        }
    }
}
