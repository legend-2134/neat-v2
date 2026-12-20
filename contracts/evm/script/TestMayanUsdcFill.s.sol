// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {NeatExitRouter} from "../src/NeatExitRouter.sol";
import {IERC20, IUSDC} from "../src/interfaces/ExternalInterfaces.sol";

interface Vm {
    function envUint(string calldata) external view returns (uint256);
    function envOr(string calldata, uint256) external view returns (uint256);
    function envAddress(string calldata) external view returns (address);
    function envBytes32(string calldata) external view returns (bytes32);
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @title TestMayanUsdcFill
/// @notice Standalone manual smoke-test script (NOT auto-broadcast) to deploy `NeatExitRouter` on Arbitrum One
///         and execute a single `$10 USDC` contract-originated Mode B `executeWithAuth` -> MayanSwift V2
///         `createOrderWithToken` fill to a fresh 0-SOL Solana wallet (`referrer = 0x0`).
///
/// Required env vars when invoked manually:
///   KEEPER_PK            - Arbitrum funded EOA private key (pays gas + deploys router if ROUTER_ADDR=0)
///   EXIT_EOA_PK          - Private key holding >= 10_000_000 (10 USDC) on Arbitrum (needs 0 ETH!)
///   DEST_SOLANA_WALLET   - bytes32 32-byte raw Solana pubkey of fresh 0-SOL destination wallet
///   EXIT_RECOVERY_EOA    - Isolated refund address (distinct from entryEOA & router)
///   ROUTER_ADDR          - Optional existing NeatExitRouter address (or 0x0 to deploy fresh)
contract TestMayanUsdcFill {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Verified Arbitrum One Mainnet addresses
    address internal constant ARB_USDC = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831;
    address internal constant ARB_RAILGUN_PROXY = 0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9;
    address internal constant ARB_MAYAN_FORWARDER = 0x337685fdaB40D39bd02028545a4FfA7D287cC3E2;
    address internal constant ARB_MAYAN_SWIFT_V2 = 0x40fFE85A28DC9993541449464d7529a922142960;
    address internal constant ARB_SOL_USD_FEED = 0x24ceA4b8ce57cdA5058b924B9B9987992450590c;
    address internal constant ARB_SEQUENCER_FEED = 0xFdB631F5EE196F0ed6FAa767959853A9F217697D;
    uint256 internal constant ARB_HEARTBEAT = 86_400;

    bytes32 internal constant TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    function run() external returns (address routerAddr, bytes32 orderHash) {
        uint256 keeperPk = vm.envUint("KEEPER_PK");
        uint256 exitEoaPk = vm.envUint("EXIT_EOA_PK");
        bytes32 destSolanaWallet = vm.envBytes32("DEST_SOLANA_WALLET");
        address exitRecoveryEoa = vm.envAddress("EXIT_RECOVERY_EOA");
        address existingRouter = vm.envAddress("ROUTER_ADDR");

        address exitEoa = vm.addr(exitEoaPk);
        uint256 usdcAmount = vm.envOr("USDC_AMOUNT", uint256(10_000_000)); // default $10.00 USDC (6 decimals)
        require(IERC20(ARB_USDC).balanceOf(exitEoa) >= usdcAmount, "exitEOA insufficient USDC");

        vm.startBroadcast(keeperPk);

        NeatExitRouter router = existingRouter == address(0)
            ? new NeatExitRouter(
                ARB_USDC,
                ARB_RAILGUN_PROXY,
                ARB_MAYAN_FORWARDER,
                ARB_MAYAN_SWIFT_V2,
                ARB_SOL_USD_FEED,
                ARB_SEQUENCER_FEED,
                ARB_HEARTBEAT
            )
            : NeatExitRouter(existingRouter);
        routerAddr = address(router);

        NeatExitRouter.ExitParams memory p = NeatExitRouter.ExitParams({
            destSolanaWallet: destSolanaWallet,
            exitRecoveryEOA: exitRecoveryEoa,
            maxSlippageBps: 300, // 3% slippage ceiling vs Chainlink SOL/USD
            notBefore: uint64(block.timestamp),
            auctionDuration: 300, // 5 min SWIFT auction
            maxKeeperTipUsdc: 50_000, // $0.05 USDC tip
            gasDropSol: 0,
            salt: keccak256(abi.encode("neat-v2-live-fill", block.timestamp, exitEoa))
        });

        // Sign EIP-3009 USDC authorization from 0-ETH exitEOA
        bytes32 authNonce = keccak256(abi.encode("neat-v2-auth-nonce", block.timestamp, exitEoa));
        uint256 validAfter = 0;
        uint256 validBefore = block.timestamp + 3_600;
        bytes32 usdcStructHash = keccak256(
            abi.encode(
                TRANSFER_WITH_AUTH_TYPEHASH, exitEoa, routerAddr, usdcAmount, validAfter, validBefore, authNonce
            )
        );
        bytes32 usdcDigest = keccak256(abi.encodePacked("\x19\x01", IUSDC(ARB_USDC).DOMAIN_SEPARATOR(), usdcStructHash));
        (uint8 av, bytes32 ar, bytes32 as_) = vm.sign(exitEoaPk, usdcDigest);

        // Sign EIP-712 ExitIntent from exitEOA
        bytes32 exitParamsHash = keccak256(abi.encode(p));
        bytes32 intentDigest = router.hashExitIntent(exitEoa, usdcAmount, exitParamsHash);
        (uint8 iv, bytes32 ir, bytes32 is_) = vm.sign(exitEoaPk, intentDigest);

        orderHash = router.executeWithAuth(
            exitEoa,
            usdcAmount,
            p,
            NeatExitRouter.EIP3009Auth({
                validAfter: validAfter,
                validBefore: validBefore,
                nonce: authNonce,
                v: av,
                r: ar,
                s: as_
            }),
            abi.encodePacked(ir, is_, iv)
        );

        vm.stopBroadcast();
    }
}
