// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {IERC20, IRailgunSmartWallet} from "./interfaces/ExternalInterfaces.sol";

/// @title ShieldForwarder
/// @notice Minimal, immutable, zero-custody per-transfer CREATE2 forwarder deployed by
///         `ShieldForwarderFactory`. Holds zero state, zero admin keys, and zero TVL at rest.
contract ShieldForwarder {
    address public immutable FACTORY;
    address public immutable USDC;
    address public immutable RAILGUN_PROXY;

    error OnlyFactory();
    error InsufficientBalance();
    error AmountExceedsUint120();
    error TokenTransferFailed();
    error TokenApproveFailed();
    error EthTransferFailed();
    error NonZeroResidualBalance();

    constructor(address factory_, address usdc_, address railgunProxy_) {
        FACTORY = factory_;
        USDC = usdc_;
        RAILGUN_PROXY = railgunProxy_;
    }

    /// @notice Accepts accidental ETH transfers so `shield` or `emergencyRefund` can sweep them to `recoveryAddr`.
    receive() external payable {}

    function shield(
        bytes32 npk,
        bytes32[3] calldata encryptedBundle,
        bytes32 shieldKey,
        address recoveryAddr,
        uint256 maxKeeperTipUsdc,
        address keeperRecipient
    ) external returns (uint256 usdcToShield, uint256 keeperTip) {
        if (msg.sender != FACTORY) revert OnlyFactory();

        uint256 bal = IERC20(USDC).balanceOf(address(this));
        if (bal == 0 || bal <= maxKeeperTipUsdc) revert InsufficientBalance();

        // Keeper tip is strictly bounded by min(maxKeeperTipUsdc, 5% of deposit).
        uint256 capTip = bal / 20;
        keeperTip = maxKeeperTipUsdc < capTip ? maxKeeperTipUsdc : capTip;
        usdcToShield = bal - keeperTip;
        if (usdcToShield == 0 || usdcToShield > type(uint120).max) revert AmountExceedsUint120();

        if (keeperTip > 0) {
            if (!IERC20(USDC).transfer(keeperRecipient, keeperTip)) revert TokenTransferFailed();
        }

        if (!IERC20(USDC).approve(RAILGUN_PROXY, usdcToShield)) revert TokenApproveFailed();

        IRailgunSmartWallet.ShieldRequest[] memory reqs = new IRailgunSmartWallet.ShieldRequest[](1);
        reqs[0] = IRailgunSmartWallet.ShieldRequest({
            preimage: IRailgunSmartWallet.CommitmentPreimage({
                npk: npk,
                token: IRailgunSmartWallet.TokenData({
                    tokenType: IRailgunSmartWallet.TokenType.ERC20,
                    tokenAddress: USDC,
                    tokenSubID: 0
                }),
                value: uint120(usdcToShield)
            }),
            ciphertext: IRailgunSmartWallet.ShieldCiphertext({
                encryptedBundle: encryptedBundle,
                shieldKey: shieldKey
            })
        });

        IRailgunSmartWallet(RAILGUN_PROXY).shield(reqs);

        // Sweep any accidental ETH to the user's immutable recovery address.
        uint256 ethBal = address(this).balance;
        if (ethBal > 0) {
            (bool ok,) = recoveryAddr.call{value: ethBal}("");
            if (!ok) revert EthTransferFailed();
        }

        // Zero-TVL-at-rest & zero-residual-allowance invariants.
        if (
            IERC20(USDC).balanceOf(address(this)) != 0 || address(this).balance != 0
                || IERC20(USDC).allowance(address(this), RAILGUN_PROXY) != 0
        ) {
            revert NonZeroResidualBalance();
        }
    }

    function emergencyRefund(address recoveryAddr)
        external
        returns (uint256 usdcRefunded, uint256 ethRefunded)
    {
        if (msg.sender != FACTORY) revert OnlyFactory();

        usdcRefunded = IERC20(USDC).balanceOf(address(this));
        if (usdcRefunded > 0) {
            if (!IERC20(USDC).transfer(recoveryAddr, usdcRefunded)) revert TokenTransferFailed();
        }

        ethRefunded = address(this).balance;
        if (ethRefunded > 0) {
            (bool ok,) = recoveryAddr.call{value: ethRefunded}("");
            if (!ok) revert EthTransferFailed();
        }

        if (IERC20(USDC).balanceOf(address(this)) != 0 || address(this).balance != 0) {
            revert NonZeroResidualBalance();
        }
    }
}

/// @title ShieldForwarderFactory
/// @notice Permissionless, ownerless, immutable CREATE2 factory for Neat v2 Native USDC Leg 1 shielding.
///         Eliminates ETH dust on bridge ingress: Relay/deBridge sends native USDC straight to the
///         counterfactual CREATE2 address, and any keeper calls `deployAndShield` for a capped USDC tip.
///         If never shielded, anyone can invoke `emergencyRefund` after `refundAfter` (e.g. 24h) to sweep
///         100% of USDC + any ETH straight to `recoveryAddr`.
contract ShieldForwarderFactory {
    address public immutable USDC;
    address public immutable RAILGUN_PROXY;
    bytes32 public immutable FORWARDER_INIT_CODE_HASH;

    struct ShieldParams {
        bytes32 npk;
        bytes32[3] encryptedBundle;
        bytes32 shieldKey;
        address recoveryAddr;
        uint64 refundAfter;
        uint256 maxKeeperTipUsdc;
    }

    event Shielded(address indexed forwarder, uint256 usdcShielded, uint256 keeperTipUsdc);
    event EmergencyRefunded(
        address indexed forwarder, address indexed recoveryAddr, uint256 usdcRefunded, uint256 ethRefunded
    );

    error ZeroAddress();
    error ZeroNpk();
    error RefundNotYetAvailable(uint256 currentTime, uint64 refundAfter);

    constructor(address usdc_, address railgunProxy_) {
        if (usdc_ == address(0) || railgunProxy_ == address(0)) revert ZeroAddress();
        USDC = usdc_;
        RAILGUN_PROXY = railgunProxy_;
        FORWARDER_INIT_CODE_HASH = keccak256(
            abi.encodePacked(type(ShieldForwarder).creationCode, abi.encode(address(this), usdc_, railgunProxy_))
        );
    }

    /// @notice Canonical CREATE2 salt bound cryptographically to every field of `ShieldParams`.
    function computeSalt(ShieldParams calldata p) public pure returns (bytes32) {
        return keccak256(abi.encode(p));
    }

    /// @notice Deterministically predicts the counterfactual deposit address before any tx is sent.
    function predictAddress(ShieldParams calldata p) public view returns (address) {
        bytes32 salt = computeSalt(p);
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, FORWARDER_INIT_CODE_HASH));
        return address(uint160(uint256(hash)));
    }

    /// @notice Permissionlessly deploys the forwarder (if counterfactual) and shields deposited USDC into Railgun.
    function deployAndShield(ShieldParams calldata p, address keeperRecipient)
        external
        returns (address forwarder, uint256 usdcShielded, uint256 keeperTipUsdc)
    {
        if (p.npk == bytes32(0)) revert ZeroNpk();
        if (p.recoveryAddr == address(0) || keeperRecipient == address(0)) revert ZeroAddress();

        ShieldForwarder fwd = _getOrDeployForwarder(computeSalt(p));
        forwarder = address(fwd);

        (usdcShielded, keeperTipUsdc) = fwd.shield(
            p.npk, p.encryptedBundle, p.shieldKey, p.recoveryAddr, p.maxKeeperTipUsdc, keeperRecipient
        );

        emit Shielded(forwarder, usdcShielded, keeperTipUsdc);
    }

    /// @notice Permissionless escape hatch after `p.refundAfter`: sweeps 100% of USDC + ETH to `p.recoveryAddr`.
    function emergencyRefund(ShieldParams calldata p)
        external
        returns (address forwarder, uint256 usdcRefunded, uint256 ethRefunded)
    {
        if (p.recoveryAddr == address(0)) revert ZeroAddress();
        if (block.timestamp < p.refundAfter) revert RefundNotYetAvailable(block.timestamp, p.refundAfter);

        ShieldForwarder fwd = _getOrDeployForwarder(computeSalt(p));
        forwarder = address(fwd);

        (usdcRefunded, ethRefunded) = fwd.emergencyRefund(p.recoveryAddr);

        emit EmergencyRefunded(forwarder, p.recoveryAddr, usdcRefunded, ethRefunded);
    }

    function _getOrDeployForwarder(bytes32 salt) internal returns (ShieldForwarder fwd) {
        address predicted =
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, FORWARDER_INIT_CODE_HASH)))));
        if (predicted.code.length == 0) {
            fwd = new ShieldForwarder{salt: salt}(address(this), USDC, RAILGUN_PROXY);
        } else {
            fwd = ShieldForwarder(payable(predicted));
        }
    }
}
