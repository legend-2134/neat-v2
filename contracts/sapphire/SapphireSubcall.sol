// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title SapphireSubcall
/// @notice Minimal Oasis Sapphire ROFL precompile binding matching Oasis Sapphire Subcall.sol.
// Matches @oasisprotocol/sapphire-contracts/contracts/Subcall.sol
/// @dev Precompile address `0x0100000000000000000000000000000000000103` dispatches Oasis
///      runtime subcalls via `(string method, bytes cborBody)` -> `(uint64 status, bytes data)`.
library SapphireSubcall {
    /// @dev Oasis Sapphire subcall precompile address.
    address internal constant SUBCALL_PRECOMPILE = 0x0100000000000000000000000000000000000103;
    string internal constant ROFL_ENSURE_AUTHORIZED_ORIGIN = "rofl.EnsureAuthorizedOrigin";

    error RoflSubcallFailed(uint64 status);
    error RoflUnauthorizedOrigin();

    /// @notice Verifies that `tx.origin` / caller is an attested enclave instance of `appId`.
    ///         Reverts if invoked outside an authorized Oasis ROFL enclave transaction.
    function roflEnsureAuthorizedOrigin(bytes21 appId) internal view {
        // CBOR byte string (major type 2, length 21 = 0x55) followed by the 21-byte ROFL App ID.
        bytes memory cborBody = abi.encodePacked(bytes1(0x55), appId);
        (bool ok, bytes memory ret) =
            SUBCALL_PRECOMPILE.staticcall(abi.encode(ROFL_ENSURE_AUTHORIZED_ORIGIN, cborBody));
        if (!ok || ret.length < 64) {
            revert RoflUnauthorizedOrigin();
        }
        (uint64 status,) = abi.decode(ret, (uint64, bytes));
        if (status != 0) {
            revert RoflSubcallFailed(status);
        }
    }
}
