// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {SapphireSubcall} from "./SapphireSubcall.sol";

/// @title NeatJobQueue (v2.5.1 Zero-Leak Silent Edition)
/// @notice Ownerless, immutable Oasis Sapphire confidential encrypted job queue for Neat v2 multi-replica ROFL provers.
/// @dev Hard anti-forensics invariants:
///      1. ZERO emitted EVM events (no `JobSubmitted` / `JobFinalized` metadata on Oasis Nexus).
///      2. ZERO `notBefore` stored or returned on-chain (schedule stays strictly inside X25519 ciphertext).
///      3. `getPendingJobs` and `pendingCount` require an enclave-derived 32-byte `authToken` whose
///         `keccak256` hash is bound write-once by an attested instance of `ROFL_APP_ID`, blocking
///         public real-time queue scraping over Sapphire JSON-RPC.
///      4. `batchClaimAndComplete` finalizes multiple completed jobs in a single encrypted epoch sweep
///         and idempotently skips already-finalized entries across concurrent ROFL replicas.
contract NeatJobQueue {
    /// @notice Maximum allowed X25519-sealed job payload size (16 KiB — supports up to 100 split wallets).
    uint256 public constant MAX_PAYLOAD_BYTES = 16384;

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_PENDING = 1;
    uint8 public constant STATUS_COMPLETED = 2;
    uint8 public constant STATUS_ABORTED_TO_ORIGIN = 3;

    /// @notice Immutable Oasis ROFL App ID authorized to initialize read auth and finalize jobs.
    bytes21 public immutable ROFL_APP_ID;

    /// @notice Write-once `keccak256(authToken)` registered by the attested ROFL enclave at boot.
    bytes32 private _readAuthHash;

    struct JobRecord {
        uint8 status;
        bytes encryptedPayload;
    }

    struct PendingJob {
        bytes32 jobId;
        uint64 notBefore;
        bytes encryptedPayload;
    }

    mapping(bytes32 => JobRecord) private _jobs;

    // O(1) swap-and-pop pending queue index so stateless multi-replica polling stays bounded.
    bytes32[] private _pendingIds;
    mapping(bytes32 => uint256) private _pendingIndexPlusOne;

    error InvalidRoflAppId();
    error InvalidJobId();
    error DuplicateJob(bytes32 jobId);
    error EmptyPayload();
    error PayloadTooLarge(uint256 length, uint256 maxLength);
    error JobNotPending(bytes32 jobId, uint8 currentStatus);
    error InvalidFinalStatus(uint8 finalStatus);
    error AlreadyInitialized();
    error UnauthorizedRead();
    error ArrayLengthMismatch();

    constructor(bytes21 roflAppId) {
        if (roflAppId == bytes21(0)) revert InvalidRoflAppId();
        ROFL_APP_ID = roflAppId;
    }

    /// @notice Write-once registration of `keccak256(authToken)` strictly from an attested ROFL enclave.
    function setReadAuthHash(bytes32 authHash) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (_readAuthHash != bytes32(0)) revert AlreadyInitialized();
        if (authHash == bytes32(0)) revert UnauthorizedRead();
        _readAuthHash = authHash;
    }

    /// @notice Returns true once the attested ROFL enclave has registered its confidential read auth hash.
    function isReadAuthInitialized() external view returns (bool) {
        return _readAuthHash != bytes32(0);
    }

    /// @notice Enqueue an X25519-sealed job ciphertext strictly from an attested ROFL enclave
    ///         (emits ZERO events, stores ZERO `notBefore`, eliminates permissionless queue flooding & jobId squatting!).
    function submitJob(bytes32 jobId, uint64, bytes calldata encryptedPayload) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (jobId == bytes32(0)) revert InvalidJobId();
        if (_jobs[jobId].status != STATUS_NONE) revert DuplicateJob(jobId);
        uint256 len = encryptedPayload.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_PAYLOAD_BYTES) revert PayloadTooLarge(len, MAX_PAYLOAD_BYTES);

        _jobs[jobId] = JobRecord({
            status: STATUS_PENDING,
            encryptedPayload: encryptedPayload
        });

        _pendingIds.push(jobId);
        _pendingIndexPlusOne[jobId] = _pendingIds.length;
    }

    /// @notice Internal constant-branch swap-and-pop finalization helper (zero emitted events).
    function _finalizePendingJob(bytes32 jobId, uint8 finalStatus) internal {
        JobRecord storage rec = _jobs[jobId];
        rec.status = finalStatus;
        // NOTE: Do NOT `delete rec.encryptedPayload` here — clearing up to 16 KiB (~512 slots)
        // consumes variable gas that exceeds `SapphireSubcall.padGas` and leaks payload size.
        // Once removed from `_pendingIds`, `getPendingJobs` can never return it again.

        uint256 idxPlusOne = _pendingIndexPlusOne[jobId];
        if (idxPlusOne != 0) {
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = _pendingIds.length - 1;
            bytes32 lastId = _pendingIds[lastIdx];
            _pendingIds[idx] = lastId;
            _pendingIndexPlusOne[lastId] = idx + 1;
            _pendingIds.pop();
            delete _pendingIndexPlusOne[jobId];
        }
    }

    /// @notice Finalize a single pending job strictly from an attested Neat ROFL enclave (zero events).
    /// @param finalStatus Must be `STATUS_COMPLETED` (2) or `STATUS_ABORTED_TO_ORIGIN` (3).
    function claimAndComplete(bytes32 jobId, uint8 finalStatus) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);

        if (finalStatus != STATUS_COMPLETED && finalStatus != STATUS_ABORTED_TO_ORIGIN) {
            revert InvalidFinalStatus(finalStatus);
        }

        JobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) {
            revert JobNotPending(jobId, rec.status);
        }

        _finalizePendingJob(jobId, finalStatus);
        SapphireSubcall.padGas(280_000);
    }

    /// @notice Batch-finalize completed jobs in a single coarse-epoch Sapphire transaction (zero events).
    /// @dev Idempotently skips jobs already finalized by a peer replica and pads total `gasUsed`
    ///      to a deterministic function of `n` via `Sapphire.padGas` (eliminates swap-and-pop gas leak!).
    function batchClaimAndComplete(bytes32[] calldata jobIds, uint8[] calldata finalStatuses) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);

        uint256 n = jobIds.length;
        if (n != finalStatuses.length) revert ArrayLengthMismatch();

        for (uint256 i = 0; i < n; ++i) {
            uint8 finalStatus = finalStatuses[i];
            if (finalStatus != STATUS_COMPLETED && finalStatus != STATUS_ABORTED_TO_ORIGIN) {
                revert InvalidFinalStatus(finalStatus);
            }
            bytes32 jobId = jobIds[i];
            if (_jobs[jobId].status == STATUS_PENDING) {
                _finalizePendingJob(jobId, finalStatus);
            }
        }
        SapphireSubcall.padGas(uint128(200_000 + n * 150_000));
    }

    /// @notice Returns `(status, 0)` for a secret 256-bit `jobId` capability token (never exposes `notBefore`).
    function getJobStatus(bytes32 jobId) external view returns (uint8 status, uint64 notBefore) {
        return (_jobs[jobId].status, 0);
    }

    /// @notice Auth-gated count of currently pending jobs (blocks external queue monitoring).
    function pendingCount(bytes32 authToken) external view returns (uint256) {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
        return _pendingIds.length;
    }

    /// @notice Auth-gated stateless paginated read of pending jobs strictly for attested ROFL replicas.
    function getPendingJobs(bytes32 authToken, uint256 offset, uint256 limit)
        external
        view
        returns (PendingJob[] memory out)
    {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
        uint256 total = _pendingIds.length;
        if (offset >= total || limit == 0) {
            return new PendingJob[](0);
        }
        uint256 remaining = total - offset;
        uint256 count = remaining < limit ? remaining : limit;
        out = new PendingJob[](count);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = _pendingIds[offset + i];
            JobRecord storage rec = _jobs[id];
            out[i] = PendingJob({
                jobId: id,
                notBefore: 0,
                encryptedPayload: rec.encryptedPayload
            });
        }
    }
}
