// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {SapphireSubcall} from "./SapphireSubcall.sol";

/// @title NeatJobQueue
/// @notice Ownerless, immutable Oasis Sapphire encrypted job queue for Neat v2 multi-replica ROFL provers.
/// @dev Zero admin keys, zero upgradeability, zero PII in events (opaque `jobId` + `notBefore` only).
///      Job ciphertexts are X25519-sealed client-side to the enclave's Sapphire-published pubkey and
///      deleted on finalization. Only attested instances of `ROFL_APP_ID` may finalize jobs.
contract NeatJobQueue {
    /// @notice Maximum allowed X25519-sealed job payload size (16 KiB — supports up to 100 split wallets).
    uint256 public constant MAX_PAYLOAD_BYTES = 16384;

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_PENDING = 1;
    uint8 public constant STATUS_COMPLETED = 2;
    uint8 public constant STATUS_ABORTED_TO_ORIGIN = 3;

    /// @notice Immutable Oasis ROFL App ID authorized to claim and finalize jobs.
    bytes21 public immutable ROFL_APP_ID;

    struct JobRecord {
        uint8 status;
        uint64 notBefore;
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

    /// @notice Emitted when an opaque encrypted job is queued (zero addresses or amounts).
    event JobSubmitted(bytes32 indexed jobId, uint64 notBefore);
    /// @notice Emitted when an attested ROFL enclave finalizes a job.
    event JobFinalized(bytes32 indexed jobId, uint8 finalStatus);

    error InvalidRoflAppId();
    error InvalidJobId();
    error DuplicateJob(bytes32 jobId);
    error EmptyPayload();
    error PayloadTooLarge(uint256 length, uint256 maxLength);
    error JobNotPending(bytes32 jobId, uint8 currentStatus);
    error InvalidFinalStatus(uint8 finalStatus);

    constructor(bytes21 roflAppId) {
        if (roflAppId == bytes21(0)) revert InvalidRoflAppId();
        ROFL_APP_ID = roflAppId;
    }

    /// @notice Permissionlessly enqueue an X25519-sealed job ciphertext.
    function submitJob(bytes32 jobId, uint64 notBefore, bytes calldata encryptedPayload) external {
        if (jobId == bytes32(0)) revert InvalidJobId();
        if (_jobs[jobId].status != STATUS_NONE) revert DuplicateJob(jobId);
        uint256 len = encryptedPayload.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_PAYLOAD_BYTES) revert PayloadTooLarge(len, MAX_PAYLOAD_BYTES);

        _jobs[jobId] = JobRecord({
            status: STATUS_PENDING,
            notBefore: notBefore,
            encryptedPayload: encryptedPayload
        });

        _pendingIds.push(jobId);
        _pendingIndexPlusOne[jobId] = _pendingIds.length;

        emit JobSubmitted(jobId, notBefore);
    }

    /// @notice Finalize a pending job strictly from an attested Neat ROFL enclave.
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

        rec.status = finalStatus;
        delete rec.encryptedPayload;

        // O(1) swap-and-pop removal from pending list
        uint256 idxPlusOne = _pendingIndexPlusOne[jobId];
        if (idxPlusOne != 0) {
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = _pendingIds.length - 1;
            if (idx != lastIdx) {
                bytes32 lastId = _pendingIds[lastIdx];
                _pendingIds[idx] = lastId;
                _pendingIndexPlusOne[lastId] = idx + 1;
            }
            _pendingIds.pop();
            delete _pendingIndexPlusOne[jobId];
        }

        emit JobFinalized(jobId, finalStatus);
    }

    /// @notice Returns the current status and `notBefore` timestamp of a job.
    function getJobStatus(bytes32 jobId) external view returns (uint8 status, uint64 notBefore) {
        JobRecord storage rec = _jobs[jobId];
        return (rec.status, rec.notBefore);
    }

    /// @notice Returns the number of currently pending jobs.
    function pendingCount() external view returns (uint256) {
        return _pendingIds.length;
    }

    /// @notice Stateless paginated read of pending jobs for multi-replica ROFL polling and crash recovery.
    function getPendingJobs(uint256 offset, uint256 limit) external view returns (PendingJob[] memory out) {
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
                notBefore: rec.notBefore,
                encryptedPayload: rec.encryptedPayload
            });
        }
    }
}
