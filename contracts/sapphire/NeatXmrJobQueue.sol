// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {SapphireSubcall} from "./SapphireSubcall.sol";

/// @title NeatXmrJobQueue (v3.1 Zero-Leak Silent + WAL Transcript + Lease-Fenced Edition)
/// @notice Ownerless, immutable Oasis Sapphire encrypted job queue for Neat v3 Native Monero (XMR)
///         atomic swaps (`neat-xmr-rofl` TDX enclaves).
/// @dev Hard security & anti-forensics invariants:
///      1. ZERO emitted EVM events (zero metadata on Oasis Nexus).
///      2. Auth-gated `getPendingJobs` / `pendingCount` (write-once `_readAuthHash` bound by `ROFL_APP_ID`).
///      3. Monotonic `leaseEpoch` fencing (`claimLease`) guarantees at-most-one enclave worker executes
///         a BasicSwap atomic swap at any time (eliminating duplicate bids / split-brain locking).
///      4. Mandatory pre-`Lock Tx A` encrypted WAL transcript checkpointing (`checkpointTranscript`)
///         sealed to the user's client-held X25519 recovery key — 100% self-custodial recovery via
///         `getRecoveryTranscript(jobId)` even if every TDX machine goes offline mid-swap.
///      5. Coarse-epoch `batchFinalize` clears completed jobs in a single encrypted Sapphire tx.
contract NeatXmrJobQueue {
    uint256 public constant MAX_PAYLOAD_BYTES = 16384;
    uint256 public constant MAX_TRANSCRIPT_BYTES = 16384;
    uint64 public constant MIN_LEASE_SECS = 300;
    uint64 public constant MAX_LEASE_SECS = 7200;

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_PENDING = 1;
    uint8 public constant STATUS_COMPLETED = 2;
    uint8 public constant STATUS_ABORTED_TO_ORIGIN = 3;

    bytes21 public immutable ROFL_APP_ID;
    bytes32 private _readAuthHash;

    struct XmrJobRecord {
        uint8 status;
        uint64 leaseEpoch;
        uint64 leaseExpiresAt;
        bytes32 transcriptStateHash;
        bytes encryptedPayload;
        bytes encryptedTranscript;
    }

    struct PendingXmrJob {
        bytes32 jobId;
        uint64 leaseEpoch;
        uint64 leaseExpiresAt;
        bytes32 transcriptStateHash;
        bytes encryptedPayload;
    }

    mapping(bytes32 => XmrJobRecord) private _jobs;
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
    error LeaseActive(uint64 leaseExpiresAt);
    error InvalidLeaseDuration(uint64 durationSecs);
    error StaleLeaseEpoch(uint64 expected, uint64 provided);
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

    function isReadAuthInitialized() external view returns (bool) {
        return _readAuthHash != bytes32(0);
    }

    /// @notice Permissionlessly enqueue an X25519-sealed Native XMR swap job (emits ZERO events).
    function submitJob(bytes32 jobId, bytes calldata encryptedPayload) external {
        if (jobId == bytes32(0)) revert InvalidJobId();
        if (_jobs[jobId].status != STATUS_NONE) revert DuplicateJob(jobId);
        uint256 len = encryptedPayload.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_PAYLOAD_BYTES) revert PayloadTooLarge(len, MAX_PAYLOAD_BYTES);

        _jobs[jobId] = XmrJobRecord({
            status: STATUS_PENDING,
            leaseEpoch: 0,
            leaseExpiresAt: 0,
            transcriptStateHash: bytes32(0),
            encryptedPayload: encryptedPayload,
            encryptedTranscript: ""
        });

        _pendingIds.push(jobId);
        _pendingIndexPlusOne[jobId] = _pendingIds.length;
    }

    /// @notice Acquire or renew an exclusive monotonic lease on a pending XMR swap job.
    /// @dev Reverts if an existing lease is still active (unless caller holds `expectedEpoch == rec.leaseEpoch`).
    function claimLease(bytes32 jobId, uint64 expectedEpoch, uint64 leaseDurationSecs)
        external
        returns (uint64 newEpoch)
    {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (leaseDurationSecs < MIN_LEASE_SECS || leaseDurationSecs > MAX_LEASE_SECS) {
            revert InvalidLeaseDuration(leaseDurationSecs);
        }
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) revert JobNotPending(jobId, rec.status);

        bool renewingOwnLease = (expectedEpoch != 0 && expectedEpoch == rec.leaseEpoch);
        if (!renewingOwnLease && block.timestamp < rec.leaseExpiresAt) {
            revert LeaseActive(rec.leaseExpiresAt);
        }

        unchecked {
            newEpoch = rec.leaseEpoch + 1;
        }
        rec.leaseEpoch = newEpoch;
        rec.leaseExpiresAt = uint64(block.timestamp) + leaseDurationSecs;
    }

    /// @notice Durable pre-`Lock Tx A` WAL checkpoint of user-sealed BasicSwap recovery transcript.
    /// @dev Enforces strict monotonic `leaseEpoch` fencing so a stale/zombie worker can never overwrite state.
    function checkpointTranscript(
        bytes32 jobId,
        uint64 leaseEpoch,
        bytes32 stateHash,
        bytes calldata encryptedTranscript
    ) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) revert JobNotPending(jobId, rec.status);
        if (leaseEpoch == 0 || leaseEpoch != rec.leaseEpoch) {
            revert StaleLeaseEpoch(rec.leaseEpoch, leaseEpoch);
        }
        uint256 len = encryptedTranscript.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_TRANSCRIPT_BYTES) revert PayloadTooLarge(len, MAX_TRANSCRIPT_BYTES);

        rec.transcriptStateHash = stateHash;
        rec.encryptedTranscript = encryptedTranscript;
    }

    function _finalizePendingJob(bytes32 jobId, uint8 finalStatus) internal {
        XmrJobRecord storage rec = _jobs[jobId];
        rec.status = finalStatus;
        delete rec.encryptedPayload;
        // Preserve `encryptedTranscript` on ABORTED_TO_ORIGIN in case user needs recovery proof;
        // delete ciphertext on clean COMPLETED finalization to reclaim Sapphire state.
        if (finalStatus == STATUS_COMPLETED) {
            delete rec.encryptedTranscript;
        }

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
    }

    /// @notice Coarse-epoch batch finalization (zero events, idempotent across multi-replica sweeps).
    function batchFinalize(bytes32[] calldata jobIds, uint8[] calldata finalStatuses) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        uint256 n = jobIds.length;
        if (n != finalStatuses.length) revert ArrayLengthMismatch();

        for (uint256 i = 0; i < n; ++i) {
            uint8 st = finalStatuses[i];
            if (st != STATUS_COMPLETED && st != STATUS_ABORTED_TO_ORIGIN) {
                revert InvalidFinalStatus(st);
            }
            bytes32 id = jobIds[i];
            if (_jobs[id].status == STATUS_PENDING) {
                _finalizePendingJob(id, st);
            }
        }
    }

    /// @notice Capability-token status check for the user's browser (`jobId` is 256-bit unguessable secret).
    function getJobStatus(bytes32 jobId)
        external
        view
        returns (uint8 status, uint64 leaseEpoch, bytes32 transcriptStateHash)
    {
        XmrJobRecord storage rec = _jobs[jobId];
        return (rec.status, rec.leaseEpoch, rec.transcriptStateHash);
    }

    /// @notice Self-custodial WAL transcript retrieval strictly by secret 256-bit `jobId` capability token.
    /// @dev Ciphertext is X25519-sealed to the user's local recovery public key (unreadable without user key).
    function getRecoveryTranscript(bytes32 jobId)
        external
        view
        returns (uint8 status, bytes32 stateHash, bytes memory encryptedTranscript)
    {
        XmrJobRecord storage rec = _jobs[jobId];
        return (rec.status, rec.transcriptStateHash, rec.encryptedTranscript);
    }

    /// @notice Auth-gated count of currently pending XMR jobs (blocks external queue scraping).
    function pendingCount(bytes32 authToken) external view returns (uint256) {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
        return _pendingIds.length;
    }

    /// @notice Auth-gated paginated read of pending XMR jobs strictly for attested ROFL enclaves.
    function getPendingJobs(bytes32 authToken, uint256 offset, uint256 limit)
        external
        view
        returns (PendingXmrJob[] memory out)
    {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
        uint256 total = _pendingIds.length;
        if (offset >= total || limit == 0) {
            return new PendingXmrJob[](0);
        }
        uint256 remaining = total - offset;
        uint256 count = remaining < limit ? remaining : limit;
        out = new PendingXmrJob[](count);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = _pendingIds[offset + i];
            XmrJobRecord storage rec = _jobs[id];
            out[i] = PendingXmrJob({
                jobId: id,
                leaseEpoch: rec.leaseEpoch,
                leaseExpiresAt: rec.leaseExpiresAt,
                transcriptStateHash: rec.transcriptStateHash,
                encryptedPayload: rec.encryptedPayload
            });
        }
    }
}
