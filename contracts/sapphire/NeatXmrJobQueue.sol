// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {SapphireSubcall} from "./SapphireSubcall.sol";

/// @title NeatXmrJobQueue (v3.2 Post-Quantum Zero-Leak Silent + Epoch-Fenced WAL Edition)
/// @notice Ownerless, immutable Oasis Sapphire encrypted job queue for Neat v3 Native Monero (XMR)
///         atomic swaps (`neat-xmr-rofl` TDX enclaves).
/// @dev Hardened against all Neon & Claude Code red-team findings:
///      1. ZERO emitted EVM events (zero metadata on Oasis Nexus).
///      2. On-chain PQ pubkey commitment (`pqPubkeyHash = keccak256(x25519_pub || mlkem768_pub)`)
///         set strictly by attested `ROFL_APP_ID` so browser clients verify enclave PQ keys against
///         Sapphire (eliminates `/v1/xmr/health` MITM key substitution — H2).
///      3. `submitJob` gated by `roflEnsureAuthorizedOrigin(ROFL_APP_ID)` (enclave verifies PoW +
///         PQ decryption BEFORE persisting on Sapphire — eliminates permissionless queue flooding &
///         jobId squatting — H3).
///      4. Strict CAS `leaseHolder` + monotonic `leaseEpoch` fencing (`claimLease`) — prevents active
///         lease hijacking and stale-worker renewal bypass (C4).
///      5. Non-destructive per-epoch WAL transcripts (`_transcripts[jobId][leaseEpoch]`) — a failover
///         worker at epoch N+1 NEVER overwrites epoch N's live `Lock Tx A` recovery transcript (C4).
///      6. Lease-epoch-fenced `batchFinalize(jobIds, expectedEpochs, finalStatuses)` + 48h recovery
///         transcript retention grace before optional prune (C4).
contract NeatXmrJobQueue {
    uint256 public constant MAX_PAYLOAD_BYTES = 16384;
    uint256 public constant MAX_TRANSCRIPT_BYTES = 16384;
    uint64 public constant MIN_LEASE_SECS = 300;
    uint64 public constant MAX_LEASE_SECS = 7200;
    uint64 public constant TRANSCRIPT_RETENTION_SECS = 172_800; // 48 hours after COMPLETED

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_PENDING = 1;
    uint8 public constant STATUS_COMPLETED = 2;
    uint8 public constant STATUS_ABORTED_TO_ORIGIN = 3;

    bytes21 public immutable ROFL_APP_ID;
    bytes32 private _readAuthHash;
    /// @notice On-chain commitment `keccak256(x25519_pub[32] || mlkem768_pub[1184])` bound by ROFL.
    bytes32 public pqPubkeyCommitment;

    struct XmrJobRecord {
        uint8 status;
        address leaseHolder;
        uint64 leaseEpoch;
        uint64 leaseExpiresAt;
        uint64 finalizedAt;
        uint64 latestTranscriptEpoch;
        bytes32 latestTranscriptStateHash;
        bytes encryptedPayload;
    }

    struct PendingXmrJob {
        bytes32 jobId;
        address leaseHolder;
        uint64 leaseEpoch;
        uint64 leaseExpiresAt;
        bytes32 latestTranscriptStateHash;
        bytes encryptedPayload;
    }

    mapping(bytes32 => XmrJobRecord) private _jobs;
    /// @notice Non-destructive per-epoch encrypted WAL recovery transcripts (`jobId => epoch => ct`).
    mapping(bytes32 => mapping(uint64 => bytes)) private _transcripts;
    mapping(bytes32 => mapping(uint64 => bytes32)) private _transcriptHashes;

    bytes32[] private _pendingIds;
    mapping(bytes32 => uint256) private _pendingIndexPlusOne;

    error InvalidRoflAppId();
    error InvalidJobId();
    error DuplicateJob(bytes32 jobId);
    error EmptyPayload();
    error PayloadTooLarge(uint256 length, uint256 maxLength);
    error JobNotPending(bytes32 jobId, uint8 currentStatus);
    error InvalidFinalStatus(uint8 finalStatus);
    error UnauthorizedRead();
    error LeaseActive(uint64 leaseExpiresAt);
    error NotLeaseHolder(address expected, address actual);
    error LeaseExpired(uint64 leaseExpiresAt);
    error InvalidLeaseDuration(uint64 durationSecs);
    error StaleLeaseEpoch(uint64 expected, uint64 provided);
    error ArrayLengthMismatch();
    error RetentionWindowActive(uint64 unlockAt);

    constructor(bytes21 roflAppId) {
        if (roflAppId == bytes21(0)) revert InvalidRoflAppId();
        ROFL_APP_ID = roflAppId;
    }

    /// @notice Register or rotate `keccak256(authToken)` & `pqPubkeyCommitment` strictly from attested ROFL.
    function setEnclaveConfig(bytes32 authHash, bytes32 pqCommitment) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (authHash == bytes32(0) || pqCommitment == bytes32(0)) revert UnauthorizedRead();
        _readAuthHash = authHash;
        pqPubkeyCommitment = pqCommitment;
    }

    function isReadAuthInitialized() external view returns (bool) {
        return _readAuthHash != bytes32(0) && pqPubkeyCommitment != bytes32(0);
    }

    /// @notice Enqueue a PoW- and PQ-validated job strictly from an attested ROFL enclave (zero events).
    function submitJob(bytes32 jobId, bytes calldata encryptedPayload) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (jobId == bytes32(0)) revert InvalidJobId();
        if (_jobs[jobId].status != STATUS_NONE) revert DuplicateJob(jobId);
        uint256 len = encryptedPayload.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_PAYLOAD_BYTES) revert PayloadTooLarge(len, MAX_PAYLOAD_BYTES);

        _jobs[jobId] = XmrJobRecord({
            status: STATUS_PENDING,
            leaseHolder: address(0),
            leaseEpoch: 0,
            leaseExpiresAt: 0,
            finalizedAt: 0,
            latestTranscriptEpoch: 0,
            latestTranscriptStateHash: bytes32(0),
            encryptedPayload: encryptedPayload
        });

        _pendingIds.push(jobId);
        _pendingIndexPlusOne[jobId] = _pendingIds.length;
    }

    /// @notice Strict compare-and-swap exclusive lease acquisition / renewal.
    /// @dev Always enforces `expectedEpoch == rec.leaseEpoch` (eliminates stale renewal bypass).
    ///      Early renewal (`block.timestamp < rec.leaseExpiresAt`) allowed ONLY by current `leaseHolder`.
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
        if (expectedEpoch != rec.leaseEpoch) {
            revert StaleLeaseEpoch(rec.leaseEpoch, expectedEpoch);
        }

        if (block.timestamp < rec.leaseExpiresAt) {
            if (msg.sender != rec.leaseHolder) {
                revert LeaseActive(rec.leaseExpiresAt);
            }
            // Same holder renewing an active lease: extend expiry WITHOUT bumping epoch
            // so in-flight checkpoints for `rec.leaseEpoch` never revert as stale (Claude H1).
            rec.leaseExpiresAt = uint64(block.timestamp) + leaseDurationSecs;
            return rec.leaseEpoch;
        }

        unchecked {
            newEpoch = rec.leaseEpoch + 1;
        }
        rec.leaseHolder = msg.sender;
        rec.leaseEpoch = newEpoch;
        rec.leaseExpiresAt = uint64(block.timestamp) + leaseDurationSecs;
    }

    /// @notice Non-destructive pre-`Lock Tx A` WAL checkpoint keyed strictly by `(jobId, leaseEpoch)`.
    /// @dev Enforces active unexpired lease + `msg.sender == rec.leaseHolder` + exact `leaseEpoch`.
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
        if (msg.sender != rec.leaseHolder) {
            revert NotLeaseHolder(rec.leaseHolder, msg.sender);
        }
        if (block.timestamp >= rec.leaseExpiresAt) {
            revert LeaseExpired(rec.leaseExpiresAt);
        }
        uint256 len = encryptedTranscript.length;
        if (len == 0) revert EmptyPayload();
        if (len > MAX_TRANSCRIPT_BYTES) revert PayloadTooLarge(len, MAX_TRANSCRIPT_BYTES);

        bytes32 boundHash = keccak256(abi.encodePacked(stateHash, keccak256(encryptedTranscript)));
        _transcripts[jobId][leaseEpoch] = encryptedTranscript;
        _transcriptHashes[jobId][leaseEpoch] = boundHash;
        rec.latestTranscriptEpoch = leaseEpoch;
        rec.latestTranscriptStateHash = boundHash;
    }

    function _finalizePendingJob(bytes32 jobId, uint8 finalStatus) internal {
        XmrJobRecord storage rec = _jobs[jobId];
        rec.status = finalStatus;
        rec.finalizedAt = uint64(block.timestamp);
        delete rec.encryptedPayload;
        // NOTE: Recovery transcripts are NEVER deleted on finalize — retained for >= 48h grace!

        uint256 idxPlusOne = _pendingIndexPlusOne[jobId];
        if (idxPlusOne != 0) {
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = _pendingIds.length - 1;
            // Always perform swap-and-pop write (even when idx == lastIdx) so tail finalization
            // has identical gas profile to interior finalization (closes swap-and-pop gas delta).
            bytes32 lastId = _pendingIds[lastIdx];
            _pendingIds[idx] = lastId;
            _pendingIndexPlusOne[lastId] = idx + 1;
            _pendingIds.pop();
            delete _pendingIndexPlusOne[jobId];
        }
    }

    /// @notice Lease-epoch-fenced coarse-epoch batch finalization (zero events, idempotent across replicas).
    /// @dev Reverts if a pending job's `leaseEpoch` does not match `expectedEpochs[i]` (prevents zombie
    ///      replicas from finalizing an actively leased job).
    function batchFinalize(
        bytes32[] calldata jobIds,
        uint64[] calldata expectedEpochs,
        uint8[] calldata finalStatuses
    ) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        uint256 n = jobIds.length;
        if (n != expectedEpochs.length || n != finalStatuses.length) revert ArrayLengthMismatch();

        for (uint256 i = 0; i < n; ++i) {
            uint8 st = finalStatuses[i];
            if (st != STATUS_COMPLETED && st != STATUS_ABORTED_TO_ORIGIN) {
                revert InvalidFinalStatus(st);
            }
            bytes32 id = jobIds[i];
            XmrJobRecord storage rec = _jobs[id];
            if (rec.status == STATUS_PENDING) {
                if (expectedEpochs[i] != rec.leaseEpoch) {
                    revert StaleLeaseEpoch(rec.leaseEpoch, expectedEpochs[i]);
                }
                _finalizePendingJob(id, st);
            }
        }
    }

    /// @notice Optional state-reclaim prune of a COMPLETED job's transcript strictly after 48h retention grace.
    function pruneCompletedTranscript(bytes32 jobId, uint64 epoch) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_COMPLETED) revert InvalidFinalStatus(rec.status);
        uint64 unlockAt = rec.finalizedAt + TRANSCRIPT_RETENTION_SECS;
        if (block.timestamp < unlockAt) revert RetentionWindowActive(unlockAt);
        delete _transcripts[jobId][epoch];
    }

    function getJobStatus(bytes32 jobId)
        external
        view
        returns (uint8 status, uint64 leaseEpoch, uint64 latestTranscriptEpoch, bytes32 latestStateHash)
    {
        XmrJobRecord storage rec = _jobs[jobId];
        return (rec.status, rec.leaseEpoch, rec.latestTranscriptEpoch, rec.latestTranscriptStateHash);
    }

    /// @notice Self-custodial WAL transcript retrieval for ANY epoch `1..latestTranscriptEpoch`
    ///         (pass `epoch == 0` for latest epoch). Ciphertext is PQ-sealed to user's recovery key.
    function getRecoveryTranscript(bytes32 jobId, uint64 epoch)
        external
        view
        returns (uint8 status, uint64 resolvedEpoch, bytes32 stateHash, bytes memory encryptedTranscript)
    {
        XmrJobRecord storage rec = _jobs[jobId];
        resolvedEpoch = epoch == 0 ? rec.latestTranscriptEpoch : epoch;
        return (
            rec.status,
            resolvedEpoch,
            _transcriptHashes[jobId][resolvedEpoch],
            _transcripts[jobId][resolvedEpoch]
        );
    }

    function pendingCount(bytes32 authToken) external view returns (uint256) {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
        return _pendingIds.length;
    }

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
                leaseHolder: rec.leaseHolder,
                leaseEpoch: rec.leaseEpoch,
                leaseExpiresAt: rec.leaseExpiresAt,
                latestTranscriptStateHash: rec.latestTranscriptStateHash,
                encryptedPayload: rec.encryptedPayload
            });
        }
    }
}
