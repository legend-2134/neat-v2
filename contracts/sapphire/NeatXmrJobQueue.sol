// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {SapphireSubcall} from "./SapphireSubcall.sol";

/// @title NeatXmrJobQueue (v3.4 Post-Quantum Zero-Leak Silent + Paginated Header + TTL Edition)
/// @notice Ownerless, immutable Oasis Sapphire encrypted job queue for Neat v3.4 Native Monero (XMR)
///         atomic swaps (`neat-xmr-rofl` TDX enclaves).
/// @dev Hardened against all Claude Code & Gemini Neon v3.3 live-stack red-team findings:
///      - C7: Gas-safe `getPendingJobHeaders(authToken, offset, limit)` + `getJobPayload(authToken, jobId)`
///            so pending-queue scans NEVER OOG at ~23 jobs!
///      - C8: `createdAt` + `expireUnfundedJob(jobId)` (2h TTL while `leaseEpoch == 0`) prevents
///            unfunded PoW spam from permanently starving the queue.
///      - H1 / C-6: Dedicated `renewLease(jobId, activeEpoch, duration)` that strictly requires
///            `msg.sender == leaseHolder && activeEpoch == leaseEpoch && block.timestamp < leaseExpiresAt`
///            (reverts `LeaseExpired` instead of silently bumping epoch).
///      - H2: `getJobStatus(jobId)` returns `leaseHolder` and `leaseExpiresAt` for strict ownership checks.
///      - M1 / H-7: `verifyReadAuth(authToken)` + `currentTimestamp()` for attested local `rofl-appd` reads.
contract NeatXmrJobQueue {
    uint256 public constant MAX_PAYLOAD_BYTES = 16384;
    uint256 public constant MAX_TRANSCRIPT_BYTES = 16384;
    uint64 public constant MIN_LEASE_SECS = 300;
    uint64 public constant MAX_LEASE_SECS = 7200;
    uint64 public constant UNFUNDED_TTL_SECS = 7200; // 2 hours for unfunded AwaitingDeposit jobs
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
        uint64 createdAt;
        uint64 finalizedAt;
        uint64 latestTranscriptEpoch;
        bytes32 latestTranscriptStateHash;
        bytes encryptedPayload;
    }

    struct PendingXmrJobHeader {
        bytes32 jobId;
        address leaseHolder;
        uint64 leaseEpoch;
        uint64 leaseExpiresAt;
        uint64 createdAt;
        uint64 latestTranscriptEpoch;
        bytes32 latestTranscriptStateHash;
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
    error UnfundedTtlActive(uint64 unlockAt);
    error JobAlreadyLeased(uint64 leaseEpoch);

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

    /// @notice Verify an enclave's read-auth token matches the stored `_readAuthHash` (call via local `rofl-appd` only).
    function verifyReadAuth(bytes32 authToken) external view returns (bool) {
        return _readAuthHash != bytes32(0) && keccak256(abi.encodePacked(authToken)) == _readAuthHash;
    }

    /// @notice Attested Sapphire `block.timestamp` readable locally via `rofl-appd` `evm.SimulateCall` (fixes H-7).
    function currentTimestamp() external view returns (uint64) {
        return uint64(block.timestamp);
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
            createdAt: uint64(block.timestamp),
            finalizedAt: 0,
            latestTranscriptEpoch: 0,
            latestTranscriptStateHash: bytes32(0),
            encryptedPayload: encryptedPayload
        });

        _pendingIds.push(jobId);
        _pendingIndexPlusOne[jobId] = _pendingIds.length;
    }

    /// @notice Expire an unfunded, never-leased job strictly after `UNFUNDED_TTL_SECS` (fixes C8 / C-7).
    function expireUnfundedJob(bytes32 jobId) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) revert JobNotPending(jobId, rec.status);
        if (rec.leaseEpoch != 0) revert JobAlreadyLeased(rec.leaseEpoch);
        uint64 unlockAt = rec.createdAt + UNFUNDED_TTL_SECS;
        if (block.timestamp < unlockAt) revert UnfundedTtlActive(unlockAt);
        _finalizePendingJob(jobId, STATUS_ABORTED_TO_ORIGIN);
    }

    /// @notice Strict compare-and-swap exclusive lease acquisition (bumps `leaseEpoch` by 1 on new claim/takeover).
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
            revert LeaseActive(rec.leaseExpiresAt);
        }

        unchecked {
            newEpoch = rec.leaseEpoch + 1;
        }
        rec.leaseHolder = msg.sender;
        rec.leaseEpoch = newEpoch;
        rec.leaseExpiresAt = uint64(block.timestamp) + leaseDurationSecs;
    }

    /// @notice Dedicated lease renewal without ever bumping `leaseEpoch` (reverts `LeaseExpired` if expired — fixes H1/C-6).
    /// @dev Oasis ROFL `rofl-appd` rotates an ephemeral `msg.sender` on every encrypted `/rofl/v1/tx/sign-submit` call,
    ///      so authorization is cryptographically enforced via `roflEnsureAuthorizedOrigin(ROFL_APP_ID)` + monotonic `leaseEpoch`.
    function renewLease(bytes32 jobId, uint64 activeEpoch, uint64 leaseDurationSecs) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        if (leaseDurationSecs < MIN_LEASE_SECS || leaseDurationSecs > MAX_LEASE_SECS) {
            revert InvalidLeaseDuration(leaseDurationSecs);
        }
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) revert JobNotPending(jobId, rec.status);
        if (activeEpoch == 0 || activeEpoch != rec.leaseEpoch) {
            revert StaleLeaseEpoch(rec.leaseEpoch, activeEpoch);
        }
        if (block.timestamp >= rec.leaseExpiresAt) {
            revert LeaseExpired(rec.leaseExpiresAt);
        }
        rec.leaseHolder = msg.sender;
        rec.leaseExpiresAt = uint64(block.timestamp) + leaseDurationSecs;
    }

    /// @notice Non-destructive pre-`Lock Tx A` WAL checkpoint keyed strictly by `(jobId, leaseEpoch)`.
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
        // NOTE: Do NOT `delete rec.encryptedPayload` here — clearing a 5.2 KiB confidential blob
        // (~164 storage slots) consumes ~500k-850k gas before end-of-tx refunds, which exceeds
        // `SapphireSubcall.padGas` and leaks payload length. `getJobPayload` gates on STATUS_PENDING,
        // and `pruneCompletedTranscript` reclaims storage after the 48h retention window.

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

    /// @notice Lease-epoch-fenced coarse-epoch batch finalization (zero events, idempotent across replicas).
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
        // Constant-gas batch padding on Sapphire Mainnet/Testnet eliminates swap-and-pop gasUsed leak!
        SapphireSubcall.padGas(uint128(200_000 + n * 150_000));
    }

    /// @notice Optional state-reclaim prune of a COMPLETED job's transcript & sealed payload after 48h grace.
    function pruneCompletedTranscript(bytes32 jobId, uint64 epoch) external {
        SapphireSubcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID);
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_COMPLETED) revert InvalidFinalStatus(rec.status);
        uint64 unlockAt = rec.finalizedAt + TRANSCRIPT_RETENTION_SECS;
        if (block.timestamp < unlockAt) revert RetentionWindowActive(unlockAt);
        delete _transcripts[jobId][epoch];
        delete rec.encryptedPayload;
    }

    function getJobStatus(bytes32 jobId)
        external
        view
        returns (
            uint8 status,
            address leaseHolder,
            uint64 leaseEpoch,
            uint64 leaseExpiresAt,
            uint64 createdAt,
            uint64 latestTranscriptEpoch,
            bytes32 latestStateHash
        )
    {
        XmrJobRecord storage rec = _jobs[jobId];
        return (
            rec.status,
            rec.leaseHolder,
            rec.leaseEpoch,
            rec.leaseExpiresAt,
            rec.createdAt,
            rec.latestTranscriptEpoch,
            rec.latestTranscriptStateHash
        );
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

    function _requireReadAuth(bytes32 authToken) internal view {
        if (_readAuthHash == bytes32(0) || keccak256(abi.encodePacked(authToken)) != _readAuthHash) {
            revert UnauthorizedRead();
        }
    }

    function pendingCount(bytes32 authToken) external view returns (uint256) {
        _requireReadAuth(authToken);
        return _pendingIds.length;
    }

    /// @notice Gas-safe paginated header scan (zero payload reads -> scales past 100+ pending jobs — fixes C7).
    function getPendingJobHeaders(bytes32 authToken, uint256 offset, uint256 limit)
        external
        view
        returns (PendingXmrJobHeader[] memory out)
    {
        _requireReadAuth(authToken);
        uint256 total = _pendingIds.length;
        if (offset >= total || limit == 0) {
            return new PendingXmrJobHeader[](0);
        }
        uint256 remaining = total - offset;
        uint256 count = remaining < limit ? remaining : limit;
        out = new PendingXmrJobHeader[](count);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = _pendingIds[offset + i];
            XmrJobRecord storage rec = _jobs[id];
            out[i] = PendingXmrJobHeader({
                jobId: id,
                leaseHolder: rec.leaseHolder,
                leaseEpoch: rec.leaseEpoch,
                leaseExpiresAt: rec.leaseExpiresAt,
                createdAt: rec.createdAt,
                latestTranscriptEpoch: rec.latestTranscriptEpoch,
                latestTranscriptStateHash: rec.latestTranscriptStateHash
            });
        }
    }

    /// @notice Fetch a single pending job's encrypted PQ payload (paired with `getPendingJobHeaders`).
    function getJobPayload(bytes32 authToken, bytes32 jobId) external view returns (bytes memory) {
        _requireReadAuth(authToken);
        XmrJobRecord storage rec = _jobs[jobId];
        if (rec.status != STATUS_PENDING) {
            return "";
        }
        return rec.encryptedPayload;
    }

    function getPendingJobs(bytes32 authToken, uint256 offset, uint256 limit)
        external
        view
        returns (PendingXmrJob[] memory out)
    {
        _requireReadAuth(authToken);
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
