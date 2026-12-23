// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {NeatJobQueue} from "../NeatJobQueue.sol";

interface InvVm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

contract InvMockRoflPrecompile {
    bytes21 public expectedAppId;
    bool public allow;

    function configure(bytes21 appId, bool shouldAllow) external {
        expectedAppId = appId;
        allow = shouldAllow;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        (string memory method, bytes memory cborBody) = abi.decode(input, (string, bytes));
        bytes memory expectedCbor = abi.encodePacked(bytes1(0x55), expectedAppId);
        if (keccak256(bytes(method)) != keccak256(bytes("rofl.IsAuthorizedOrigin"))) {
            return abi.encode(uint64(1), bytes("unknown_method"));
        }
        if (allow && keccak256(cborBody) == keccak256(expectedCbor)) {
            return abi.encode(uint64(0), hex"f5");
        }
        return abi.encode(uint64(0), hex"f4");
    }
}

contract NeatJobQueueHandler {
    address private constant PRECOMPILE = 0x0100000000000000000000000000000000000103;
    bytes21 public immutable appId;
    NeatJobQueue public immutable queue;

    bytes32[] public submittedIds;
    mapping(bytes32 => uint8) public ghostStatus;
    uint256 public ghostPendingCount;

    bool public unauthorizedTransitionObserved;
    bool public duplicateOrBoundsBypassObserved;
    uint256 public seq;

    constructor(NeatJobQueue queue_, bytes21 appId_) {
        queue = queue_;
        appId = appId_;
    }

    function submittedCount() external view returns (uint256) {
        return submittedIds.length;
    }

    function actSubmitJob(uint64 notBefore, uint16 rawLen, uint256 seed) external {
        seq++;
        bytes32 jobId = keccak256(abi.encode("job", seed, seq));
        uint256 len = 1 + (uint256(rawLen) % 512);
        bytes memory payload = new bytes(len);
        payload[0] = bytes1(uint8(seed));

        queue.submitJob(jobId, notBefore, payload);
        submittedIds.push(jobId);
        ghostStatus[jobId] = 1;
        ghostPendingCount++;

        // Immediate duplicate submission MUST revert
        try queue.submitJob(jobId, notBefore, payload) {
            duplicateOrBoundsBypassObserved = true;
        } catch {}
    }

    function actSubmitInvalidBounds(uint256 seed) external {
        seq++;
        bytes32 jEmpty = keccak256(abi.encode("empty", seed, seq));
        try queue.submitJob(jEmpty, 1_800_000_000, "") {
            duplicateOrBoundsBypassObserved = true;
        } catch {}

        bytes32 jBig = keccak256(abi.encode("big", seed, seq));
        bytes memory oversized = new bytes(16385);
        try queue.submitJob(jBig, 1_800_000_000, oversized) {
            duplicateOrBoundsBypassObserved = true;
        } catch {}
    }

    function actAuthorizedComplete(uint256 rawIdx, bool abortToOrigin) external {
        if (submittedIds.length == 0) return;
        bytes32 jobId = submittedIds[rawIdx % submittedIds.length];
        uint8 cur = ghostStatus[jobId];
        uint8 targetStatus = abortToOrigin ? 3 : 2;

        InvMockRoflPrecompile(PRECOMPILE).configure(appId, true);
        if (cur == 1) {
            queue.claimAndComplete(jobId, targetStatus);
            ghostStatus[jobId] = targetStatus;
            ghostPendingCount--;
        } else {
            // Completing a non-pending job MUST revert
            try queue.claimAndComplete(jobId, targetStatus) {
                duplicateOrBoundsBypassObserved = true;
            } catch {}
        }
        InvMockRoflPrecompile(PRECOMPILE).configure(appId, false);
    }

    function actUnauthorizedComplete(uint256 rawIdx, bool wrongAppId) external {
        if (submittedIds.length == 0) return;
        bytes32 jobId = submittedIds[rawIdx % submittedIds.length];

        if (wrongAppId) {
            InvMockRoflPrecompile(PRECOMPILE).configure(
                bytes21(hex"ffffffffffffffffffffffffffffffffffffffffff"), true
            );
        } else {
            InvMockRoflPrecompile(PRECOMPILE).configure(appId, false);
        }

        try queue.claimAndComplete(jobId, 2) {
            unauthorizedTransitionObserved = true;
        } catch {}

        InvMockRoflPrecompile(PRECOMPILE).configure(appId, false);
    }
}

contract NeatJobQueueInvariantTest {
    InvVm private constant vm = InvVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant PRECOMPILE = 0x0100000000000000000000000000000000000103;
    bytes21 private constant APP_ID = bytes21(hex"000102030405060708090a0b0c0d0e0f1011121314");

    NeatJobQueue internal queue;
    NeatJobQueueHandler internal handler;
    address[] internal targets;

    function setUp() public {
        queue = new NeatJobQueue(APP_ID);
        InvMockRoflPrecompile mock = new InvMockRoflPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);
        InvMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);

        handler = new NeatJobQueueHandler(queue, APP_ID);
        targets.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return targets;
    }

    /// @notice Swap-and-pop pending queue consistency: zero duplicates, zero ghost entries, exact status sync.
    function invariant_pendingQueueSwapAndPopConsistency() public view {
        uint256 pCount = queue.pendingCount();
        require(pCount == handler.ghostPendingCount(), "pendingCount mismatch");

        NeatJobQueue.PendingJob[] memory pending = queue.getPendingJobs(0, pCount + 10);
        require(pending.length == pCount, "getPendingJobs length mismatch");

        // Zero duplicates & every pending entry matches ghost PENDING (1)
        for (uint256 i = 0; i < pending.length; i++) {
            bytes32 id = pending[i].jobId;
            (uint8 st,) = queue.getJobStatus(id);
            require(st == 1, "non-pending job in pending array");
            require(handler.ghostStatus(id) == 1, "ghost status mismatch in pending array");
            require(pending[i].encryptedPayload.length > 0, "empty payload in pending array");
            for (uint256 j = i + 1; j < pending.length; j++) {
                require(pending[j].jobId != id, "duplicate jobId in pending array");
            }
        }

        // Every submitted job matches ghost status exactly and finalized jobs are gone from pending
        uint256 totalSubmitted = handler.submittedCount();
        uint256 seenPending = 0;
        for (uint256 i = 0; i < totalSubmitted; i++) {
            bytes32 id = handler.submittedIds(i);
            (uint8 st,) = queue.getJobStatus(id);
            uint8 expected = handler.ghostStatus(id);
            require(st == expected, "job status diverged from ghost");
            if (st == 1) seenPending++;
        }
        require(seenPending == pCount, "pending count diverged from per-job status");
    }

    /// @notice Zero unauthorized ROFL origin transitions and zero duplicate/bounds bypasses.
    function invariant_onlyAuthorizedRoflTransitions() public view {
        require(!handler.unauthorizedTransitionObserved(), "unauthorized ROFL transition succeeded");
        require(!handler.duplicateOrBoundsBypassObserved(), "duplicate or bounds bypass succeeded");
    }
}
