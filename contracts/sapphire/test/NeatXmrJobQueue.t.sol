// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {NeatXmrJobQueue} from "../NeatXmrJobQueue.sol";
import {SapphireSubcall} from "../SapphireSubcall.sol";

interface XmrVm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function warp(uint256 newTimestamp) external;
    function prank(address caller) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 selector) external;
}

contract XmrMockRoflPrecompile {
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

contract NeatXmrJobQueueTest {
    XmrVm private constant vm = XmrVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant PRECOMPILE = 0x0100000000000000000000000000000000000103;
    bytes21 private constant APP_ID = bytes21(hex"11223344556677889900aabbccddeeff0011223344");
    bytes32 private constant AUTH_TOKEN = keccak256("xmr-rofl-read-token-v34");
    bytes32 private constant AUTH_HASH = keccak256(abi.encodePacked(AUTH_TOKEN));
    bytes32 private constant PQ_COMMIT = keccak256("x25519_pub||mlkem768_pub");
    address private constant WORKER_A = address(0xA11CE);
    address private constant WORKER_B = address(0xB0B);
    bytes32 private constant REPLICA_A = keccak256("tdx-replica-a");
    bytes32 private constant REPLICA_B = keccak256("tdx-replica-b");

    NeatXmrJobQueue private queue;

    function setUp() public {
        vm.warp(1_800_000_000);
        queue = new NeatXmrJobQueue(APP_ID);
        XmrMockRoflPrecompile mock = new XmrMockRoflPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.setEnclaveConfig(AUTH_HASH, PQ_COMMIT);
        require(queue.pqPubkeyCommitment() == PQ_COMMIT, "pq commitment mismatch");
        require(queue.verifyReadAuth(AUTH_TOKEN), "verifyReadAuth true");
        require(!queue.verifyReadAuth(keccak256("bad")), "verifyReadAuth false");
        require(queue.currentTimestamp() == 1_800_000_000, "currentTimestamp");
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);
    }

    function testPermissionlessSubmitAndUnauthorizedReadRejected() public {
        bytes32 j1 = keccak256("xmr-job-1");
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.submitJob(j1, hex"deadbeef");

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.submitJob(j1, hex"deadbeef");
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.pendingCount(keccak256("wrong-token"));

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.getPendingJobHeaders(keccak256("wrong-token"), 0, 10);

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.getJobPayload(keccak256("wrong-token"), j1);
    }

    function testPaginatedHeadersPayloadAndUnfundedExpiryTtl() public {
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j1 = keccak256("unfunded-1");
        bytes32 j2 = keccak256("funded-2");
        queue.submitJob(j1, hex"aabbcc");
        queue.submitJob(j2, hex"ddeeff");

        NeatXmrJobQueue.PendingXmrJobHeader[] memory hdrs = queue.getPendingJobHeaders(AUTH_TOKEN, 0, 10);
        require(hdrs.length == 2 && hdrs[0].jobId == j1 && hdrs[1].jobId == j2, "headers mismatch");
        require(keccak256(queue.getJobPayload(AUTH_TOKEN, j1)) == keccak256(hex"aabbcc"), "payload 1 mismatch");

        // Cannot expire j1 before 2h TTL
        vm.expectRevert(
            abi.encodeWithSelector(NeatXmrJobQueue.UnfundedTtlActive.selector, uint64(1_800_000_000 + 7200))
        );
        queue.expireUnfundedJob(j1);

        // Lease j2 so j2 CANNOT be expired even after 2h TTL
        vm.prank(WORKER_A);
        queue.claimLease(j2, 0, 600, REPLICA_A);

        vm.warp(1_800_000_000 + 7200);
        queue.expireUnfundedJob(j1);
        require(queue.pendingCount(AUTH_TOKEN) == 1, "j1 should be expired");

        // Aborted job without WAL can be pruned immediately with epoch == 0
        queue.pruneCompletedTranscript(j1, 0);

        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.JobAlreadyLeased.selector, uint64(1)));
        queue.expireUnfundedJob(j2);
    }

    function testLeaseHolderCasRenewLeaseNonDestructiveWalAndFencedBatchFinalize() public {
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j1 = keccak256("xmr-atomic-swap-1");
        queue.submitJob(j1, hex"11223344");

        // Worker A acquires lease epoch 1 bound to REPLICA_A
        vm.prank(WORKER_A);
        uint64 ep1 = queue.claimLease(j1, 0, 600, REPLICA_A);
        require(ep1 == 1, "expected epoch 1");

        {
            (, address holder, uint64 le, uint64 exp, , , ) = queue.getJobStatus(j1);
            require(holder == WORKER_A && le == 1 && exp == 1_800_000_600, "getJobStatus fields mismatch");
        }

        // Active lease CANNOT be hijacked via claimLease
        vm.prank(WORKER_B);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.LeaseActive.selector, uint64(1_800_000_600)));
        queue.claimLease(j1, ep1, 600, REPLICA_B);

        // Active lease CANNOT be hijacked via renewLease by a different replicaId!
        vm.prank(WORKER_B);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.NotLeaseReplica.selector, REPLICA_A, REPLICA_B));
        queue.renewLease(j1, ep1, 600, REPLICA_B);

        // Stale epoch renewLease rejected
        vm.prank(WORKER_A);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.StaleLeaseEpoch.selector, uint64(1), uint64(2)));
        queue.renewLease(j1, 2, 600, REPLICA_A);

        // Same REPLICA_A with rotated ephemeral msg.sender renews active lease -> keeps epoch 1
        vm.warp(1_800_000_300);
        vm.prank(WORKER_B);
        queue.renewLease(j1, ep1, 600, REPLICA_A);
        {
            (, , uint64 leAfter, uint64 expAfter, , , ) = queue.getJobStatus(j1);
            require(leAfter == 1 && expAfter == 1_800_000_900, "renewLease must keep epoch 1 and extend");
        }

        // REPLICA_A checkpoints seq 1 AND seq 2 (append-only!) without overwriting seq 1
        vm.prank(WORKER_A);
        uint64 seq1 = queue.checkpointTranscript(j1, ep1, keccak256("lock-tx-a-1"), hex"aabbccddeeff00112233445566778899", REPLICA_A);
        require(seq1 == 1, "expected seq 1");

        // REPLICA_B cannot overwrite REPLICA_A's checkpoint
        vm.prank(WORKER_B);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.NotLeaseReplica.selector, REPLICA_A, REPLICA_B));
        queue.checkpointTranscript(j1, ep1, keccak256("hijack"), hex"1111", REPLICA_B);

        // After lease expiry, renewLease REVERTS with LeaseExpired instead of silently bumping epoch!
        vm.warp(1_800_000_901);
        vm.prank(WORKER_A);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.LeaseExpired.selector, uint64(1_800_000_900)));
        queue.renewLease(j1, ep1, 600, REPLICA_A);

        // Worker B (REPLICA_B) takes over at epoch 2 with strict CAS expectedEpoch == 1
        vm.prank(WORKER_B);
        uint64 ep2 = queue.claimLease(j1, ep1, 600, REPLICA_B);
        require(ep2 == 2, "expected epoch 2");

        // Worker B checkpoints seq 2 WITHOUT destroying seq 1's transcript!
        vm.prank(WORKER_B);
        uint64 seq2 = queue.checkpointTranscript(j1, ep2, keccak256("lock-tx-a-2"), hex"778899aabbcc", REPLICA_B);
        require(seq2 == 2, "expected seq 2");

        {
            (, uint64 r1, , bytes memory c1) = queue.getRecoveryTranscript(j1, 1);
            (, uint64 r2, , bytes memory c2) = queue.getRecoveryTranscript(j1, 0);
            require(r1 == 1 && keccak256(c1) == keccak256(hex"aabbccddeeff00112233445566778899"), "seq 1 transcript destroyed!");
            require(r2 == 2 && keccak256(c2) == keccak256(hex"778899aabbcc"), "seq 2 transcript mismatch");
        }

        // Zombie finalize with stale epoch 1 reverts!
        bytes32[] memory ids = new bytes32[](1);
        uint64[] memory epochs = new uint64[](1);
        uint8[] memory sts = new uint8[](1);
        ids[0] = j1;
        epochs[0] = 1;
        sts[0] = 2;
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.StaleLeaseEpoch.selector, uint64(2), uint64(1)));
        queue.batchFinalize(ids, epochs, sts);

        // Fenced finalize with epoch 2 succeeds AND retains transcript for 48h grace!
        epochs[0] = 2;
        queue.batchFinalize(ids, epochs, sts);
        require(queue.pendingCount(AUTH_TOKEN) == 0, "expected 0 pending");

        // Out-of-bounds epoch prune reverts!
        vm.warp(1_800_000_901 + 172_800);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.InvalidTranscriptEpoch.selector, uint64(999), uint64(2)));
        queue.pruneCompletedTranscript(j1, 999);

        queue.pruneCompletedTranscript(j1, 2);
        (, , , bytes memory pruned) = queue.getRecoveryTranscript(j1, 2);
        require(pruned.length == 0, "expected pruned transcript after 48h");
    }
}
