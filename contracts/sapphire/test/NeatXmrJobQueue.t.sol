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
    bytes32 private constant AUTH_TOKEN = keccak256("xmr-rofl-read-token-v32");
    bytes32 private constant AUTH_HASH = keccak256(abi.encodePacked(AUTH_TOKEN));
    bytes32 private constant PQ_COMMIT = keccak256("x25519_pub||mlkem768_pub");
    address private constant WORKER_A = address(0xA11CE);
    address private constant WORKER_B = address(0xB0B);

    NeatXmrJobQueue private queue;

    function setUp() public {
        vm.warp(1_800_000_000);
        queue = new NeatXmrJobQueue(APP_ID);
        XmrMockRoflPrecompile mock = new XmrMockRoflPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.setEnclaveConfig(AUTH_HASH, PQ_COMMIT);
        require(queue.pqPubkeyCommitment() == PQ_COMMIT, "pq commitment mismatch");
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);
    }

    function testPermissionlessSubmitAndUnauthorizedReadRejected() public {
        bytes32 j1 = keccak256("xmr-job-1");
        // Non-ROFL caller cannot flood submitJob
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.submitJob(j1, hex"deadbeef");

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.submitJob(j1, hex"deadbeef");
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.pendingCount(keccak256("wrong-token"));

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.getPendingJobs(keccak256("wrong-token"), 0, 10);
    }

    function testLeaseHolderCasNonDestructiveWalAndFencedBatchFinalize() public {
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j1 = keccak256("xmr-atomic-swap-1");
        queue.submitJob(j1, hex"11223344");

        // Worker A acquires lease epoch 1
        vm.prank(WORKER_A);
        uint64 ep1 = queue.claimLease(j1, 0, 600);
        require(ep1 == 1, "expected epoch 1");

        // Worker B CANNOT hijack active lease even knowing ep1!
        vm.prank(WORKER_B);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.LeaseActive.selector, uint64(1_800_000_600)));
        queue.claimLease(j1, ep1, 600);

        // Worker A renews its own active lease -> keeps epoch 1 (no stale checkpoint race!)
        vm.prank(WORKER_A);
        uint64 epRenew = queue.claimLease(j1, ep1, 600);
        require(epRenew == 1, "own renewal must keep epoch 1");

        // Worker A checkpoints epoch 1 WAL transcript
        bytes32 sh1 = keccak256("lock-tx-a-1");
        bytes memory txpt1 = hex"aabbccddeeff00112233445566778899";
        vm.prank(WORKER_A);
        queue.checkpointTranscript(j1, ep1, sh1, txpt1);

        // After lease expiry, Worker B takes over at epoch 2 with strict CAS expectedEpoch == 1
        vm.warp(1_800_000_601);
        vm.prank(WORKER_B);
        uint64 ep2 = queue.claimLease(j1, ep1, 600);
        require(ep2 == 2, "expected epoch 2");

        // Stale Worker A cannot checkpoint with epoch 1 or finalize with epoch 1
        vm.prank(WORKER_A);
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.StaleLeaseEpoch.selector, uint64(2), uint64(1)));
        queue.checkpointTranscript(j1, ep1, keccak256("stale"), hex"9999");

        // Worker B checkpoints epoch 2 WITHOUT destroying epoch 1's transcript!
        bytes32 sh2 = keccak256("lock-tx-a-2");
        bytes memory txpt2 = hex"778899aabbcc";
        vm.prank(WORKER_B);
        queue.checkpointTranscript(j1, ep2, sh2, txpt2);

        // BOTH epoch 1 and epoch 2 recovery transcripts remain readable!
        {
            (, uint64 r1, , bytes memory c1) = queue.getRecoveryTranscript(j1, 1);
            (, uint64 r2, , bytes memory c2) = queue.getRecoveryTranscript(j1, 0);
            require(r1 == 1 && keccak256(c1) == keccak256(txpt1), "epoch 1 transcript destroyed!");
            require(r2 == 2 && keccak256(c2) == keccak256(txpt2), "epoch 2 transcript mismatch");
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

        // Early prune before 48h reverts; after 48h succeeds
        vm.expectRevert(
            abi.encodeWithSelector(NeatXmrJobQueue.RetentionWindowActive.selector, uint64(1_800_000_601 + 172_800))
        );
        queue.pruneCompletedTranscript(j1, 2);

        vm.warp(1_800_000_601 + 172_800);
        queue.pruneCompletedTranscript(j1, 2);
        (, , , bytes memory pruned) = queue.getRecoveryTranscript(j1, 2);
        require(pruned.length == 0, "expected pruned transcript after 48h");
    }
}
