// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {NeatXmrJobQueue} from "../NeatXmrJobQueue.sol";
import {SapphireSubcall} from "../SapphireSubcall.sol";

interface XmrVm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function warp(uint256 newTimestamp) external;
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
    bytes32 private constant AUTH_TOKEN = keccak256("xmr-rofl-read-token-v31");
    bytes32 private constant AUTH_HASH = keccak256(abi.encodePacked(AUTH_TOKEN));

    NeatXmrJobQueue private queue;

    function setUp() public {
        vm.warp(1_800_000_000);
        queue = new NeatXmrJobQueue(APP_ID);
        XmrMockRoflPrecompile mock = new XmrMockRoflPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.setReadAuthHash(AUTH_HASH);
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, false);
    }

    function testUnauthorizedReadAndWriteRejected() public {
        bytes32 j1 = keccak256("xmr-job-1");
        queue.submitJob(j1, hex"deadbeef");

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.pendingCount(keccak256("wrong-token"));

        vm.expectRevert(NeatXmrJobQueue.UnauthorizedRead.selector);
        queue.getPendingJobs(keccak256("wrong-token"), 0, 10);

        // Unauthorized lease claim reverts
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.claimLease(j1, 0, 600);
    }

    function testMonotonicLeaseEpochFencingAndWalTranscriptCheckpoint() public {
        bytes32 j1 = keccak256("xmr-atomic-swap-1");
        queue.submitJob(j1, hex"11223344");
        require(queue.pendingCount(AUTH_TOKEN) == 1, "expected 1 pending");

        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);

        // Worker A acquires lease epoch 1 for 600s
        uint64 ep1 = queue.claimLease(j1, 0, 600);
        require(ep1 == 1, "expected epoch 1");

        // Worker B cannot steal active lease (expectedEpoch=0 while lease active)
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.LeaseActive.selector, uint64(1_800_000_600)));
        queue.claimLease(j1, 0, 600);

        // Worker A writes pre-Lock-Tx-A encrypted WAL transcript with epoch 1
        {
            bytes32 sh1 = keccak256("lock-tx-a-pre-broadcast-state");
            bytes memory txpt1 = hex"aabbccddeeff00112233445566778899";
            queue.checkpointTranscript(j1, ep1, sh1, txpt1);

            // User self-custodially reads back their encrypted WAL transcript via secret jobId
            (uint8 st, bytes32 gotHash, bytes memory gotCt) = queue.getRecoveryTranscript(j1);
            require(st == 1 && gotHash == sh1 && keccak256(gotCt) == keccak256(txpt1), "transcript mismatch");
        }

        // After lease expires (crash failover), Worker B takes over at epoch 2
        vm.warp(1_800_000_601);
        uint64 ep2 = queue.claimLease(j1, 0, 600);
        require(ep2 == 2, "expected epoch 2");

        // Stale zombie Worker A attempting to write with epoch 1 MUST revert with StaleLeaseEpoch!
        vm.expectRevert(abi.encodeWithSelector(NeatXmrJobQueue.StaleLeaseEpoch.selector, uint64(2), uint64(1)));
        queue.checkpointTranscript(j1, ep1, keccak256("stale"), hex"9999");

        // Worker B checkpoints epoch 2 and batch-finalizes cleanly
        bytes32 sh2 = keccak256("xmr-swept-to-user");
        queue.checkpointTranscript(j1, ep2, sh2, hex"778899");

        bytes32[] memory ids = new bytes32[](1);
        uint8[] memory sts = new uint8[](1);
        ids[0] = j1;
        sts[0] = 2;
        queue.batchFinalize(ids, sts);

        require(queue.pendingCount(AUTH_TOKEN) == 0, "expected 0 pending");
        (uint8 finalSt, uint64 finalEp, bytes32 finalHash) = queue.getJobStatus(j1);
        require(finalSt == 2 && finalEp == 2 && finalHash == sh2, "bad final status");

        // Clean COMPLETED clears transcript ciphertext
        (, , bytes memory afterCt) = queue.getRecoveryTranscript(j1);
        require(afterCt.length == 0, "completed transcript should be cleared");
    }

    function testAbortedJobPreservesRecoveryTranscript() public {
        XmrMockRoflPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j2 = keccak256("xmr-aborted-swap");
        queue.submitJob(j2, hex"5566");
        uint64 j2ep = queue.claimLease(j2, 0, 600);
        queue.checkpointTranscript(j2, j2ep, keccak256("refund-tx"), hex"cafebabe");

        bytes32[] memory ids = new bytes32[](1);
        uint8[] memory sts = new uint8[](1);
        ids[0] = j2;
        sts[0] = 3;
        queue.batchFinalize(ids, sts);

        (uint8 st2, , bytes memory ct2) = queue.getRecoveryTranscript(j2);
        require(st2 == 3 && keccak256(ct2) == keccak256(hex"cafebabe"), "aborted transcript must persist");
    }
}
