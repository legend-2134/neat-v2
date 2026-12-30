// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {NeatJobQueue} from "../NeatJobQueue.sol";
import {SapphireSubcall} from "../SapphireSubcall.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 selector) external;
}

/// @dev Mock Sapphire subcall precompile that authorizes calls only when `allow` is true
///      and the CBOR body matches the expected `bytes21` ROFL App ID.
contract MockRoflSubcallPrecompile {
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
            // CBOR true = 0xf5
            return abi.encode(uint64(0), hex"f5");
        }
        // CBOR false = 0xf4 (matches Oasis Sapphire runtime returning status 0 + false)
        return abi.encode(uint64(0), hex"f4");
    }
}

contract NeatJobQueueTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant PRECOMPILE = 0x0100000000000000000000000000000000000103;
    bytes21 private constant APP_ID = bytes21(hex"000102030405060708090a0b0c0d0e0f1011121314");
    bytes32 private constant AUTH_TOKEN = keccak256("test-enclave-read-token-v251");
    bytes32 private constant AUTH_HASH = keccak256(abi.encodePacked(AUTH_TOKEN));

    NeatJobQueue private queue;

    event LogGas(string label, uint256 gasUsed);

    function setUp() public {
        queue = new NeatJobQueue(APP_ID);
        MockRoflSubcallPrecompile mock = new MockRoflSubcallPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);

        // Unauthorized init MUST revert
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);
        require(!queue.isReadAuthInitialized(), "must start uninitialized");

        // Attested ROFL registers write-once read auth hash
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.setReadAuthHash(AUTH_HASH);
        require(queue.isReadAuthInitialized(), "must be initialized");
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);
    }

    function testReadAuthEnforcementAndWriteOnce() public {
        // Re-initializing reverts even for authorized ROFL
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        vm.expectRevert(NeatJobQueue.AlreadyInitialized.selector);
        queue.setReadAuthHash(keccak256("other"));
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);

        // Wrong token reverts on pendingCount & getPendingJobs
        bytes32 wrongToken = keccak256("attacker-token");
        vm.expectRevert(NeatJobQueue.UnauthorizedRead.selector);
        queue.pendingCount(wrongToken);

        vm.expectRevert(NeatJobQueue.UnauthorizedRead.selector);
        queue.getPendingJobs(wrongToken, 0, 10);
    }

    function testSubmitAndGetPendingJobsPaginationZeroNotBefore() public {
        bytes32 j1 = keccak256("job-1");
        bytes32 j2 = keccak256("job-2");
        bytes memory ct1 = hex"deadbeef01020304";
        bytes memory ct2 = hex"cafebabe05060708";

        // Permissionless submitJob MUST revert (blocks queue flooding & jobId squatting — M-1)
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.submitJob(j1, 0, ct1);

        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        queue.submitJob(j1, 1_800_000_000, ct1);
        queue.submitJob(j2, 1_800_003_600, ct2);
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);

        require(queue.pendingCount(AUTH_TOKEN) == 2, "expected 2 pending");
        (uint8 st1, uint64 nb1) = queue.getJobStatus(j1);
        // Zero-leak invariant: notBefore MUST ALWAYS be 0 even if caller passed a non-zero timestamp
        require(st1 == queue.STATUS_PENDING() && nb1 == 0, "bad j1 status or leaked notBefore");

        NeatJobQueue.PendingJob[] memory page1 = queue.getPendingJobs(AUTH_TOKEN, 0, 1);
        require(page1.length == 1 && page1[0].jobId == j1 && page1[0].notBefore == 0, "bad page 1");
        require(keccak256(page1[0].encryptedPayload) == keccak256(ct1), "bad ct1");

        NeatJobQueue.PendingJob[] memory page2 = queue.getPendingJobs(AUTH_TOKEN, 1, 10);
        require(page2.length == 1 && page2[0].jobId == j2 && page2[0].notBefore == 0, "bad page 2");
        require(keccak256(page2[0].encryptedPayload) == keccak256(ct2), "bad ct2");
    }

    function testRejectDuplicateJobId() public {
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j1 = keccak256("dup-job");
        queue.submitJob(j1, 0, hex"abcd");
        vm.expectRevert(abi.encodeWithSelector(NeatJobQueue.DuplicateJob.selector, j1));
        queue.submitJob(j1, 0, hex"abcd");
    }

    function testRejectEmptyAndOversizedPayload() public {
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j0 = keccak256("empty");
        vm.expectRevert(NeatJobQueue.EmptyPayload.selector);
        queue.submitJob(j0, 0, "");

        bytes32 jBig = keccak256("too-big");
        bytes memory oversized = new bytes(16385);
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.PayloadTooLarge.selector, 16385, 16384)
        );
        queue.submitJob(jBig, 0, oversized);

        // Exact 16384-byte payload succeeds
        bytes memory exactMax = new bytes(16384);
        queue.submitJob(jBig, 0, exactMax);
        require(queue.pendingCount(AUTH_TOKEN) == 1, "16384B should pass");
    }

    function testUnauthorizedOriginRevertsClaimAndBatch() public {
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 j1 = keccak256("auth-test");
        queue.submitJob(j1, 0, hex"1234");

        // Precompile denies non-ROFL origin (CBOR false = 0xf4)
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.claimAndComplete(j1, 2);

        bytes32[] memory ids = new bytes32[](1);
        uint8[] memory sts = new uint8[](1);
        ids[0] = j1;
        sts[0] = 2;
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.batchClaimAndComplete(ids, sts);

        // Wrong ROFL_APP_ID also reverts with RoflUnauthorizedOrigin
        MockRoflSubcallPrecompile(PRECOMPILE).configure(
            bytes21(hex"ffffffffffffffffffffffffffffffffffffffffff"), true
        );
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.claimAndComplete(j1, 2);
    }

    function testAuthorizedRoflEnclaveCompletesAbortsAndBatches() public {
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32 jClean = keccak256("clean");
        bytes32 jFlagged = keccak256("flagged");
        bytes32 jBatch1 = keccak256("batch-1");
        bytes32 jBatch2 = keccak256("batch-2");
        queue.submitJob(jClean, 0, hex"1111");
        queue.submitJob(jFlagged, 0, hex"2222");
        queue.submitJob(jBatch1, 0, hex"3333");
        queue.submitJob(jBatch2, 0, hex"4444");

        // Invalid status (1 = PENDING) rejected even for authorized ROFL
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.InvalidFinalStatus.selector, uint8(1))
        );
        queue.claimAndComplete(jClean, 1);

        // Complete clean job
        queue.claimAndComplete(jClean, 2);
        (uint8 stClean, uint64 nbClean) = queue.getJobStatus(jClean);
        require(stClean == 2 && nbClean == 0, "expected COMPLETED");
        require(queue.pendingCount(AUTH_TOKEN) == 3, "expected 3 pending left");

        // Double-complete rejected on single claimAndComplete
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.JobNotPending.selector, jClean, uint8(2))
        );
        queue.claimAndComplete(jClean, 2);

        // Batch finalize includes already-completed jClean (idempotently skipped!), jFlagged (3), jBatch1 (2), jBatch2 (2)
        bytes32[] memory ids = new bytes32[](4);
        uint8[] memory sts = new uint8[](4);
        ids[0] = jClean;
        sts[0] = 2;
        ids[1] = jFlagged;
        sts[1] = 3;
        ids[2] = jBatch1;
        sts[2] = 2;
        ids[3] = jBatch2;
        sts[3] = 2;
        queue.batchClaimAndComplete(ids, sts);

        (uint8 stFlagged,) = queue.getJobStatus(jFlagged);
        (uint8 stB1,) = queue.getJobStatus(jBatch1);
        (uint8 stB2,) = queue.getJobStatus(jBatch2);
        require(stFlagged == 3 && stB1 == 2 && stB2 == 2, "batch statuses wrong");
        require(queue.pendingCount(AUTH_TOKEN) == 0, "expected 0 pending");
    }

    /// @notice Measures gas cost of batch-finalizing 8 realistic 4,568-byte confidential payloads.
    function testBatchClaimAndCompleteGas8x4568BytePayloads() public {
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);
        bytes32[] memory ids = new bytes32[](8);
        uint8[] memory sts = new uint8[](8);
        bytes memory ct = new bytes(4568);
        for (uint256 b = 0; b < 4568; ++b) {
            ct[b] = bytes1(uint8((b * 31 + 7) | 1));
        }
        for (uint256 i = 0; i < 8; ++i) {
            ids[i] = keccak256(abi.encode("batch-4568b", i));
            sts[i] = 2;
            queue.submitJob(ids[i], 0, ct);
        }
        require(queue.pendingCount(AUTH_TOKEN) == 8, "expected 8 pending");
        uint256 gasBefore = gasleft();
        queue.batchClaimAndComplete(ids, sts);
        uint256 gasUsed = gasBefore - gasleft();
        emit LogGas("batchClaimAndComplete_8x4568B", gasUsed);

        require(queue.pendingCount(AUTH_TOKEN) == 0, "expected 0 pending after batch");
        require(gasUsed < 10_000_000, "batch 8x4568B exceeded 10M gas budget");
    }
}
