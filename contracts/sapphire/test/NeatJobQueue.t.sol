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

    NeatJobQueue private queue;

    event LogGas(string label, uint256 gasUsed);

    function setUp() public {
        queue = new NeatJobQueue(APP_ID);
        MockRoflSubcallPrecompile mock = new MockRoflSubcallPrecompile();
        vm.etch(PRECOMPILE, address(mock).code);
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);
    }

    function testSubmitAndGetPendingJobsPagination() public {
        bytes32 j1 = keccak256("job-1");
        bytes32 j2 = keccak256("job-2");
        bytes memory ct1 = hex"deadbeef01020304";
        bytes memory ct2 = hex"cafebabe05060708";

        queue.submitJob(j1, 1_800_000_000, ct1);
        queue.submitJob(j2, 1_800_003_600, ct2);

        require(queue.pendingCount() == 2, "expected 2 pending");
        (uint8 st1, uint64 nb1) = queue.getJobStatus(j1);
        require(st1 == queue.STATUS_PENDING() && nb1 == 1_800_000_000, "bad j1 status");

        NeatJobQueue.PendingJob[] memory page1 = queue.getPendingJobs(0, 1);
        require(page1.length == 1 && page1[0].jobId == j1, "bad page 1");
        require(keccak256(page1[0].encryptedPayload) == keccak256(ct1), "bad ct1");

        NeatJobQueue.PendingJob[] memory page2 = queue.getPendingJobs(1, 10);
        require(page2.length == 1 && page2[0].jobId == j2, "bad page 2");
        require(keccak256(page2[0].encryptedPayload) == keccak256(ct2), "bad ct2");
    }

    function testRejectDuplicateJobId() public {
        bytes32 j1 = keccak256("dup-job");
        queue.submitJob(j1, 1_800_000_000, hex"abcd");
        vm.expectRevert(abi.encodeWithSelector(NeatJobQueue.DuplicateJob.selector, j1));
        queue.submitJob(j1, 1_800_000_000, hex"abcd");
    }

    function testRejectEmptyAndOversizedPayload() public {
        bytes32 j0 = keccak256("empty");
        vm.expectRevert(NeatJobQueue.EmptyPayload.selector);
        queue.submitJob(j0, 1_800_000_000, "");

        bytes32 jBig = keccak256("too-big");
        bytes memory oversized = new bytes(16385);
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.PayloadTooLarge.selector, 16385, 16384)
        );
        queue.submitJob(jBig, 1_800_000_000, oversized);

        // Exact 16384-byte payload succeeds
        bytes memory exactMax = new bytes(16384);
        queue.submitJob(jBig, 1_800_000_000, exactMax);
        require(queue.pendingCount() == 1, "16384B should pass");
    }

    function testUnauthorizedOriginRevertsClaimAndComplete() public {
        bytes32 j1 = keccak256("auth-test");
        queue.submitJob(j1, 1_800_000_000, hex"1234");

        // Precompile denies non-ROFL origin (CBOR false = 0xf4)
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, false);
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.claimAndComplete(j1, 2);

        // Wrong ROFL_APP_ID also reverts with RoflUnauthorizedOrigin
        MockRoflSubcallPrecompile(PRECOMPILE).configure(
            bytes21(hex"ffffffffffffffffffffffffffffffffffffffffff"), true
        );
        vm.expectRevert(SapphireSubcall.RoflUnauthorizedOrigin.selector);
        queue.claimAndComplete(j1, 2);
    }

    function testAuthorizedRoflEnclaveCompletesAndAborts() public {
        bytes32 jClean = keccak256("clean");
        bytes32 jFlagged = keccak256("flagged");
        queue.submitJob(jClean, 1_800_000_000, hex"1111");
        queue.submitJob(jFlagged, 1_800_000_001, hex"2222");

        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);

        // Invalid status (1 = PENDING) rejected even for authorized ROFL
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.InvalidFinalStatus.selector, uint8(1))
        );
        queue.claimAndComplete(jClean, 1);

        // Complete clean job
        queue.claimAndComplete(jClean, 2);
        (uint8 stClean,) = queue.getJobStatus(jClean);
        require(stClean == 2, "expected COMPLETED");
        require(queue.pendingCount() == 1, "expected 1 pending left");

        // Double-complete rejected
        vm.expectRevert(
            abi.encodeWithSelector(NeatJobQueue.JobNotPending.selector, jClean, uint8(2))
        );
        queue.claimAndComplete(jClean, 2);

        // Abort flagged job strictly to ABORTED_TO_ORIGIN
        queue.claimAndComplete(jFlagged, 3);
        (uint8 stFlagged,) = queue.getJobStatus(jFlagged);
        require(stFlagged == 3, "expected ABORTED_TO_ORIGIN");
        require(queue.pendingCount() == 0, "expected 0 pending");
    }

    /// @notice Measures exact gas cost of `claimAndComplete` when deleting a realistic 3,200-byte
    ///         non-zero confidential ciphertext and executing `pendingIds` swap-and-pop.
    function testClaimAndCompleteGas3200BytePayloadSwapAndPop() public {
        bytes32 j1 = keccak256("realistic-3200b-job-1");
        bytes32 j2 = keccak256("realistic-3200b-job-2");
        bytes memory ct1 = new bytes(3200);
        bytes memory ct2 = new bytes(3200);
        for (uint256 i = 0; i < 3200; ++i) {
            ct1[i] = bytes1(uint8((i * 31 + 7) | 1));
            ct2[i] = bytes1(uint8((i * 17 + 13) | 1));
        }

        uint256 submitGasBefore = gasleft();
        queue.submitJob(j1, 1_800_003_600, ct1);
        uint256 submitGasUsed = submitGasBefore - gasleft();
        emit LogGas("submitJob_3200B", submitGasUsed);

        // Enqueue a second job so completing j1 exercises pendingIds swap-and-pop (idx 0 != lastIdx 1)
        queue.submitJob(j2, 1_800_007_200, ct2);
        require(queue.pendingCount() == 2, "expected 2 pending");

        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);

        uint256 claimGasBefore = gasleft();
        queue.claimAndComplete(j1, 2);
        uint256 claimGasUsed = claimGasBefore - gasleft();
        emit LogGas("claimAndComplete_3200B_swapAndPop", claimGasUsed);

        (uint8 st1,) = queue.getJobStatus(j1);
        require(st1 == 2, "expected COMPLETED");
        require(queue.pendingCount() == 1, "expected 1 pending after swap-and-pop");

        NeatJobQueue.PendingJob[] memory remaining = queue.getPendingJobs(0, 10);
        require(remaining.length == 1 && remaining[0].jobId == j2, "swap-and-pop left wrong job");
        require(claimGasUsed < 2_500_000, "claimAndComplete exceeded 2.5M gas budget");
    }

    /// @notice Measures exact gas cost of `submitJob` + `claimAndComplete` for a realistic 100-wallet
    ///         ~8,000-byte confidential ciphertext with swap-and-pop.
    function testClaimAndCompleteGas8000Byte100WalletPayload() public {
        bytes32 j1 = keccak256("100-wallet-8000b-job-1");
        bytes32 j2 = keccak256("100-wallet-8000b-job-2");
        bytes memory ct1 = new bytes(8000);
        bytes memory ct2 = new bytes(8000);
        for (uint256 i = 0; i < 8000; ++i) {
            ct1[i] = bytes1(uint8((i * 31 + 7) | 1));
            ct2[i] = bytes1(uint8((i * 17 + 13) | 1));
        }

        uint256 submitBefore = gasleft();
        queue.submitJob(j1, 1_800_003_600, ct1);
        uint256 submitUsed = submitBefore - gasleft();
        emit LogGas("submitJob_8000B_100wallets", submitUsed);

        queue.submitJob(j2, 1_800_007_200, ct2);
        MockRoflSubcallPrecompile(PRECOMPILE).configure(APP_ID, true);

        uint256 claimBefore = gasleft();
        queue.claimAndComplete(j1, 2);
        uint256 claimUsed = claimBefore - gasleft();
        emit LogGas("claimAndComplete_8000B_100wallets", claimUsed);

        (uint8 st1,) = queue.getJobStatus(j1);
        require(st1 == 2, "expected COMPLETED");
        require(submitUsed < 10_000_000, "submitJob 8KB exceeded 10M gas");
        require(claimUsed < 10_000_000, "claimAndComplete 8KB exceeded 10M gas");
    }
}
