// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function chainId(uint256 newChainId) external;
    function deal(address to, uint256 give) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256);
    function writeFile(string calldata path, string calldata data) external;
    function toString(address value) external pure returns (string memory);
    function toString(bytes32 value) external pure returns (string memory);
    function toString(bytes calldata value) external pure returns (string memory);
    function toString(uint256 value) external pure returns (string memory);
}

abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Verified Mainnet Addresses
    address internal constant RAILGUN_PROXY = 0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9;
    address internal constant MAYAN_FORWARDER = 0x337685fdaB40D39bd02028545a4FfA7D287cC3E2;
    address internal constant MAYAN_SWIFT_V2 = 0x40fFE85A28DC9993541449464d7529a922142960;

    // Arbitrum One (42161)
    address internal constant ARB_USDC = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831;
    address internal constant ARB_SOL_USD_FEED = 0x24ceA4b8ce57cdA5058b924B9B9987992450590c;
    address internal constant ARB_SEQUENCER_FEED = 0xFdB631F5EE196F0ed6FAa767959853A9F217697D;
    // Arbitrum native USDC FiatTokenV2_2 balances mapping is at slot 9
    uint256 internal constant ARB_USDC_BAL_SLOT = 9;

    // Ethereum Mainnet (1)
    address internal constant ETH_USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;
    address internal constant ETH_SOL_USD_FEED = 0x4ffC43a60e009B551865A93d232E33Fce9f01507;
    uint256 internal constant ETH_USDC_BAL_SLOT = 9;

    bytes32 internal constant TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    function assertEq(uint256 a, uint256 b, string memory msg_) internal pure {
        require(a == b, msg_);
    }

    function assertEq(address a, address b, string memory msg_) internal pure {
        require(a == b, msg_);
    }

    function assertEq(bytes32 a, bytes32 b, string memory msg_) internal pure {
        require(a == b, msg_);
    }

    function assertTrue(bool cond, string memory msg_) internal pure {
        require(cond, msg_);
    }

    /// @dev Sets FiatTokenV2_2 USDC balance directly on a live fork (verified slot 9 on both Eth & Arb).
    function dealUsdc(address usdc, address account, uint256 amount, uint256 balSlot) internal {
        bytes32 slot = keccak256(abi.encode(account, balSlot));
        vm.store(usdc, slot, bytes32(amount));
    }
}
