// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

interface IUSDC is IERC20 {
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

interface IAggregatorV3 {
    function decimals() external view returns (uint8);
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}

/// @notice Verified live Railgun V2_PoseidonMerkle (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`) types & ABI.
interface IRailgunSmartWallet {
    enum TokenType {
        ERC20,
        ERC721,
        ERC1155
    }

    enum UnshieldType {
        NONE,
        NORMAL,
        REDIRECT
    }

    struct TokenData {
        TokenType tokenType;
        address tokenAddress;
        uint256 tokenSubID;
    }

    struct CommitmentPreimage {
        bytes32 npk;
        TokenData token;
        uint120 value;
    }

    struct ShieldCiphertext {
        bytes32[3] encryptedBundle;
        bytes32 shieldKey;
    }

    struct ShieldRequest {
        CommitmentPreimage preimage;
        ShieldCiphertext ciphertext;
    }

    struct G1Point {
        uint256 x;
        uint256 y;
    }

    struct G2Point {
        uint256[2] x;
        uint256[2] y;
    }

    struct SnarkProof {
        G1Point a;
        G2Point b;
        G1Point c;
    }

    struct CommitmentCiphertext {
        bytes32[4] ciphertext;
        bytes32 blindedSenderViewingKey;
        bytes32 blindedReceiverViewingKey;
        bytes annotationData;
        bytes memo;
    }

    struct BoundParams {
        uint16 treeNumber;
        uint72 minGasPrice;
        UnshieldType unshield;
        uint64 chainID;
        address adaptContract;
        bytes32 adaptParams;
        CommitmentCiphertext[] commitmentCiphertext;
    }

    struct Transaction {
        SnarkProof proof;
        bytes32 merkleRoot;
        bytes32[] nullifiers;
        bytes32[] commitments;
        BoundParams boundParams;
        CommitmentPreimage unshieldPreimage;
    }

    function shield(ShieldRequest[] calldata _shieldRequests) external payable;
    function transact(Transaction[] calldata _transactions) external;
    function verify(Transaction calldata _transaction) external view returns (bool);
    function shieldFee() external view returns (uint120);
    function unshieldFee() external view returns (uint120);
}

/// @notice Verified live MayanSwift V2 (`0x40fFE85A28DC9993541449464d7529a922142960` on Arbitrum One & Ethereum Mainnet).
interface IMayanSwiftV2 {
    struct OrderParams {
        uint8 payloadType;
        bytes32 trader;
        bytes32 destAddr;
        uint16 destChainId;
        bytes32 referrerAddr;
        bytes32 tokenOut;
        uint64 minAmountOut;
        uint64 gasDrop;
        uint64 cancelFee;
        uint64 refundFee;
        uint64 deadline;
        uint8 referrerBps;
        uint8 auctionMode;
        bytes32 random;
    }

    enum Status {
        CREATED,
        FULFILLED,
        UNLOCKED,
        CANCELED,
        REFUNDED
    }

    function createOrderWithToken(
        address tokenIn,
        uint256 amountIn,
        OrderParams memory params,
        bytes memory customPayload
    ) external returns (bytes32 orderHash);

    function orders(bytes32 orderHash)
        external
        view
        returns (Status status, uint64 amountIn, uint16 destChainId);
}

/// @notice Verified live MayanForwarder2 (`0x337685fdaB40D39bd02028545a4FfA7D287cC3E2` on Arbitrum One & Ethereum Mainnet).
///         Emits `ForwardedERC20(token, amount, mayanProtocol, protocolData)` which Mayan's off-chain
///         Explorer and SWIFT V2 solver network index to discover `OrderParams`.
interface IMayanForwarder {
    struct PermitParams {
        uint256 value;
        uint256 deadline;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    function forwardERC20(
        address tokenIn,
        uint256 amountIn,
        PermitParams calldata permitParams,
        address mayanProtocol,
        bytes calldata protocolData
    ) external payable;
}
