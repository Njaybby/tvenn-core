// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {HybridSignature} from "./HybridSignature.sol";
import {WebAuthn} from "./WebAuthn.sol";
import {MlDsa} from "./MlDsa.sol";

/// @dev ERC-4337 v0.7 packed user operation.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @title FaceCardAccount
/// @notice The Tvenn wallet. Tvenn was called FaceCard when this was deployed.
/// @notice ERC-4337 v0.7 smart account. A UserOp is valid only if BOTH the WebAuthn P-256 passkey
///         assertion and the ML-DSA-44 signature verify over the same `userOpHash` (AND).
/// @dev All keys are immutables, so validation reads no storage. The account is only callable by
///      the EntryPoint. Fails closed: any failed check, including a malformed signature
///      envelope, returns SIG_VALIDATION_FAILED.
///
///      ML-DSA key blob: the verifier cannot tell a forged blob from a genuine key, and deriving
///      a blob on chain from the 1,312-byte key is not feasible here. So the account commits to
///      the blob's code hash at construction (CREATE2 makes the account address commit to it too)
///      and re-checks the hash on every validation. The commitment must come from a client that
///      ran prepare.py on the real key. See README "ML-DSA key blob".
contract FaceCardAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    // P-256 curve: y^2 = x^3 - 3x + b (mod p).
    uint256 internal constant P256_P =
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant P256_B =
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;

    address public immutable ENTRY_POINT;
    address public immutable MLDSA_VERIFIER;
    uint256 public immutable QX;
    uint256 public immutable QY;
    bytes32 public immutable RP_ID_HASH;
    address public immutable PK_BLOB;
    bytes32 public immutable PK_BLOB_CODEHASH;

    error NotEntryPoint();
    error InvalidPasskey();
    error InvalidVerifier();
    error InvalidBlob();
    error CallFailed(bytes returnData);

    constructor(
        address entryPoint,
        address mldsaVerifier,
        uint256 qx,
        uint256 qy,
        bytes32 rpIdHash,
        address pkBlob,
        bytes32 pkBlobCodehash
    ) {
        if (entryPoint.code.length == 0) revert NotEntryPoint();
        if (!_onCurve(qx, qy)) revert InvalidPasskey();
        if (mldsaVerifier.code.length == 0) revert InvalidVerifier();
        // Blob: exact size, EIP-3541 prefix byte 0x00, and the committed code hash.
        if (pkBlob.code.length != MlDsa.PK_BLOB_CODE_LENGTH) revert InvalidBlob();
        if (pkBlobCodehash == bytes32(0) || pkBlob.codehash != pkBlobCodehash) {
            revert InvalidBlob();
        }
        if (_firstCodeByte(pkBlob) != 0) revert InvalidBlob();

        ENTRY_POINT = entryPoint;
        MLDSA_VERIFIER = mldsaVerifier;
        QX = qx;
        QY = qy;
        RP_ID_HASH = rpIdHash;
        PK_BLOB = pkBlob;
        PK_BLOB_CODEHASH = pkBlobCodehash;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        _;
    }

    receive() external payable {}

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyEntryPoint returns (uint256 validationData) {
        validationData = _validate(userOp.signature, userOpHash);
        if (missingAccountFunds != 0) {
            // The EntryPoint checks the deposit afterwards, so a failed transfer is not fatal here.
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            ok;
        }
    }

    function execute(address dest, uint256 value, bytes calldata data) external onlyEntryPoint {
        (bool ok, bytes memory ret) = dest.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }

    /// @dev Exposed only so `_validate` can catch decode reverts. Harmless to call.
    function parseSignature(bytes calldata signature)
        external
        pure
        returns (HybridSignature.Parsed memory)
    {
        return HybridSignature.decode(signature);
    }

    function _validate(bytes calldata signature, bytes32 digest) internal view returns (uint256) {
        // A malformed envelope is a failed signature, not a revert, so bundler gas estimation with
        // a dummy signature works. The self-call is `pure`, so it is a STATICCALL.
        HybridSignature.Parsed memory p;
        try this.parseSignature(signature) returns (HybridSignature.Parsed memory parsed) {
            p = parsed;
        } catch {
            return SIG_VALIDATION_FAILED;
        }

        // Cheapest checks first: the ML-DSA verify costs over a million gas.
        if (PK_BLOB.codehash != PK_BLOB_CODEHASH) return SIG_VALIDATION_FAILED;
        if (!WebAuthn.verify(
                digest, p.authenticatorData, p.clientDataJSON, RP_ID_HASH, p.r, p.s, QX, QY
            )) return SIG_VALIDATION_FAILED;
        if (!MlDsa.verify(MLDSA_VERIFIER, PK_BLOB, abi.encodePacked(digest), p.mldsaSignature)) {
            return SIG_VALIDATION_FAILED;
        }
        return 0;
    }

    function _onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P256_P || y >= P256_P) return false;
        uint256 lhs = mulmod(y, y, P256_P);
        uint256 x3 = mulmod(mulmod(x, x, P256_P), x, P256_P);
        uint256 rhs = addmod(addmod(x3, P256_P - mulmod(3, x, P256_P), P256_P), P256_B, P256_P);
        return lhs == rhs;
    }

    function _firstCodeByte(address a) internal view returns (uint8 b) {
        assembly {
            let m := mload(0x40)
            extcodecopy(a, m, 0, 1)
            b := byte(0, mload(m))
        }
    }
}
