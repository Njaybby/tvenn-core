// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {FaceCardAccount} from "./FaceCardAccount.sol";
import {MlDsa} from "./MlDsa.sol";

/// @title FaceCardFactory
/// @notice Creates Tvenn wallets. Tvenn was called FaceCard when this was deployed.
/// @notice Publishes ML-DSA key blobs (permissionless) and deploys FaceCardAccounts (CREATE2).
/// @dev Two steps, so a UserOp's initCode does only the sender's own CREATE2 (ERC-7562 OP-031):
///      1. `publishBlob(blob)` in an ordinary earlier transaction (about 4.1M gas, once per key).
///      2. `createAccount(...)`, which requires the blob to already exist with the committed
///         code hash, and deploys only the account.
///      The account address commits to (passkey, rpIdHash, blob address, blob code hash, salt), so a
///      blob other than the one the owner's client prepared yields a different address. The client
///      must derive the blob from the real ML-DSA key with prepare.py: nothing on chain can check.
contract FaceCardFactory {
    address public immutable ENTRY_POINT;
    address public immutable MLDSA_VERIFIER;

    error BadBlob();
    error BlobNotPublished();

    event BlobPublished(address indexed blob, bytes32 indexed codeHash);

    constructor(address entryPoint, address mldsaVerifier) {
        ENTRY_POINT = entryPoint;
        MLDSA_VERIFIER = mldsaVerifier;
    }

    /// @notice Deploy a key blob as data code. Anyone may call. Idempotent.
    /// @param blob Output of prepare.py: 20,545 bytes starting with 0x00.
    function publishBlob(bytes calldata blob)
        external
        returns (address blobAddr, bytes32 codeHash)
    {
        if (blob.length != MlDsa.PK_BLOB_CODE_LENGTH || blob[0] != 0x00) revert BadBlob();
        codeHash = keccak256(blob);
        bytes memory init = _blobInitCode(blob);
        blobAddr = _create2Address(codeHash, keccak256(init));
        if (blobAddr.code.length == 0) {
            address deployed;
            assembly {
                deployed := create2(0, add(init, 0x20), mload(init), codeHash)
            }
            if (deployed != blobAddr) revert BadBlob();
            emit BlobPublished(blobAddr, codeHash);
        }
    }

    /// @notice Address `publishBlob(blob)` deploys to. Call off chain.
    function blobAddress(bytes calldata blob) external view returns (address) {
        return _create2Address(keccak256(blob), keccak256(_blobInitCode(blob)));
    }

    /// @notice Deploy the account. The blob must already be published with `blobHash` as code hash.
    function createAccount(
        uint256 qx,
        uint256 qy,
        bytes32 rpIdHash,
        address blobAddr,
        bytes32 blobHash,
        bytes32 salt
    ) external returns (FaceCardAccount account) {
        if (blobAddr.codehash != blobHash || blobAddr.code.length != MlDsa.PK_BLOB_CODE_LENGTH) {
            revert BlobNotPublished();
        }
        address predicted = getAddress(qx, qy, rpIdHash, blobAddr, blobHash, salt);
        if (predicted.code.length != 0) return FaceCardAccount(payable(predicted));
        account = new FaceCardAccount{salt: salt}(
            ENTRY_POINT, MLDSA_VERIFIER, qx, qy, rpIdHash, blobAddr, blobHash
        );
    }

    function getAddress(
        uint256 qx,
        uint256 qy,
        bytes32 rpIdHash,
        address blobAddr,
        bytes32 blobHash,
        bytes32 salt
    ) public view returns (address) {
        bytes memory init = abi.encodePacked(
            type(FaceCardAccount).creationCode,
            abi.encode(ENTRY_POINT, MLDSA_VERIFIER, qx, qy, rpIdHash, blobAddr, blobHash)
        );
        return _create2Address(salt, keccak256(init));
    }

    function _create2Address(bytes32 salt, bytes32 initHash) internal view returns (address) {
        return address(
            uint160(
                uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))
            )
        );
    }

    /// @dev PUSH3 len, DUP1, PUSH1 13, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then the runtime.
    function _blobInitCode(bytes memory blob) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"62", bytes3(uint24(blob.length)), hex"80600d6000396000f3", blob);
    }
}
