// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IMLDSAVerifier} from "../vendor/evm-ml-dsa-verifier/src/IMLDSAVerifier.sol";

/// @title MlDsa
/// @notice Fail-closed wrapper over the vendored ML-DSA-44 verifier (FIPS 204, pure, empty
///         context). There is no precompile on QMS, so verification is a contract call.
/// @dev Returns true only if the verifier answered exactly `true`. Wrong signature length, a
///      missing verifier, a missing or wrong-size key blob, a revert, or malformed return data
///      all return false. The vendored verifier is unaudited research code.
///      The pk blob must be a genuine `prepare.py` output for the account's key. This library
///      only checks its size. Registration-time validation belongs to the factory.
library MlDsa {
    uint256 internal constant SIGNATURE_LENGTH = 2420;
    /// @dev 0x00 prefix byte plus 20,544 payload bytes (see vendored prepare.py).
    uint256 internal constant PK_BLOB_CODE_LENGTH = 20_545;

    function verify(address verifier, address pkBlob, bytes memory message, bytes memory signature)
        internal
        view
        returns (bool)
    {
        if (signature.length != SIGNATURE_LENGTH) return false;
        if (verifier.code.length == 0) return false;
        if (pkBlob.code.length != PK_BLOB_CODE_LENGTH) return false;

        (bool success, bytes memory ret) =
            verifier.staticcall(abi.encodeCall(IMLDSAVerifier.verify, (pkBlob, message, signature)));
        if (!success || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
