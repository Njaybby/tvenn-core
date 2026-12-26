// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HybridSignature
/// @notice Wire format for a FaceCard UserOperation signature. A valid signature carries BOTH a
///         WebAuthn (P-256 passkey) assertion and an ML-DSA-44 signature over the same digest.
///         This library only parses and bounds-checks the envelope. It does no cryptography.
library HybridSignature {
    /// @dev FIPS 204 ML-DSA-44 sizes in bytes.
    uint256 internal constant MLDSA44_SIGNATURE_LENGTH = 2420;
    uint256 internal constant MLDSA44_PUBLIC_KEY_LENGTH = 1312;

    /// @dev Upper bounds keep a hostile signature from inflating verification cost.
    uint256 internal constant MAX_AUTH_DATA_LENGTH = 256;
    uint256 internal constant MAX_CLIENT_DATA_LENGTH = 512;

    /// @dev P-256 group order, used to reject the high-s malleable form.
    uint256 internal constant P256_N =
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    struct Parsed {
        bytes authenticatorData;
        string clientDataJSON;
        uint256 r;
        uint256 s;
        bytes mldsaSignature;
    }

    error MalformedSignature();
    error AuthDataTooLong();
    error ClientDataTooLong();
    error BadMldsaLength();
    error BadP256Scalar();

    function encode(Parsed memory p) internal pure returns (bytes memory) {
        return abi.encode(p.authenticatorData, p.clientDataJSON, p.r, p.s, p.mldsaSignature);
    }

    /// @notice Decode and validate. Reverts with a specific error on any violation.
    /// @dev Rejects non-canonical ABI encodings by re-encoding and comparing, so one logical
    ///      signature has exactly one byte representation.
    function decode(bytes memory sig) internal pure returns (Parsed memory p) {
        // Minimum: five head words (three dynamic offsets plus r and s) in the head.
        if (sig.length < 5 * 32) revert MalformedSignature();

        (p.authenticatorData, p.clientDataJSON, p.r, p.s, p.mldsaSignature) =
            abi.decode(sig, (bytes, string, uint256, uint256, bytes));

        if (keccak256(encode(p)) != keccak256(sig)) revert MalformedSignature();

        if (p.authenticatorData.length > MAX_AUTH_DATA_LENGTH) revert AuthDataTooLong();
        if (bytes(p.clientDataJSON).length > MAX_CLIENT_DATA_LENGTH) revert ClientDataTooLong();
        if (p.mldsaSignature.length != MLDSA44_SIGNATURE_LENGTH) revert BadMldsaLength();
        // Low-s only: 0 < r < n and 0 < s <= n/2.
        if (p.r == 0 || p.r >= P256_N || p.s == 0 || p.s > P256_N / 2) revert BadP256Scalar();
    }
}
