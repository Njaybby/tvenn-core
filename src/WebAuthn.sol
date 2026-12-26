// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {P256} from "./P256.sol";

/// @title WebAuthn
/// @notice Verifies a WebAuthn "get" assertion signed by a P-256 passkey over a 32 byte challenge.
/// @dev Checks, in order: authenticator data shape, rpIdHash, user presence and verification flags,
///      clientDataJSON prefix (type and challenge), then the P-256 signature over
///      sha256(authenticatorData || sha256(clientDataJSON)).
///      The prefix match assumes `type` then `challenge` are the first two members, which is how
///      browsers serialise clientDataJSON. An assertion in another order is rejected (fail closed).
///      Origin and crossOrigin are not checked on chain: rpIdHash binds the relying party.
library WebAuthn {
    uint8 internal constant FLAG_UP = 0x01;
    uint8 internal constant FLAG_UV = 0x04;
    /// @dev rpIdHash (32) + flags (1) + signCount (4).
    uint256 internal constant MIN_AUTH_DATA_LENGTH = 37;

    bytes internal constant CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';
    bytes internal constant B64URL =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// @param rpIdHash sha256 of the relying party id the account was registered with.
    function verify(
        bytes32 challenge,
        bytes memory authenticatorData,
        string memory clientDataJSON,
        bytes32 rpIdHash,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) internal view returns (bool) {
        if (authenticatorData.length < MIN_AUTH_DATA_LENGTH) return false;

        bytes32 gotRp;
        assembly {
            gotRp := mload(add(authenticatorData, 32))
        }
        if (gotRp != rpIdHash) return false;

        uint8 flags = uint8(authenticatorData[32]);
        if (flags & FLAG_UP == 0 || flags & FLAG_UV == 0) return false;

        // Expected: PREFIX + base64url(challenge) (43 chars) + '"' then anything.
        bytes memory cd = bytes(clientDataJSON);
        bytes memory expected = bytes.concat(CLIENT_DATA_PREFIX, base64Url32(challenge), '"');
        if (cd.length < expected.length) return false;
        for (uint256 i; i < expected.length; ++i) {
            if (cd[i] != expected[i]) return false;
        }

        bytes32 h = sha256(bytes.concat(authenticatorData, sha256(cd)));
        return P256.verify(h, r, s, qx, qy);
    }

    /// @dev Unpadded base64url of exactly 32 bytes: 43 characters.
    function base64Url32(bytes32 data) internal pure returns (bytes memory out) {
        out = new bytes(43);
        bytes memory t = B64URL;
        uint256 o;
        for (uint256 i; i < 30; i += 3) {
            uint256 n = (uint256(uint8(data[i])) << 16) | (uint256(uint8(data[i + 1])) << 8)
                | uint256(uint8(data[i + 2]));
            out[o++] = t[(n >> 18) & 63];
            out[o++] = t[(n >> 12) & 63];
            out[o++] = t[(n >> 6) & 63];
            out[o++] = t[n & 63];
        }
        // Last two bytes -> 3 chars.
        uint256 m = (uint256(uint8(data[30])) << 16) | (uint256(uint8(data[31])) << 8);
        out[o++] = t[(m >> 18) & 63];
        out[o++] = t[(m >> 12) & 63];
        out[o] = t[(m >> 6) & 63];
    }
}
