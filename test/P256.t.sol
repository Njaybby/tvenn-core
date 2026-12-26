// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {P256} from "../src/P256.sol";

contract P256Test is Test {
    // Vector generated with node:crypto (ECDSA P-256, s normalised to low).
    bytes32 constant H = 0x2cce0470642d4cc2a49798fef29343464780fd2b996a1a69523359d6f8a1a1e7;
    uint256 constant R = 0x70912255f508b75497fa788bc06547d4b3cf79b46084637f96bc8522bed562c5;
    uint256 constant S = 0x7fe71ea10894fb2557bf836c447a025157adce7de30003f8f7dd6e3c9344c34f;
    uint256 constant QX = 0x7ab06439d6eb9322aeba0e916b1c0019a78b586cfead3997ecb421ab8deff9de;
    uint256 constant QY = 0x973df30547beaf206e8c0e20f903780bfd9380a07b6d8fe074b70bf99b406179;

    function test_validSignature() public view {
        assertTrue(P256.verify(H, R, S, QX, QY));
    }

    function test_wrongHash() public view {
        assertFalse(P256.verify(bytes32(uint256(H) ^ 1), R, S, QX, QY));
    }

    function test_wrongKey() public view {
        assertFalse(P256.verify(H, R, S, QX, QY ^ 1));
    }

    function test_tamperedSignature() public view {
        assertFalse(P256.verify(H, R ^ 1, S, QX, QY));
        assertFalse(P256.verify(H, R, S ^ 1, QX, QY));
    }

    function test_zeroInputsFailClosed() public view {
        assertFalse(P256.verify(0, 0, 0, 0, 0));
    }

    function testFuzz_randomNeverVerifies(bytes32 h, uint256 r, uint256 s) public view {
        assertFalse(P256.verify(h, r, s, QX, QY));
    }
}
