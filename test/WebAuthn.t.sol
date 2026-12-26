// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {WebAuthn} from "../src/WebAuthn.sol";

contract WebAuthnHarness {
    function b64(bytes32 d) external pure returns (string memory) {
        return string(WebAuthn.base64Url32(d));
    }
}

contract WebAuthnTest is Test {
    // Assertion generated with node:crypto: flags UP|UV, s normalised to low.
    bytes32 constant CHALLENGE = 0xb16faf80eeb0ca4c27b9182c03112ce08a36a99c3070332eb9fe052e58ca43af;
    bytes32 constant RP = 0x75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c34;
    bytes constant AD =
        hex"75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c340500000001";
    bytes constant AD_NO_UV =
        hex"75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c340100000001";
    bytes constant AD_NO_UP =
        hex"75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c340400000001";
    string constant CDJ =
        '{"type":"webauthn.get","challenge":"sW-vgO6wykwnuRgsAxEs4Io2qZwwcDMuuf4FLljKQ68","origin":"https://facecard.test","crossOrigin":false}';
    uint256 constant R = 0x1bf7c882f3d52bc912ae6ac491ee8b2df1ab990f16a0d7e5a4b0bb7c8dd15247;
    uint256 constant S = 0x0c3ed3e333cda658eaa09877976c9292cad4ca7f766c12e8f37343f1d47bc506;
    uint256 constant QX = 0x685c6ae0bd42a21a830ec8704526ffff5896e02180e99c2dd38a942876e6414d;
    uint256 constant QY = 0xbf988fb03abe37dfd964c5d65804677ddf8f91accacbd484680d1667f568ac67;

    function _v(bytes32 c, bytes memory ad, string memory cd, bytes32 rp)
        internal
        view
        returns (bool)
    {
        return WebAuthn.verify(c, ad, cd, rp, R, S, QX, QY);
    }

    function test_valid() public view {
        assertTrue(_v(CHALLENGE, AD, CDJ, RP));
    }

    function test_base64Url() public {
        assertEq(
            new WebAuthnHarness().b64(CHALLENGE), "sW-vgO6wykwnuRgsAxEs4Io2qZwwcDMuuf4FLljKQ68"
        );
        assertEq(
            new WebAuthnHarness().b64(bytes32(type(uint256).max)),
            "__________________________________________8"
        );
        assertEq(
            new WebAuthnHarness().b64(bytes32(0)), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
    }

    function test_wrongChallenge() public view {
        assertFalse(_v(bytes32(uint256(CHALLENGE) ^ 1), AD, CDJ, RP));
    }

    function test_wrongRpId() public view {
        assertFalse(_v(CHALLENGE, AD, CDJ, bytes32(uint256(RP) ^ 1)));
    }

    function test_missingUserPresence() public view {
        assertFalse(_v(CHALLENGE, AD_NO_UP, CDJ, RP));
    }

    function test_missingUserVerification() public view {
        assertFalse(_v(CHALLENGE, AD_NO_UV, CDJ, RP));
    }

    function test_wrongType() public view {
        string memory bad = string(bytes.concat(bytes('{"type":"webauthn.create"'), _tail()));
        assertFalse(_v(CHALLENGE, AD, bad, RP));
    }

    function test_tamperedClientData() public view {
        assertFalse(_v(CHALLENGE, AD, string.concat(CDJ, " "), RP));
    }

    function test_shortAuthData() public view {
        assertFalse(_v(CHALLENGE, hex"00", CDJ, RP));
        assertFalse(_v(CHALLENGE, "", CDJ, RP));
    }

    function test_shortClientData() public view {
        assertFalse(_v(CHALLENGE, AD, "", RP));
        assertFalse(_v(CHALLENGE, AD, '{"type":"webauthn.get"', RP));
    }

    function _tail() internal pure returns (bytes memory) {
        return bytes(
            ',"challenge":"sW-vgO6wykwnuRgsAxEs4Io2qZwwcDMuuf4FLljKQ68","origin":"https://facecard.test","crossOrigin":false}'
        );
    }

    function testFuzz_garbageNeverVerifies(bytes calldata ad, string calldata cd) public view {
        // The fuzzer can rediscover the valid assertion from the constants; that is not garbage.
        vm.assume(keccak256(ad) != keccak256(AD) || keccak256(bytes(cd)) != keccak256(bytes(CDJ)));
        assertFalse(_v(CHALLENGE, ad, cd, RP));
    }
}
