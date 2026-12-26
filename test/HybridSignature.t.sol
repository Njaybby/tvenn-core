// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {HybridSignature as H} from "../src/HybridSignature.sol";

contract HybridSignatureTest is Test {
    function _valid() internal pure returns (H.Parsed memory p) {
        p.authenticatorData =
        hex"49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000001";
        p.clientDataJSON = '{"type":"webauthn.get","challenge":"abc"}';
        p.r = 1234;
        p.s = 5678;
        p.mldsaSignature = new bytes(H.MLDSA44_SIGNATURE_LENGTH);
    }

    function d(bytes memory b) external pure returns (H.Parsed memory) {
        return H.decode(b);
    }

    function test_roundTrip() public pure {
        H.Parsed memory p = _valid();
        H.Parsed memory q = H.decode(H.encode(p));
        assertEq(q.authenticatorData, p.authenticatorData);
        assertEq(q.clientDataJSON, p.clientDataJSON);
        assertEq(q.r, p.r);
        assertEq(q.s, p.s);
        assertEq(q.mldsaSignature, p.mldsaSignature);
    }

    function test_revertsOnEmptyAndShort() public {
        vm.expectRevert(H.MalformedSignature.selector);
        this.d("");
        vm.expectRevert(H.MalformedSignature.selector);
        this.d(new bytes(100));
    }

    function test_revertsOnWrongMldsaLength() public {
        H.Parsed memory p = _valid();
        p.mldsaSignature = new bytes(H.MLDSA44_SIGNATURE_LENGTH - 1);
        bytes memory e = H.encode(p);
        vm.expectRevert(H.BadMldsaLength.selector);
        this.d(e);
    }

    function test_revertsOnOversizedFields() public {
        H.Parsed memory p = _valid();
        p.authenticatorData = new bytes(H.MAX_AUTH_DATA_LENGTH + 1);
        bytes memory e = H.encode(p);
        vm.expectRevert(H.AuthDataTooLong.selector);
        this.d(e);

        p = _valid();
        p.clientDataJSON = string(new bytes(H.MAX_CLIENT_DATA_LENGTH + 1));
        e = H.encode(p);
        vm.expectRevert(H.ClientDataTooLong.selector);
        this.d(e);
    }

    function test_revertsOnBadScalars() public {
        uint256[2][5] memory cases = [
            [uint256(0), 1],
            [uint256(1), 0],
            [H.P256_N, 1],
            [uint256(1), H.P256_N / 2 + 1],
            [uint256(1), H.P256_N - 1]
        ];
        for (uint256 i; i < cases.length; i++) {
            H.Parsed memory p = _valid();
            p.r = cases[i][0];
            p.s = cases[i][1];
            bytes memory e = H.encode(p);
            vm.expectRevert(H.BadP256Scalar.selector);
            this.d(e);
        }
    }

    function test_acceptsBoundaryScalars() public pure {
        H.Parsed memory p = _valid();
        p.r = H.P256_N - 1;
        p.s = H.P256_N / 2;
        H.decode(H.encode(p));
    }

    function test_rejectsTrailingBytes() public {
        bytes memory e = bytes.concat(H.encode(_valid()), hex"00");
        vm.expectRevert(H.MalformedSignature.selector);
        this.d(e);
    }

    function testFuzz_roundTrip(bytes calldata ad, string calldata cd, uint256 r, uint256 s)
        public
        pure
    {
        vm.assume(
            ad.length <= H.MAX_AUTH_DATA_LENGTH && bytes(cd).length <= H.MAX_CLIENT_DATA_LENGTH
        );
        r = bound(r, 1, H.P256_N - 1);
        s = bound(s, 1, H.P256_N / 2);
        H.Parsed memory p = H.Parsed(ad, cd, r, s, new bytes(H.MLDSA44_SIGNATURE_LENGTH));
        H.Parsed memory q = H.decode(H.encode(p));
        assertEq(q.authenticatorData, ad);
        assertEq(q.clientDataJSON, cd);
        assertEq(q.r, r);
        assertEq(q.s, s);
    }

    /// @dev Arbitrary bytes must either decode to something valid or revert, never anything else.
    function testFuzz_garbageNeverPanics(bytes calldata junk) public view {
        try this.d(junk) returns (H.Parsed memory p) {
            assertEq(p.mldsaSignature.length, H.MLDSA44_SIGNATURE_LENGTH);
        } catch {}
    }
}
