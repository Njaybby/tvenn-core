// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {FaceCardAccount, PackedUserOperation} from "../src/FaceCardAccount.sol";
import {FaceCardFactory} from "../src/FaceCardFactory.sol";
import {HybridSignature} from "../src/HybridSignature.sol";
import {MLDSA44Verifier} from "../vendor/evm-ml-dsa-verifier/src/MLDSA44Verifier.sol";

contract Target {
    uint256 public last;

    function set(uint256 v) external payable {
        last = v;
    }

    function boom() external pure {
        revert("boom");
    }
}

contract FaceCardAccountTest is Test {
    address constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address constant HELPER = address(0xF1600);
    bytes32 constant HELPER_HASH =
        0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

    // WebAuthn passkey assertion over DIGEST (same vector as WebAuthn.t.sol).
    bytes32 constant DIGEST = 0xb16faf80eeb0ca4c27b9182c03112ce08a36a99c3070332eb9fe052e58ca43af;
    bytes32 constant RP = 0x75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c34;
    bytes constant AD =
        hex"75f143e1b8893329a456270825ad512f4dcd7ab98d7df9225f14bdd040185c340500000001";
    string constant CDJ =
        '{"type":"webauthn.get","challenge":"sW-vgO6wykwnuRgsAxEs4Io2qZwwcDMuuf4FLljKQ68","origin":"https://facecard.test","crossOrigin":false}';
    uint256 constant R = 0x1bf7c882f3d52bc912ae6ac491ee8b2df1ab990f16a0d7e5a4b0bb7c8dd15247;
    uint256 constant S = 0x0c3ed3e333cda658eaa09877976c9292cad4ca7f766c12e8f37343f1d47bc506;
    uint256 constant QX = 0x685c6ae0bd42a21a830ec8704526ffff5896e02180e99c2dd38a942876e6414d;
    uint256 constant QY = 0xbf988fb03abe37dfd964c5d65804677ddf8f91accacbd484680d1667f568ac67;

    address verifier;
    bytes blob; // ML-DSA key blob for the account's key
    bytes mldsaSig; // ML-DSA-44 signature over DIGEST
    bytes otherBlob; // blob of an unrelated ML-DSA key (ACVP vector)
    address blobAddr = address(0xB10B);
    FaceCardAccount acct;

    function setUp() public {
        vm.etch(EP, hex"00");
        vm.etch(
            HELPER, vm.parseBytes(vm.readFile("vendor/evm-ml-dsa-verifier/helpers/f1600_170.hex"))
        );
        assertEq(HELPER.codehash, HELPER_HASH);
        verifier = address(new MLDSA44Verifier(HELPER));

        string memory j = vm.readFile("test/fixtures/account_mldsa44.json");
        assertEq(vm.parseJsonBytes32(j, ".digest"), DIGEST);
        blob = vm.parseJsonBytes(j, ".blob");
        mldsaSig = vm.parseJsonBytes(j, ".signature");
        otherBlob =
            vm.parseJsonBytes(vm.readFile("test/fixtures/acvp_mldsa44.json"), ".cases[0].blob");

        vm.etch(blobAddr, blob);
        acct = _newAccount(blobAddr, keccak256(blob));
        vm.deal(address(acct), 10 ether);
    }

    function _newAccount(address b, bytes32 h) internal returns (FaceCardAccount) {
        return new FaceCardAccount(EP, verifier, QX, QY, RP, b, h);
    }

    function _sig(uint256 r, bytes memory mld) internal pure returns (bytes memory) {
        return HybridSignature.encode(
            HybridSignature.Parsed({
                authenticatorData: AD, clientDataJSON: CDJ, r: r, s: S, mldsaSignature: mld
            })
        );
    }

    function _op(bytes memory sig) internal view returns (PackedUserOperation memory op) {
        op.sender = address(acct);
        op.signature = sig;
    }

    function _validate(bytes memory sig) internal returns (uint256) {
        vm.prank(EP);
        return acct.validateUserOp(_op(sig), DIGEST, 0);
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] = bytes1(uint8(c[i]) ^ 1);
    }

    // ---------------------------------------------------------------- AND semantics

    function test_bothValidAccepts() public {
        assertEq(_validate(_sig(R, mldsaSig)), 0);
    }

    function test_gas_mldsa32ByteDigest() public {
        vm.prank(EP);
        uint256 g = gasleft();
        acct.validateUserOp(_op(_sig(R, mldsaSig)), DIGEST, 0);
        emit log_named_uint("validateUserOp gas (warm-ish, 32-byte digest)", g - gasleft());
    }

    function test_passkeyBadMldsaGoodRejects() public {
        // Invalid P-256 signature (r changed), valid ML-DSA.
        assertEq(_validate(_sig(R ^ 1, mldsaSig)), 1);
    }

    function test_passkeyGoodMldsaBadRejects() public {
        // Valid passkey assertion, ML-DSA signature with one bit flipped.
        assertEq(_validate(_sig(R, _flip(mldsaSig, 0))), 1);
        assertEq(_validate(_sig(R, _flip(mldsaSig, 700))), 1);
        assertEq(_validate(_sig(R, _flip(mldsaSig, 2410))), 1);
    }

    function test_bothBadRejects() public {
        assertEq(_validate(_sig(R ^ 1, _flip(mldsaSig, 0))), 1);
    }

    function test_mldsaSignatureForOtherDigestRejects() public {
        // Passkey valid for DIGEST; ML-DSA signature is for DIGEST, but validate a different
        // digest with the same envelope: passkey challenge no longer matches, so it fails.
        vm.prank(EP);
        assertEq(acct.validateUserOp(_op(_sig(R, mldsaSig)), bytes32(uint256(DIGEST) ^ 1), 0), 1);
    }

    function test_wrongMldsaKeyBlobRejects() public {
        // Account committed to an unrelated key's blob: the genuine passkey plus a signature from
        // the other ML-DSA key must not pass, and neither does the original signature.
        vm.etch(address(0xB10C), otherBlob);
        FaceCardAccount a2 = _newAccount(address(0xB10C), keccak256(otherBlob));
        PackedUserOperation memory op = _op(_sig(R, mldsaSig));
        vm.prank(EP);
        assertEq(a2.validateUserOp(op, DIGEST, 0), 1);
    }

    function test_blobCodeChangedAfterSetupRejects() public {
        vm.etch(blobAddr, otherBlob);
        assertEq(_validate(_sig(R, mldsaSig)), 1);
    }

    function test_malformedEnvelopeFailsValidationWithoutReverting() public {
        assertEq(_validate(hex"1234"), 1);
        assertEq(_validate(""), 1);
        // Wrong ML-DSA length is rejected by the codec.
        assertEq(_validate(_sig(R, new bytes(2419))), 1);
    }

    function test_onlyEntryPoint() public {
        PackedUserOperation memory op = _op(_sig(R, mldsaSig));
        vm.expectRevert(FaceCardAccount.NotEntryPoint.selector);
        acct.validateUserOp(op, DIGEST, 0);
        vm.expectRevert(FaceCardAccount.NotEntryPoint.selector);
        acct.execute(address(this), 0, "");
    }

    function test_paysMissingFunds() public {
        PackedUserOperation memory op = _op(_sig(R, mldsaSig));
        vm.prank(EP);
        acct.validateUserOp(op, DIGEST, 1 ether);
        assertEq(EP.balance, 1 ether);
    }

    function test_paysMissingFundsEvenOnFailure() public {
        // The EntryPoint, not the account, rejects the op on a failed signature.
        PackedUserOperation memory op = _op(_sig(R ^ 1, mldsaSig));
        vm.prank(EP);
        assertEq(acct.validateUserOp(op, DIGEST, 1 ether), 1);
    }

    // ---------------------------------------------------------------- execute

    function test_execute() public {
        Target t = new Target();
        vm.prank(EP);
        acct.execute(address(t), 1 ether, abi.encodeCall(Target.set, (7)));
        assertEq(t.last(), 7);
        assertEq(address(t).balance, 1 ether);
    }

    function test_executeBubblesFailure() public {
        Target t = new Target();
        bytes memory expected = abi.encodeWithSignature("Error(string)", "boom");
        vm.expectRevert(abi.encodeWithSelector(FaceCardAccount.CallFailed.selector, expected));
        vm.prank(EP);
        acct.execute(address(t), 0, abi.encodeCall(Target.boom, ()));
    }

    // ---------------------------------------------------------------- setup validation

    function test_ctorRejectsWrongBlobHash() public {
        vm.expectRevert(FaceCardAccount.InvalidBlob.selector);
        _newAccount(blobAddr, keccak256(otherBlob));
    }

    function test_ctorRejectsZeroHashAndMissingBlob() public {
        vm.expectRevert(FaceCardAccount.InvalidBlob.selector);
        _newAccount(blobAddr, bytes32(0));
        vm.expectRevert(FaceCardAccount.InvalidBlob.selector);
        _newAccount(address(0xDEAD), keccak256(blob));
    }

    function test_ctorRejectsWrongSizeBlob() public {
        bytes memory small = new bytes(20_544);
        vm.etch(address(0xB10D), small);
        vm.expectRevert(FaceCardAccount.InvalidBlob.selector);
        _newAccount(address(0xB10D), keccak256(small));
    }

    function test_ctorRejectsBlobWithoutZeroPrefix() public {
        bytes memory b = bytes.concat(blob);
        b[0] = 0xEF;
        vm.etch(address(0xB10E), b);
        vm.expectRevert(FaceCardAccount.InvalidBlob.selector);
        _newAccount(address(0xB10E), keccak256(b));
    }

    function test_ctorRejectsOffCurvePasskey() public {
        vm.expectRevert(FaceCardAccount.InvalidPasskey.selector);
        new FaceCardAccount(EP, verifier, QX, QY ^ 1, RP, blobAddr, keccak256(blob));
        vm.expectRevert(FaceCardAccount.InvalidPasskey.selector);
        new FaceCardAccount(EP, verifier, 0, 0, RP, blobAddr, keccak256(blob));
    }

    function test_ctorRejectsMissingVerifierOrEntryPoint() public {
        vm.expectRevert(FaceCardAccount.InvalidVerifier.selector);
        new FaceCardAccount(EP, address(0xBEEF), QX, QY, RP, blobAddr, keccak256(blob));
        vm.expectRevert(FaceCardAccount.NotEntryPoint.selector);
        new FaceCardAccount(address(0xBEEF), verifier, QX, QY, RP, blobAddr, keccak256(blob));
    }

    // ---------------------------------------------------------------- factory

    function test_factoryPublishThenCreate() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        uint256 g = gasleft();
        (address b, bytes32 h) = f.publishBlob(blob);
        emit log_named_uint("publishBlob gas", g - gasleft());
        assertEq(b, f.blobAddress(blob));
        assertEq(b.codehash, keccak256(blob));
        assertEq(h, keccak256(blob));

        address predicted = f.getAddress(QX, QY, RP, b, h, bytes32(uint256(1)));
        FaceCardAccount a = f.createAccount(QX, QY, RP, b, h, bytes32(uint256(1)));
        assertEq(address(a), predicted);
        assertEq(a.PK_BLOB(), b);
        assertEq(a.PK_BLOB_CODEHASH(), h);
        // Idempotent.
        assertEq(address(f.createAccount(QX, QY, RP, b, h, bytes32(uint256(1)))), predicted);
        // Accounts built by the factory validate for real.
        vm.prank(EP);
        assertEq(a.validateUserOp(_op(_sig(R, mldsaSig)), DIGEST, 0), 0);
    }

    function test_factoryPublishIsIdempotentAndPermissionless() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        (address b1,) = f.publishBlob(blob);
        vm.prank(address(0xCAFE));
        (address b2,) = f.publishBlob(blob);
        assertEq(b1, b2);
    }

    function test_factoryCreateRequiresPublishedBlob() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        address b = f.blobAddress(blob);
        vm.expectRevert(FaceCardFactory.BlobNotPublished.selector);
        f.createAccount(QX, QY, RP, b, keccak256(blob), 0);
    }

    function test_factoryCreateRejectsWrongHashOrWrongBlob() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        (address b,) = f.publishBlob(blob);
        // Committing to a hash that is not the published code's hash.
        vm.expectRevert(FaceCardFactory.BlobNotPublished.selector);
        f.createAccount(QX, QY, RP, b, keccak256(otherBlob), 0);
        // Pointing at some other contract.
        vm.expectRevert(FaceCardFactory.BlobNotPublished.selector);
        f.createAccount(QX, QY, RP, address(this), keccak256(blob), 0);
    }

    function test_factoryAddressCommitsToBlob() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        (address b1, bytes32 h1) = f.publishBlob(blob);
        (address b2, bytes32 h2) = f.publishBlob(otherBlob);
        assertTrue(b1 != b2);
        address a1 = f.getAddress(QX, QY, RP, b1, h1, 0);
        address a2 = f.getAddress(QX, QY, RP, b2, h2, 0);
        assertTrue(a1 != a2);
        assertEq(address(f.createAccount(QX, QY, RP, b2, h2, 0)), a2);
        assertEq(a1.code.length, 0);
    }

    function test_factorySharesBlobAcrossAccounts() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        (address b, bytes32 h) = f.publishBlob(blob);
        FaceCardAccount a = f.createAccount(QX, QY, RP, b, h, 0);
        FaceCardAccount c = f.createAccount(QX, QY, RP, b, h, bytes32(uint256(2)));
        assertTrue(address(a) != address(c));
        assertEq(a.PK_BLOB(), c.PK_BLOB());
    }

    function test_factoryPublishRejectsBadBlob() public {
        FaceCardFactory f = new FaceCardFactory(EP, verifier);
        vm.expectRevert(FaceCardFactory.BadBlob.selector);
        f.publishBlob(new bytes(100));
        bytes memory b = bytes.concat(blob);
        b[0] = 0x01;
        vm.expectRevert(FaceCardFactory.BadBlob.selector);
        f.publishBlob(b);
    }

    function testFuzz_randomSignatureNeverValidates(bytes memory sig) public {
        vm.prank(EP);
        try acct.validateUserOp(_op(sig), DIGEST, 0) returns (uint256 v) {
            assertEq(v, 1);
        } catch {}
    }
}
