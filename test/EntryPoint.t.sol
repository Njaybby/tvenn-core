// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {FaceCardAccount, PackedUserOperation} from "../src/FaceCardAccount.sol";
import {FaceCardFactory} from "../src/FaceCardFactory.sol";
import {HybridSignature} from "../src/HybridSignature.sol";
import {WebAuthn} from "../src/WebAuthn.sol";
import {MLDSA44Verifier} from "../vendor/evm-ml-dsa-verifier/src/MLDSA44Verifier.sol";

interface IVerifyingPaymaster {
    function getHash(PackedUserOperation calldata op, uint48 validUntil, uint48 validAfter)
        external
        view
        returns (bytes32);
    function deposit() external payable;
}

interface IEntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function depositTo(address account) external payable;
    function balanceOf(address account) external view returns (uint256);
}

contract Counter {
    uint256 public last;

    function set(uint256 v) external {
        last = v;
    }
}

/// End to end against the real ERC-4337 v0.7.0 EntryPoint bytecode (npm artifact, see fixture).
/// ML-DSA signatures over each userOpHash are cached in test/fixtures/ep_sigs/. A new digest
/// (any change to contract code or op fields changes the sender or hash) is signed through
/// script/mldsa_sign.py: DILITHIUM_PYREF=... forge test --ffi --threads 1 --match-path test/EntryPoint.t.sol
contract EntryPointTest is Test {
    bytes32 constant SEED = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    uint256 constant PASSKEY = 0xA11CE;
    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 constant PM_KEY = 0xB0B;
    address payable constant BENEFICIARY = payable(address(0xBEEF));

    IEntryPoint ep;
    FaceCardFactory factory;
    Counter counter;
    bytes blob;
    uint256 qx;
    uint256 qy;
    bytes32 rpIdHash = sha256("facecard.test");
    address sender;
    address blobAddr;
    address paymaster;
    bytes32 blobHash;

    function setUp() public {
        string memory j = vm.readFile("test/fixtures/entrypoint_v0_7_0.json");
        bytes memory code = vm.parseJsonBytes(j, ".creationCode");
        address e;
        assembly {
            e := create(0, add(code, 0x20), mload(code))
        }
        require(e != address(0), "EntryPoint deploy failed");
        ep = IEntryPoint(e);

        address helper = address(0xF1600);
        vm.etch(
            helper, vm.parseBytes(vm.readFile("vendor/evm-ml-dsa-verifier/helpers/f1600_170.hex"))
        );
        factory = new FaceCardFactory(e, address(new MLDSA44Verifier(helper)));
        counter = new Counter();
        blob = vm.parseJsonBytes(vm.readFile("test/fixtures/account_mldsa44.json"), ".blob");
        (uint256 x, uint256 y) = vm.publicKeyP256(PASSKEY);
        (qx, qy) = (x, y);
        blobAddr = factory.blobAddress(blob);
        blobHash = keccak256(blob);
        sender = factory.getAddress(qx, qy, rpIdHash, blobAddr, blobHash, 0);

        // Last deployment, so earlier addresses (and cached digests) do not move. It must also come
        // before any state-changing call: in isolate mode (the default in newer Forge) each such
        // call bumps this contract's nonce, which would move the paymaster's address.
        bytes memory pmCode = abi.encodePacked(
            vm.parseJsonBytes(
                vm.readFile("test/fixtures/verifying_paymaster_v0_7_0.json"), ".creationCode"
            ),
            abi.encode(e, vm.addr(PM_KEY))
        );
        address pm;
        assembly {
            pm := create(0, add(pmCode, 0x20), mload(pmCode))
        }
        require(pm != address(0), "paymaster deploy failed");
        paymaster = pm;
        IVerifyingPaymaster(pm).deposit{value: 1 ether}();
        ep.depositTo{value: 1 ether}(sender);
    }

    // ---------------------------------------------------------------- helpers

    function _op(uint256 nonce, bool withInitCode, uint256 value)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        if (withInitCode) {
            op.initCode = abi.encodePacked(
                address(factory),
                abi.encodeCall(
                    FaceCardFactory.createAccount,
                    (qx, qy, rpIdHash, blobAddr, blobHash, bytes32(0))
                )
            );
        }
        op.callData = abi.encodeCall(
            FaceCardAccount.execute, (address(counter), 0, abi.encodeCall(Counter.set, (value)))
        );
        // verificationGasLimit covers the account CREATE2 plus ~1.5M ML-DSA verify. The blob is
        // published beforehand, so its 4.1M gas is not part of the UserOp.
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(3_000_000), uint128(200_000)));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(abi.encodePacked(uint128(1 gwei), uint128(1 gwei)));
    }

    function _mldsaSig(bytes32 digest) internal returns (bytes memory) {
        string memory path = string.concat("test/fixtures/ep_sigs/", vm.toString(digest), ".hex");
        if (!vm.exists(path)) {
            string[] memory cmd = new string[](5);
            cmd[0] = "python3";
            cmd[1] = "-I";
            cmd[2] = "script/mldsa_sign.py";
            cmd[3] = vm.toString(SEED);
            cmd[4] = vm.toString(digest);
            string[] memory full = new string[](6);
            for (uint256 i; i < 5; i++) {
                full[i] = cmd[i];
            }
            full[5] = path;
            vm.ffi(full);
        }
        return vm.parseBytes(vm.readFile(path));
    }

    function _webauthn(bytes32 digest)
        internal
        view
        returns (bytes memory ad, string memory cdj, uint256 r, uint256 s)
    {
        ad = abi.encodePacked(rpIdHash, uint8(0x05), uint32(1));
        cdj = string.concat(
            '{"type":"webauthn.get","challenge":"',
            string(WebAuthn.base64Url32(digest)),
            '","origin":"https://facecard.test","crossOrigin":false}'
        );
        bytes32 h = sha256(abi.encodePacked(ad, sha256(bytes(cdj))));
        (bytes32 rb, bytes32 sb) = vm.signP256(PASSKEY, h);
        (r, s) = (uint256(rb), uint256(sb));
        if (s > P256_N / 2) s = P256_N - s;
    }

    function _signed(PackedUserOperation memory op) internal returns (bytes32 digest) {
        digest = ep.getUserOpHash(op);
        (bytes memory ad, string memory cdj, uint256 r, uint256 s) = _webauthn(digest);
        op.signature =
            HybridSignature.encode(HybridSignature.Parsed(ad, cdj, r, s, _mldsaSig(digest)));
    }

    function _publish() internal {
        uint256 g = gasleft();
        factory.publishBlob(blob);
        emit log_named_uint("publishBlob gas (separate tx)", g - gasleft());
    }

    /// Attach a verifying-paymaster approval signed by `key`. Call before `_signed`, because the
    /// account's userOpHash covers paymasterAndData.
    function _sponsor(
        PackedUserOperation memory op,
        uint48 validUntil,
        uint48 validAfter,
        uint256 key
    ) internal view {
        bytes memory head = abi.encodePacked(
            paymaster, uint128(100_000), uint128(50_000), abi.encode(validUntil, validAfter)
        );
        op.paymasterAndData = bytes.concat(head, new bytes(65));
        bytes32 h = IVerifyingPaymaster(paymaster).getHash(op, validUntil, validAfter);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(key, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h)));
        op.paymasterAndData = bytes.concat(head, abi.encodePacked(r, s, v));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, BENEFICIARY);
    }

    function _expectFailed(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }

    // ---------------------------------------------------------------- tests

    function test_createAndExecuteWithInitCode() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 42);
        _signed(op);
        assertEq(sender.code.length, 0);

        uint256 g = gasleft();
        _handle(op);
        emit log_named_uint(
            "handleOps gas, first op: initCode (account CREATE2) + hybrid validation", g - gasleft()
        );

        assertEq(counter.last(), 42);
        assertGt(sender.code.length, 0);
        assertEq(ep.getNonce(sender, 0), 1);
        assertGt(BENEFICIARY.balance, 0);
        assertLt(ep.balanceOf(sender), 1 ether);
        assertEq(address(FaceCardAccount(payable(sender)).ENTRY_POINT()), address(ep));
    }

    function test_secondOpWithoutInitCode() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 1);
        _signed(op);
        _handle(op);

        PackedUserOperation memory op2 = _op(1, false, 2);
        _signed(op2);
        uint256 g = gasleft();
        _handle(op2);
        emit log_named_uint("handleOps gas, existing account, hybrid validation", g - gasleft());
        assertEq(counter.last(), 2);
        assertEq(ep.getNonce(sender, 0), 2);
    }

    function test_replayRejected() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 1);
        _signed(op);
        _handle(op);
        _expectFailed("AA10 sender already constructed");
        _handle(op);

        // Same signed op without initCode but the same nonce: the hash changes, so the old
        // signature fails first or the nonce does. Either way it must not execute.
        PackedUserOperation memory again = _op(0, false, 1);
        again.signature = op.signature;
        vm.expectRevert();
        _handle(again);
        assertEq(counter.last(), 1);
    }

    function test_wrongNonceRejected() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 1);
        _signed(op);
        _handle(op);
        PackedUserOperation memory skip = _op(5, false, 3);
        _signed(skip);
        _expectFailed("AA25 invalid account nonce");
        _handle(skip);
    }

    function test_signatureBoundToOpFields() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 7);
        _signed(op);
        op.callData = abi.encodeCall(
            FaceCardAccount.execute, (address(counter), 0, abi.encodeCall(Counter.set, (8)))
        );
        _expectFailed("AA24 signature error");
        _handle(op);
        assertEq(counter.last(), 0);
    }

    function test_badMldsaRejectedByEntryPoint() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 7);
        bytes32 digest = _signed(op);
        (bytes memory ad, string memory cdj, uint256 r, uint256 s) = _webauthn(digest);
        bytes memory m = _mldsaSig(digest);
        m[100] = bytes1(uint8(m[100]) ^ 1);
        op.signature = HybridSignature.encode(HybridSignature.Parsed(ad, cdj, r, s, m));
        _expectFailed("AA24 signature error");
        _handle(op);
    }

    function test_badPasskeyRejectedByEntryPoint() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 7);
        bytes32 digest = _signed(op);
        (bytes memory ad, string memory cdj, uint256 r, uint256 s) = _webauthn(digest);
        op.signature =
            HybridSignature.encode(HybridSignature.Parsed(ad, cdj, r ^ 1, s, _mldsaSig(digest)));
        _expectFailed("AA24 signature error");
        _handle(op);
    }

    function test_malformedDummySignatureFailsValidationNotRevert() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 7);
        op.signature = hex"deadbeef";
        // AA24 (validation returned failure), not AA23 (account reverted).
        _expectFailed("AA24 signature error");
        _handle(op);
    }

    function test_unpublishedBlobFailsCleanly() public {
        // No publishBlob: the factory refuses, the EntryPoint reports AA13, nothing is deployed.
        PackedUserOperation memory op = _op(0, true, 7);
        _signed(op);
        _expectFailed("AA13 initCode failed or OOG");
        _handle(op);
        assertEq(sender.code.length, 0);
        assertEq(counter.last(), 0);
        assertEq(ep.getNonce(sender, 0), 0);
    }

    function test_publishThenHandleOpsInSeparateSteps() public {
        // Publishing by a third party, before the op, is what the flow expects.
        vm.prank(address(0xCAFE));
        factory.publishBlob(blob);
        PackedUserOperation memory op = _op(0, true, 9);
        _signed(op);
        _handle(op);
        assertEq(counter.last(), 9);
    }

    // ---------------------------------------------------------------- paymaster

    function test_sponsoredOpPaymasterPays() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 11);
        _sponsor(op, 0, 0, PM_KEY);
        _signed(op);
        uint256 pmBefore = ep.balanceOf(paymaster);
        uint256 senderBefore = ep.balanceOf(sender);
        _handle(op);
        assertEq(counter.last(), 11);
        assertEq(sender.balance, 0);
        assertEq(ep.balanceOf(sender), senderBefore, "account deposit untouched");
        assertLt(ep.balanceOf(paymaster), pmBefore, "paymaster paid");
    }

    function test_sponsoredWrongSignerRejected() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 11);
        _sponsor(op, 0, 0, 0xBAD);
        _signed(op);
        _expectFailed("AA34 signature error");
        _handle(op);
    }

    function test_sponsoredExpiredAndNotYetValidRejected() public {
        _publish();
        vm.warp(1000);
        PackedUserOperation memory op = _op(0, true, 11);
        _sponsor(op, 500, 0, PM_KEY);
        _signed(op);
        _expectFailed("AA32 paymaster expired or not due");
        _handle(op);

        PackedUserOperation memory op2 = _op(0, true, 11);
        _sponsor(op2, 0, 5000, PM_KEY);
        _signed(op2);
        _expectFailed("AA32 paymaster expired or not due");
        _handle(op2);
    }

    function test_sponsorApprovalBoundToOpFields() public {
        _publish();
        PackedUserOperation memory op = _op(0, true, 11);
        _sponsor(op, 0, 0, PM_KEY);
        // Change the call after the sponsor signed, then re-sign as the account owner.
        op.callData = abi.encodeCall(
            FaceCardAccount.execute, (address(counter), 0, abi.encodeCall(Counter.set, (12)))
        );
        _signed(op);
        _expectFailed("AA34 signature error");
        _handle(op);
        assertEq(counter.last(), 0);
    }
}
