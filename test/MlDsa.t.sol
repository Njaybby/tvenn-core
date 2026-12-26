// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {MlDsa} from "../src/MlDsa.sol";
import {MLDSA44Verifier} from "../vendor/evm-ml-dsa-verifier/src/MLDSA44Verifier.sol";

contract Caller {
    function verify(address v, address pk, bytes memory m, bytes memory s)
        external
        view
        returns (bool)
    {
        return MlDsa.verify(v, pk, m, s);
    }
}

contract Reverts {
    fallback() external {
        revert("no");
    }
}

contract ReturnsTrueShort {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(0, 31)
        }
    }
}

contract ReturnsTrue {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}

/// Real NIST ACVP ML-DSA-44 sigGen vectors (empty context) through the real verifier.
contract MlDsaTest is Test {
    string constant HELPER = "vendor/evm-ml-dsa-verifier/helpers/f1600_170.hex";
    bytes32 constant HELPER_HASH =
        0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

    Caller c;
    address verifier;
    address[2] blobs;
    bytes[2] msgs;
    bytes[2] sigs;

    function _deployRaw(bytes memory code) internal returns (address a) {
        // Init code (13 bytes): PUSH3 len, DUP1, PUSH1 13, PUSH1 0, CODECOPY, PUSH1 0, RETURN.
        bytes memory init =
            abi.encodePacked(hex"62", bytes3(uint24(code.length)), hex"80600d6000396000f3", code);
        assembly {
            a := create(0, add(init, 0x20), mload(init))
        }
        require(a != address(0), "deploy");
    }

    function setUp() public {
        c = new Caller();
        bytes memory helperCode = vm.parseBytes(vm.readFile(HELPER));
        assertEq(keccak256(helperCode), HELPER_HASH);
        address helper = _deployRaw(helperCode);
        verifier = address(new MLDSA44Verifier(helper));

        string memory json = vm.readFile("test/fixtures/acvp_mldsa44.json");
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".cases[", vm.toString(i), "]");
            blobs[i] = _deployRaw(vm.parseJsonBytes(json, string.concat(p, ".blob")));
            msgs[i] = vm.parseJsonBytes(json, string.concat(p, ".message"));
            sigs[i] = vm.parseJsonBytes(json, string.concat(p, ".signature"));
        }
    }

    function test_acvpVectorsVerify() public {
        for (uint256 i = 0; i < 2; i++) {
            uint256 g = gasleft();
            assertTrue(c.verify(verifier, blobs[i], msgs[i], sigs[i]));
            emit log_named_uint("verify gas", g - gasleft());
        }
    }

    function test_wrongKeyRejected() public view {
        assertFalse(c.verify(verifier, blobs[1], msgs[0], sigs[0]));
    }

    function test_tamperedMessageRejected() public view {
        bytes memory m = msgs[0];
        m[0] = bytes1(uint8(m[0]) ^ 1);
        assertFalse(c.verify(verifier, blobs[0], m, sigs[0]));
    }

    function test_tamperedSignatureRejected() public view {
        // Flip a bit in c_tilde, in z, and in the hint region.
        uint256[3] memory at = [uint256(0), 500, 2400];
        for (uint256 i = 0; i < 3; i++) {
            bytes memory s = sigs[0];
            s[at[i]] = bytes1(uint8(s[at[i]]) ^ 1);
            assertFalse(c.verify(verifier, blobs[0], msgs[0], s));
        }
    }

    function test_wrongLengthFailsClosed() public view {
        bytes memory s = sigs[0];
        bytes memory shorter = new bytes(s.length - 1);
        for (uint256 i; i < shorter.length; i++) {
            shorter[i] = s[i];
        }
        assertFalse(c.verify(verifier, blobs[0], msgs[0], shorter));
        assertFalse(c.verify(verifier, blobs[0], msgs[0], bytes.concat(s, hex"00")));
        assertFalse(c.verify(verifier, blobs[0], msgs[0], ""));
    }

    function test_missingVerifierOrBlobFailsClosed() public view {
        assertFalse(c.verify(address(0xdead), blobs[0], msgs[0], sigs[0]));
        assertFalse(c.verify(verifier, address(0xdead), msgs[0], sigs[0]));
        assertFalse(c.verify(verifier, address(c), msgs[0], sigs[0])); // wrong-size code
    }

    function test_revertingOrMalformedVerifierFailsClosed() public {
        assertFalse(c.verify(address(new Reverts()), blobs[0], msgs[0], sigs[0]));
        assertFalse(c.verify(address(new ReturnsTrueShort()), blobs[0], msgs[0], sigs[0]));
        // Control: a verifier that answers a clean true is believed (the library trusts `verifier`).
        assertTrue(c.verify(address(new ReturnsTrue()), blobs[0], msgs[0], sigs[0]));
    }

    function test_nonCanonicalTrueRejected() public {
        // Return value 2 is not true.
        address two = address(new ReturnsTwo());
        assertFalse(c.verify(two, blobs[0], msgs[0], sigs[0]));
    }

    /// forge-config: default.fuzz.runs = 25
    function testFuzz_randomSignatureNeverVerifies(bytes32 seed) public view {
        bytes memory s = new bytes(2420);
        for (uint256 i; i < 2420; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < 2420; j++) {
                s[i + j] = w[j];
            }
        }
        assertFalse(c.verify(verifier, blobs[0], msgs[0], s));
    }
}

contract ReturnsTwo {
    fallback() external {
        assembly {
            mstore(0, 2)
            return(0, 32)
        }
    }
}
