// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Canary} from "../src/canary/Canary.sol";
import {CanaryLog} from "../src/canary/CanaryLog.sol";

/// @dev The same alarm, on a key the test knows.
contract KnownCanary is Canary {
    function _point() internal pure override returns (uint256, uint256) {
        // Private key 1: the curve's generator.
        return (
            0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
            0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
        );
    }
}

contract CanaryTest is Test {
    uint256 private constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    Canary c;
    KnownCanary known;
    address me = makeAddr("me");
    address thief = makeAddr("thief");

    function setUp() public {
        c = new Canary();
        known = new KnownCanary();
    }

    function test_baitIsTheFirstPointOnTheCurveFromThePhrase() public view {
        uint256 x = c.BAIT_X();
        uint256 y = c.BAIT_Y();
        assertEq(mulmod(y, y, P), addmod(mulmod(mulmod(x, x, P), x, P), 7, P));
        assertEq(y % 2, 0);
        bool found;
        for (uint256 i = 0; i < 20 && !found; i++) {
            found = uint256(keccak256(abi.encode(c.PHRASE(), i))) == x;
        }
        assertTrue(found);
        assertEq(c.BAIT(), address(uint160(uint256(keccak256(abi.encodePacked(x, y))))));
    }

    function test_guessMovesInsteadOfCountingTwice() public {
        vm.startPrank(me);
        c.guess(2034);
        c.guess(2040);
        c.guess(2040);
        uint32[34] memory n = c.counts();
        assertEq(n[7], 0);
        assertEq(n[13], 1);
        assertEq(c.guessOf(me), 2040);
        c.guess(2027);
        c.guess(2060);
        vm.expectRevert(Canary.BadYear.selector);
        c.guess(2026);
        vm.expectRevert(Canary.BadYear.selector);
        c.guess(2061);
    }

    function testFuzz_countsAddUp(address[8] memory who, uint16[8] memory year) public {
        for (uint256 i = 0; i < 8; i++) {
            vm.prank(who[i]);
            c.guess(uint16(bound(year[i], 2027, 2060)));
        }
        uint256 people;
        for (uint256 i = 0; i < 8; i++) {
            bool seen;
            for (uint256 j = 0; j < i; j++) {
                if (who[j] == who[i]) seen = true;
            }
            if (!seen) people++;
        }
        uint32[34] memory n = c.counts();
        uint256 sum;
        for (uint256 i = 0; i < 34; i++) {
            sum += n[i];
        }
        assertEq(sum, people);
    }

    function testFuzz_otherKeysDoNotRingIt(uint256 key) public {
        key = bound(key, 1, 1 << 250);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, c.digest(me));
        vm.prank(me);
        vm.expectRevert(Canary.NotTheBait.selector);
        c.ring(v, r, s);
        assertTrue(c.signedBy(vm.addr(key), me, v, r, s));
    }

    function test_nonsenseDoesNotRingIt() public {
        vm.expectRevert(Canary.NotTheBait.selector);
        c.ring(0, 0, 0);
        assertFalse(c.signedBy(address(0), me, 0, 0, 0));
    }

    function test_theBaitRingsItOnceAndLocksGuesses() public {
        vm.prank(me);
        known.guess(2030);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, known.digest(me));
        vm.prank(thief);
        vm.expectRevert(Canary.NotTheBait.selector);
        known.ring(v, r, s);
        vm.prank(me);
        known.ring(v, r, s);
        assertEq(known.rungBy(), me);
        assertEq(known.rungAt(), block.timestamp);
        vm.prank(me);
        vm.expectRevert(Canary.AlreadyRung.selector);
        known.ring(v, r, s);
        vm.prank(thief);
        vm.expectRevert(Canary.AlreadyRung.selector);
        known.guess(2031);
    }

    function test_signatureForOneCanaryDoesNotRingAnother() public {
        KnownCanary other = new KnownCanary();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, other.digest(me));
        vm.prank(me);
        vm.expectRevert(Canary.NotTheBait.selector);
        known.ring(v, r, s);
    }
}

contract CanaryLogTest is Test {
    KnownCanary canary;
    CanaryLog book;

    function setUp() public {
        canary = new KnownCanary();
        book = new CanaryLog(canary);
    }

    function _try(uint256 key) private view returns (CanaryLog.Signed memory) {
        address who = vm.addr(key);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, canary.digest(who));
        return CanaryLog.Signed(who, v, r, s);
    }

    function test_logsRealTriesNewestFirst() public {
        CanaryLog.Signed[] memory list = new CanaryLog.Signed[](2);
        list[0] = _try(11);
        list[1] = _try(12);
        vm.warp(1000);
        book.add(list);
        list[0] = _try(13);
        vm.warp(2000);
        book.add(list); // 12 again: skipped
        assertEq(book.total(), 3);
        CanaryLog.Try[] memory last = book.latest(2);
        assertEq(last.length, 2);
        assertEq(last[0].key, vm.addr(13));
        assertEq(last[0].at, 2000);
        assertEq(last[1].key, vm.addr(12));
        assertEq(last[1].at, 1000);
        assertEq(book.latest(99).length, 3);
    }

    function test_skipsFakesAndTheBaitButKeepsTheRest() public {
        CanaryLog.Signed[] memory list = new CanaryLog.Signed[](5);
        list[0] = _try(11);
        list[0].key = address(0xBEEF); // someone else's name on it
        list[1] = CanaryLog.Signed(address(0), 0, 0, 0);
        list[2] = _try(1); // the wallet's own key: that would be opening it, not a failed try
        list[3] = _try(12);
        list[4] = _try(12);
        book.add(list);
        assertEq(book.total(), 1);
        assertTrue(book.tried(vm.addr(12)));
        assertFalse(book.tried(address(0xBEEF)));
    }

    function test_gasPerTry() public {
        CanaryLog.Signed[] memory list = new CanaryLog.Signed[](20);
        for (uint256 i = 0; i < 20; i++) {
            list[i] = _try(100 + i);
        }
        uint256 before = gasleft();
        book.add(list);
        assertLt((before - gasleft()) / 20, 70_000);
    }
}
