// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Canary} from "./Canary.sol";

/// @title CanaryLog
/// @notice The public list of keys that people tried on the Canary's wallet. None of them opened it.
/// @dev TESTNET ONLY, unaudited. A try is a made-up key's signature over what the alarm asks for, so
///      each entry stands for a key that really was used. Anyone can add tries, from any program. Keys
///      are free to make, so this counts tries, not people.
contract CanaryLog {
    struct Try {
        address key;
        uint64 at;
    }

    struct Signed {
        address key;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    Canary public immutable CANARY;
    address private immutable BAIT;

    Try[] private _tries;
    mapping(address => bool) public tried;

    event Tried(uint256 indexed number, address indexed key);

    constructor(Canary canary) {
        CANARY = canary;
        BAIT = canary.BAIT();
    }

    /// @notice Add tries. Skips repeats and signatures that don't match, so one bad entry can't stop the rest.
    function add(Signed[] calldata list) external {
        for (uint256 i = 0; i < list.length; i++) {
            Signed calldata t = list[i];
            if (tried[t.key] || t.key == BAIT) continue;
            if (!CANARY.signedBy(t.key, t.key, t.v, t.r, t.s)) continue;
            tried[t.key] = true;
            _tries.push(Try(t.key, uint64(block.timestamp)));
            emit Tried(_tries.length, t.key);
        }
    }

    function total() external view returns (uint256) {
        return _tries.length;
    }

    /// @notice The newest tries first, `count` at most.
    function latest(uint256 count) external view returns (Try[] memory list) {
        uint256 n = _tries.length;
        if (count > n) count = n;
        list = new Try[](count);
        for (uint256 i = 0; i < count; i++) {
            list[i] = _tries[n - 1 - i];
        }
    }
}
