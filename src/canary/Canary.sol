// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title Canary
/// @notice An alarm for the day someone breaks secp256k1, the curve behind ordinary Ethereum accounts,
///         and a public guess of when that will be.
/// @dev TESTNET ONLY, unaudited. BAIT is the address of a curve point made by hashing a sentence, so
///      nobody has its private key, including us. A signature from it means someone worked the key
///      out from the point. Silence proves nothing: whoever can do it may keep quiet.
contract Canary {
    string public constant PHRASE = "Tvenn Canary: nobody knows the private key of this point";
    bytes32 public constant DOMAIN = keccak256("Tvenn Canary v1");
    uint16 public constant FIRST = 2027;
    /// @notice Stands for this year or any later one.
    uint16 public constant LAST = 2060;
    uint256 private constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    uint256 public immutable BAIT_X;
    uint256 public immutable BAIT_Y;
    address public immutable BAIT;
    uint256 public immutable SINCE;

    uint64 public rungAt;
    address public rungBy;
    mapping(address => uint16) public guessOf;
    uint32[34] private _counts;

    event Guessed(address indexed who, uint16 year);
    event Rung(address indexed by);

    error BadYear();
    error AlreadyRung();
    error NotTheBait();

    constructor() {
        (BAIT_X, BAIT_Y) = _point();
        BAIT = address(uint160(uint256(keccak256(abi.encode(BAIT_X, BAIT_Y)))));
        SINCE = block.timestamp;
    }

    /// @notice Say which year it will happen. Can be changed until the alarm rings.
    function guess(uint16 year) external {
        if (rungAt != 0) revert AlreadyRung();
        if (year < FIRST || year > LAST) revert BadYear();
        uint16 old = guessOf[msg.sender];
        if (old != 0) _counts[old - FIRST]--;
        _counts[year - FIRST]++;
        guessOf[msg.sender] = year;
        emit Guessed(msg.sender, year);
    }

    /// @notice Sound the alarm with a signature from BAIT. Works once, and locks the guesses.
    function ring(uint8 v, bytes32 r, bytes32 s) external {
        if (rungAt != 0) revert AlreadyRung();
        if (!signedBy(BAIT, msg.sender, v, r, s)) revert NotTheBait();
        rungAt = uint64(block.timestamp);
        rungBy = msg.sender;
        emit Rung(msg.sender);
    }

    /// @notice The alarm's own check, for any key, so it can be tried on one we do know.
    function signedBy(address key, address who, uint8 v, bytes32 r, bytes32 s)
        public
        view
        returns (bool)
    {
        address got = ecrecover(digest(who), v, r, s);
        return got != address(0) && got == key;
    }

    /// @notice What the bait has to sign. Names the caller, so nobody can copy the signature and claim it.
    function digest(address who) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), who));
    }

    /// @notice How many guesses each year has, starting at FIRST.
    function counts() external view returns (uint32[34] memory) {
        return _counts;
    }

    /// @dev Hashes PHRASE with a counter until the result is the x of a point, and takes the even y.
    function _point() internal view virtual returns (uint256 x, uint256 y) {
        for (uint256 i = 0;; i++) {
            x = uint256(keccak256(abi.encode(PHRASE, i)));
            if (x >= P) continue;
            uint256 square = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
            y = _pow(square, (P + 1) / 4);
            if (mulmod(y, y, P) == square) return (x, y % 2 == 0 ? y : P - y);
        }
    }

    function _pow(uint256 base, uint256 e) private view returns (uint256) {
        (bool ok, bytes memory out) =
            address(5).staticcall(abi.encode(uint256(32), uint256(32), uint256(32), base, e, P));
        require(ok && out.length == 32);
        return abi.decode(out, (uint256));
    }
}
