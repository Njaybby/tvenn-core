// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title P256
/// @notice Thin wrapper over the EIP-7951 P256VERIFY precompile at 0x100 (Osaka).
/// @dev The precompile takes h,r,s,qx,qy (160 bytes) and returns 32 bytes ending in 1 on success.
///      It returns empty data on failure and never reverts. It does not check low-s, so callers
///      that need a unique signature form must enforce it (see HybridSignature).
library P256 {
    address internal constant PRECOMPILE = address(0x100);

    /// @return ok true only if the precompile returned exactly 32 bytes equal to 1.
    function verify(bytes32 h, uint256 r, uint256 s, uint256 qx, uint256 qy)
        internal
        view
        returns (bool ok)
    {
        (bool success, bytes memory ret) = PRECOMPILE.staticcall(abi.encode(h, r, s, qx, qy));
        // A missing precompile (EOA at 0x100) also succeeds with empty data, so fail closed.
        if (!success || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
