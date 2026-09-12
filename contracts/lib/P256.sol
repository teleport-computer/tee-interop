// SPDX-License-Identifier: MIT
pragma solidity 0.8.21;

/// @notice Vendored from daimo-eth/p256-verifier @ 2026-05-20.
/// Modifications: VERIFIER is no longer a hard-coded constant — caller passes
/// the verifier address so we can deploy our own copy onto any chain (and
/// avoid depending on the CREATE2 deployment at
/// 0xc2b78104907F722DABAc4C69f826a522B2754De4 existing on the chain we target).
library P256 {
    /// P256 curve order n/2 for malleability check
    uint256 constant P256_N_DIV_2 =
        57896044605178124381348723474703786764998477612067880171211129530534256022184;

    function verifySignatureAllowMalleability(
        address verifier,
        bytes32 message_hash,
        uint256 r,
        uint256 s,
        uint256 x,
        uint256 y
    ) internal view returns (bool) {
        bytes memory args = abi.encode(message_hash, r, s, x, y);
        (bool success, bytes memory ret) = verifier.staticcall(args);
        assert(success); // never reverts, always returns 0 or 1
        return abi.decode(ret, (uint256)) == 1;
    }
}
