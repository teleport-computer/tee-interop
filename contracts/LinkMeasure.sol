// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {X509} from "./lib/X509.sol";
import {P256} from "./lib/P256.sol";
import {P384} from "./lib/P384.sol";
import {RsaVerify} from "./lib/RsaVerify.sol";

/// @notice Per-link verifier surface so we can measure how much gas each
/// link of an Android Key Attestation chain costs on a real chain.
/// Used only to decide how to split into multiple txs.
contract LinkMeasure {
    address public immutable p256Verifier;

    constructor(address _p256) {
        p256Verifier = _p256;
    }

    function verifyP256Link(bytes calldata child, bytes calldata parent) external view returns (bool) {
        bytes memory c = child; bytes memory pp = parent;
        bytes32 hash = X509.sha256TBS(c);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(c);
        (, uint256 pkOff,) = X509.spki(pp);
        (bytes memory r, bytes memory s) = X509.parseEcdsaSig(c, sigOff, sigLen);
        (uint256 px, uint256 py) = X509.ecP256Pubkey(pp, pkOff);
        return P256.verifySignatureAllowMalleability(
            p256Verifier, hash, X509.u256(r), X509.u256(s), px, py
        );
    }

    function verifyP384Link(bytes calldata child, bytes calldata parent) external view returns (bool) {
        bytes memory c = child; bytes memory pp = parent;
        bytes32 hash = X509.sha256TBS(c);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(c);
        (, uint256 pkOff,) = X509.spki(pp);
        (bytes memory r, bytes memory s) = X509.parseEcdsaSig(c, sigOff, sigLen);
        (uint256 rhi, uint256 rlo) = X509.hilo384(r);
        (uint256 shi, uint256 slo) = X509.hilo384(s);
        (uint256 xhi, uint256 xlo, uint256 yhi, uint256 ylo) = X509.ecP384Pubkey(pp, pkOff);
        return P384.verify(xhi, xlo, yhi, ylo, uint256(hash), rhi, rlo, shi, slo);
    }

    function verifyRsaLink(bytes calldata child, bytes calldata parent) external view returns (bool) {
        bytes memory c = child; bytes memory pp = parent;
        bytes32 hash = X509.sha256TBS(c);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(c);
        (, uint256 pkOff,) = X509.spki(pp);
        bytes memory sig = X509.rsaSig(c, sigOff, sigLen);
        (bytes memory m, bytes memory e) = X509.rsaPubkey(pp, pkOff);
        return RsaVerify.pkcs1Sha256(hash, sig, e, m);
    }
}
