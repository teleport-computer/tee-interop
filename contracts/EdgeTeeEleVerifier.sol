// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IVerifier} from "./IVerifier.sol";

/// @title EdgeTeeEleVerifier (SKETCH — Tier 3, NXP-rooted attestation)
/// @notice The "real" attestation adapter for the edge-tee MCU.
///
/// Differs from EdgeTeeVerifier (Tier 1, ephemeral self-signed key) in
/// that the trust root is the **NXP fab-burned manufacturing key**, not
/// a registry-admin allowlist. Modeled on NitroAdapter's pattern: a
/// vendor root pubkey is hardcoded, and the on-chain verifier walks the
/// device attestation back to that root.
///
/// STATUS: SHAPE-ONLY SKETCH. Three things must be filled in before this
/// contract is useful, and each requires data not on the public web:
///
///   1. NXP_ROOT_PUBKEY  — placeholder bytes32(0) below.
///      Source: simw-top SDK ca-roots/, or `nxpele export-nxp-prod-ka-puk`,
///      or NXP FAE/support. Behind NXP DocStore login.
///
///   2. ELE_ATTEST_LAYOUT — placeholder offsets below.
///      Source: NXP RM00284 "EdgeLock Enclave HSM API" and UG10192
///      "RT1180 ELE B0/C0 User Guide". Also DocStore-gated.
///
///   3. SIG_ALG — currently unknown. Likely ECDSA P-256 or P-384.
///      The 272-byte response fits either; first-light hardware capture
///      will disambiguate (run twice with same nonce → diff = signature;
///      its length tells the curve).
///
/// Until (1)–(3) are filled, calls to verify() will revert with
/// `NotImplemented`. The contract compiles and ships so the shape is
/// reviewable; the registry-admin allowlist + EdgeTeeVerifier (Tier 1)
/// remains the runnable path.
contract EdgeTeeEleVerifier is IVerifier {

    // ------------------------------------------------------------------
    // Placeholder — replace once NXP root pubkey is in hand
    // ------------------------------------------------------------------

    /// NXP manufacturing root public key (uncompressed, X||Y for ECDSA, or
    /// modulus for RSA). Sourced from the simw-top SDK ca-roots/ or
    /// equivalent NXP-controlled distribution. Currently zero so that
    /// any caller can see this is not yet wired up.
    bytes public constant NXP_ROOT_PUBKEY = "";

    /// Domain separator embedded in the ELE attestation payload, per
    /// NXP RM00284 (gated). Until we have the doc, we don't know whether
    /// the ELE includes a domain string at all — it might just sign the
    /// concatenated UID + measurements + nonce. Placeholder retained so
    /// reviewers can see where it would go.
    bytes public constant NXP_ATTEST_DOMAIN = "";

    // ------------------------------------------------------------------
    // Placeholder — replace once RM00284 fixes the byte layout
    // ------------------------------------------------------------------

    /// Offsets in the 272-byte ELE response. Values here are GUESSES
    /// from the public 8ULP HSM manual extract:
    ///   uid           → 16 bytes, starts at 0
    ///   sha_rom_patch → 32 bytes, starts after uid
    ///   sha_fw        → 32 bytes, starts after sha_rom_patch
    ///   rsp_nonce     → 16 bytes, starts after sha_fw
    ///   signature     → ~192 bytes from offset 96 to ~272 (size depends on curve)
    ///   attest_result → 1 byte somewhere (could be flag word at end)
    uint256 internal constant UID_OFFSET           = 0;
    uint256 internal constant UID_LEN              = 16;
    uint256 internal constant SHA_ROM_PATCH_OFFSET = 16;
    uint256 internal constant SHA_ROM_PATCH_LEN    = 32;
    uint256 internal constant SHA_FW_OFFSET        = 48;
    uint256 internal constant SHA_FW_LEN           = 32;
    uint256 internal constant RSP_NONCE_OFFSET     = 80;
    uint256 internal constant RSP_NONCE_LEN        = 16;
    uint256 internal constant SIGNED_PREFIX_LEN    = 96; // sum of above
    uint256 internal constant BLOB_LEN             = 272;

    // ------------------------------------------------------------------

    /// Caller supplies the raw ELE blob and the nonce that produced it.
    /// Returns (sha_fw, device_pubkey_extracted_or_implied, uid).
    struct EleProof {
        bytes  eleBlob;   // 272 bytes from the chip's ELE_ATTEST cmd
        bytes  nonce;     // 16 bytes the caller asked the chip to echo back
    }

    error NotImplemented(string what);
    error BadBlobLength();
    error NonceMismatch();

    function verify(bytes calldata proof)
        external view override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        EleProof memory p = abi.decode(proof, (EleProof));
        if (p.eleBlob.length != BLOB_LEN) revert BadBlobLength();

        // Step 1: confirm the echoed nonce matches what we sent.
        // (Defends against replay of an old attestation.)
        if (!_sliceEq(p.eleBlob, RSP_NONCE_OFFSET, RSP_NONCE_LEN, p.nonce)) {
            revert NonceMismatch();
        }

        // Step 2: extract sha_fw as the codeId.
        bytes32 shaFw = _readBytes32(p.eleBlob, SHA_FW_OFFSET);

        // Step 3: VERIFY THE SIGNATURE AGAINST NXP_ROOT_PUBKEY.
        // This is the load-bearing step that's currently a placeholder.
        // It needs:
        //   - NXP_ROOT_PUBKEY (non-empty)
        //   - The signature algorithm (P-256 or P-384 ECDSA — once known,
        //     we route to ecrecover for P-256 or a P-384 library for P-384)
        //   - The exact bytes covered by the signature (per RM00284: is
        //     it the first SIGNED_PREFIX_LEN bytes? Or hashed first?)
        if (NXP_ROOT_PUBKEY.length == 0) {
            revert NotImplemented("NXP_ROOT_PUBKEY not yet provisioned");
        }
        // TODO: actual signature verification once the above is known.
        revert NotImplemented("signature verification stub");

        // Unreachable, but documents the intended return:
        // bytes memory uid = _slice(p.eleBlob, UID_OFFSET, UID_LEN);
        // bytes memory devicePubkey = ""; // populated from ELE certificate chain
        // return (shaFw, devicePubkey, uid);
    }

    function verifyAndCache(bytes calldata proof)
        external override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        return this.verify(proof);
    }

    // ------------------------------------------------------------------

    function _readBytes32(bytes memory data, uint256 off) internal pure returns (bytes32 out) {
        assembly { out := mload(add(add(data, 32), off)) }
    }

    function _sliceEq(bytes memory data, uint256 off, uint256 len, bytes memory other)
        internal pure returns (bool)
    {
        if (other.length != len) return false;
        for (uint256 i = 0; i < len; i++) {
            if (data[off + i] != other[i]) return false;
        }
        return true;
    }
}
