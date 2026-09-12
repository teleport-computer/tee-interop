// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {DER} from "./DER.sol";

/// @notice X.509 cert parser — just enough for chain signature verification.
///
/// Cert structure (RFC 5280):
///   Certificate ::= SEQUENCE {
///     tbsCertificate       TBSCertificate,
///     signatureAlgorithm   AlgorithmIdentifier,
///     signatureValue       BIT STRING
///   }
///   TBSCertificate ::= SEQUENCE {
///     [0] version, serialNumber, signature, issuer, validity,
///     subject, subjectPublicKeyInfo, [issuerUniqueID]?, [subjectUniqueID]?, [3] extensions
///   }
///   SubjectPublicKeyInfo ::= SEQUENCE {
///     algorithm   AlgorithmIdentifier,
///     subjectPublicKey   BIT STRING
///   }
///
/// We recognise three signature algorithms (the only ones Android Key
/// Attestation chains use in practice):
///   ECDSA-P256 + SHA256  : OID 1.2.840.10045.4.3.2  (DER: 06 08 2A 86 48 CE 3D 04 03 02)
///   ECDSA-P384 + SHA256  : same OID; curve disambiguated by signer's SPKI curve OID
///   RSA-PKCS1v15 + SHA256: OID 1.2.840.113549.1.1.11 (DER: 06 09 2A 86 48 86 F7 0D 01 01 0B)
///
/// Curve OIDs inside SPKI:
///   P-256 (secp256r1):  1.2.840.10045.3.1.7  (DER OID bytes: 2A 86 48 CE 3D 03 01 07)
///   P-384 (secp384r1):  1.3.132.0.34         (DER OID bytes: 2B 81 04 00 22)
library X509 {
    bytes constant SIG_OID_ECDSA_SHA256 = hex"06082a8648ce3d040302";
    bytes constant SIG_OID_ECDSA_SHA384 = hex"06082a8648ce3d040303";
    bytes constant SIG_OID_RSA_SHA256 = hex"06092a864886f70d01010b";
    bytes constant CURVE_OID_P256 = hex"06082a8648ce3d030107";
    bytes constant CURVE_OID_P384 = hex"06052b81040022";

    enum SigAlgo {
        Unknown,
        EcdsaSha256, // curve inferred from signer's pubkey
        RsaPkcs1v15Sha256,
        EcdsaSha384
    }

    enum PubkeyAlgo {
        Unknown,
        EcdsaP256,
        EcdsaP384,
        Rsa
    }

    /// @notice Locate the TBS sub-range of a cert and the offsets of the
    /// other two outer children.
    /// @return tbsOff    Offset of the TBS TLV (including its tag).
    /// @return tbsEnd    Offset just past the TBS TLV.
    /// @return sigAlgoOff Offset of the signatureAlgorithm SEQUENCE TLV.
    /// @return sigBitOff  Offset of the signatureValue BIT STRING TLV.
    function splitOuter(bytes memory cert)
        internal
        pure
        returns (uint256 tbsOff, uint256 tbsEnd, uint256 sigAlgoOff, uint256 sigBitOff)
    {
        // Outer SEQUENCE.
        (uint8 outerTag, uint256 outerOff,) = DER.readTLV(cert, 0);
        require(outerTag == 0x30, "X509: outer not SEQ");
        tbsOff = outerOff;
        tbsEnd = DER.skip(cert, tbsOff);
        sigAlgoOff = tbsEnd;
        sigBitOff = DER.skip(cert, sigAlgoOff);
    }

    /// @notice The TBS TLV bytes (including its header) — the signed message.
    function tbs(bytes memory cert) internal pure returns (bytes memory) {
        (uint256 tbsOff, uint256 tbsEnd,,) = splitOuter(cert);
        return DER.slice(cert, tbsOff, tbsEnd - tbsOff);
    }

    function sha256TBS(bytes memory cert) internal pure returns (bytes32) {
        return sha256(tbs(cert));
    }

    /// @notice Identify the signature algorithm.
    function sigAlgo(bytes memory cert) internal pure returns (SigAlgo) {
        (, , uint256 sigAlgoOff,) = splitOuter(cert);
        (, uint256 algoBodyOff,) = DER.readTLV(cert, sigAlgoOff);
        // First child of the AlgorithmIdentifier SEQUENCE is the OID.
        if (_matches(cert, algoBodyOff, SIG_OID_ECDSA_SHA256)) return SigAlgo.EcdsaSha256;
        if (_matches(cert, algoBodyOff, SIG_OID_ECDSA_SHA384)) return SigAlgo.EcdsaSha384;
        if (_matches(cert, algoBodyOff, SIG_OID_RSA_SHA256)) return SigAlgo.RsaPkcs1v15Sha256;
        return SigAlgo.Unknown;
    }

    /// @notice Locate the BIT STRING content of the signatureValue, skipping
    /// the leading "unused bits" byte (always 0x00 for our cases).
    function sigContent(bytes memory cert)
        internal
        pure
        returns (uint256 contentOff, uint256 contentLen)
    {
        (, , , uint256 sigBitOff) = splitOuter(cert);
        (uint8 t, uint256 bitsOff, uint256 bitsLen) = DER.readTLV(cert, sigBitOff);
        require(t == 0x03, "X509: sig not BIT");
        require(uint8(cert[bitsOff]) == 0x00, "X509: sig unused bits");
        contentOff = bitsOff + 1;
        contentLen = bitsLen - 1;
    }

    /// @notice Locate the BIT STRING content of the SubjectPublicKeyInfo,
    /// plus the algorithm category.
    function spki(bytes memory cert)
        internal
        pure
        returns (PubkeyAlgo algo, uint256 contentOff, uint256 contentLen)
    {
        uint256 spkiOff = _spkiOff(cert);
        (, uint256 spkiBodyOff,) = DER.readTLV(cert, spkiOff);
        // Children: AlgorithmIdentifier, BIT STRING.
        (, uint256 algIdBodyOff,) = DER.readTLV(cert, spkiBodyOff);
        // Classify pubkey by inspecting the AlgorithmIdentifier OID(s).
        algo = _classifySpki(cert, algIdBodyOff);
        uint256 bitOff = DER.skip(cert, spkiBodyOff);
        (uint8 t, uint256 bitsOff, uint256 bitsLen) = DER.readTLV(cert, bitOff);
        require(t == 0x03, "X509: spki not BIT");
        require(uint8(cert[bitsOff]) == 0x00, "X509: spki unused bits");
        contentOff = bitsOff + 1;
        contentLen = bitsLen - 1;
    }

    /// @notice The whole SubjectPublicKeyInfo TLV, DER-encoded.
    function spkiDer(bytes memory cert) internal pure returns (bytes memory) {
        uint256 spkiOff = _spkiOff(cert);
        return DER.slice(cert, spkiOff, DER.skip(cert, spkiOff) - spkiOff);
    }

    function _spkiOff(bytes memory cert) private pure returns (uint256) {
        (uint256 tbsOff,, ,) = splitOuter(cert);
        (, uint256 tbsBodyOff, uint256 tbsBodyLen) = DER.readTLV(cert, tbsOff);
        // After the optional version wrapper, SPKI is the 6th non-version child
        // (serial, sigAlgo, issuer, validity, subject, SPKI) — index 5.
        return _tbsChild(cert, tbsBodyOff, tbsBodyOff + tbsBodyLen, 5);
    }

    // ---- ECDSA signature parsing (DER SEQUENCE{INTEGER r, INTEGER s}) ----

    /// @notice Parse the DER ECDSA-Sig-Value structure into (r, s) as bytes.
    /// Caller decides how to split r/s into hi/lo for 384-bit curves.
    function parseEcdsaSig(bytes memory cert, uint256 contentOff, uint256 contentLen)
        internal
        pure
        returns (bytes memory r, bytes memory s)
    {
        // contentOff/contentLen point at the SEQUENCE TLV after stripping
        // the BIT STRING's unused-bits byte.
        (uint8 t, uint256 seqBody, uint256 seqLen) = DER.readTLV(cert, contentOff);
        require(t == 0x30, "X509: sig SEQ");
        require(seqBody + seqLen <= contentOff + contentLen, "X509: sig OOB");
        uint256 rOff = seqBody;
        r = _readPositiveInteger(cert, rOff);
        uint256 sOff = DER.skip(cert, rOff);
        s = _readPositiveInteger(cert, sOff);
    }

    /// @notice Big-endian bytes (≤ 32) → uint256, for P-256 r/s.
    function u256(bytes memory b) internal pure returns (uint256 v) {
        require(b.length <= 32, "X509: int > 256 bits");
        for (uint256 i = 0; i < b.length; i++) v = (v << 8) | uint8(b[i]);
    }

    /// @notice Big-endian bytes (≤ 48) → (hi128, lo256), for P-384 r/s.
    function hilo384(bytes memory b) internal pure returns (uint256 hi, uint256 lo) {
        require(b.length <= 48, "X509: int > 384 bits");
        uint256 pad = 48 - b.length;
        for (uint256 i = 0; i < 48; i++) {
            uint8 bv = i < pad ? 0 : uint8(b[i - pad]);
            if (i < 16) hi = (hi << 8) | bv;
            else lo = (lo << 8) | bv;
        }
    }

    // ---- EC pubkey parsing (uncompressed: 0x04 || X || Y) ----

    /// @notice Split a P-256 EC pubkey into (x, y) as uint256.
    function ecP256Pubkey(bytes memory cert, uint256 contentOff)
        internal
        pure
        returns (uint256 x, uint256 y)
    {
        require(uint8(cert[contentOff]) == 0x04, "X509: not uncompressed");
        assembly {
            x := mload(add(add(cert, 0x20), add(contentOff, 1)))
            y := mload(add(add(cert, 0x20), add(contentOff, 33)))
        }
    }

    /// @notice Split a P-384 EC pubkey into hi/lo halves.
    function ecP384Pubkey(bytes memory cert, uint256 contentOff)
        internal
        pure
        returns (uint256 xhi, uint256 xlo, uint256 yhi, uint256 ylo)
    {
        require(uint8(cert[contentOff]) == 0x04, "X509: not uncompressed");
        // X is 48 bytes, then Y is 48 bytes. Read as (hi128 || lo256).
        xhi = _read128(cert, contentOff + 1);
        xlo = _read256(cert, contentOff + 17);
        yhi = _read128(cert, contentOff + 49);
        ylo = _read256(cert, contentOff + 65);
    }

    // ---- RSA pubkey parsing ----

    /// @notice Parse an RSA SubjectPublicKey BIT STRING into (modulus, exponent)
    /// as big-endian byte arrays suitable for RsaVerify.pkcs1Sha256.
    function rsaPubkey(bytes memory cert, uint256 contentOff)
        internal
        pure
        returns (bytes memory modulus, bytes memory exponent)
    {
        (uint8 t, uint256 seqBody,) = DER.readTLV(cert, contentOff);
        require(t == 0x30, "X509: RSA SPKI SEQ");
        modulus = _readPositiveInteger(cert, seqBody);
        uint256 eOff = DER.skip(cert, seqBody);
        exponent = _readPositiveInteger(cert, eOff);
    }

    /// @notice Pull out the raw RSA signature bytes (already in sigContent —
    /// just copy them into a memory bytes value).
    function rsaSig(bytes memory cert, uint256 contentOff, uint256 contentLen)
        internal
        pure
        returns (bytes memory sig)
    {
        sig = DER.slice(cert, contentOff, contentLen);
    }

    // =================== internal helpers ===================

    /// Match a byte prefix at offset within `cert`.
    function _matches(bytes memory cert, uint256 off, bytes memory needle)
        private
        pure
        returns (bool)
    {
        if (off + needle.length > cert.length) return false;
        for (uint256 i = 0; i < needle.length; i++) {
            if (cert[off + i] != needle[i]) return false;
        }
        return true;
    }

    /// Locate the `n`th TBS child at `bodyOff..bodyEnd`. Handles the optional
    /// `[0] EXPLICIT version` wrapper (tag 0xA0) which Android certs always
    /// emit — when present we skip past it without counting it.
    function _tbsChild(bytes memory cert, uint256 bodyOff, uint256 bodyEnd, uint256 n)
        private
        pure
        returns (uint256)
    {
        uint256 cur = bodyOff;
        // Skip optional version wrapper.
        if (uint8(cert[cur]) == 0xA0) cur = DER.skip(cert, cur);
        for (uint256 i = 0; i < n; i++) {
            require(cur < bodyEnd, "X509: TBS truncated");
            cur = DER.skip(cert, cur);
        }
        return cur;
    }

    /// Classify the SPKI by inspecting AlgorithmIdentifier:
    ///   - id-ecPublicKey (1.2.840.10045.2.1, DER 06 07 2A 86 48 CE 3D 02 01)
    ///     followed by a curve OID we recognise.
    ///   - rsaEncryption (1.2.840.113549.1.1.1, DER 06 09 2A 86 48 86 F7 0D 01 01 01)
    function _classifySpki(bytes memory cert, uint256 algIdBodyOff)
        private
        pure
        returns (PubkeyAlgo)
    {
        // EC public key OID 06 07 2A 86 48 CE 3D 02 01
        bytes memory EC_PUB_OID = hex"06072a8648ce3d0201";
        bytes memory RSA_OID = hex"06092a864886f70d010101";
        if (_matches(cert, algIdBodyOff, RSA_OID)) return PubkeyAlgo.Rsa;
        if (_matches(cert, algIdBodyOff, EC_PUB_OID)) {
            // Curve OID is the second AlgorithmIdentifier child.
            uint256 curveOff = algIdBodyOff + EC_PUB_OID.length;
            if (_matches(cert, curveOff, CURVE_OID_P256)) return PubkeyAlgo.EcdsaP256;
            if (_matches(cert, curveOff, CURVE_OID_P384)) return PubkeyAlgo.EcdsaP384;
        }
        return PubkeyAlgo.Unknown;
    }

    /// Parse a DER INTEGER as a positive big-endian byte string (strip
    /// the leading 0x00 sign byte when present).
    function _readPositiveInteger(bytes memory cert, uint256 off)
        private
        pure
        returns (bytes memory)
    {
        (uint8 t, uint256 vOff, uint256 vLen) = DER.readTLV(cert, off);
        require(t == 0x02, "X509: not INTEGER");
        if (vLen > 1 && cert[vOff] == 0x00) {
            // Strip the sign byte.
            return DER.slice(cert, vOff + 1, vLen - 1);
        }
        return DER.slice(cert, vOff, vLen);
    }

    function _read128(bytes memory data, uint256 off) private pure returns (uint256 v) {
        for (uint256 i = 0; i < 16; i++) {
            v = (v << 8) | uint8(data[off + i]);
        }
    }

    function _read256(bytes memory data, uint256 off) private pure returns (uint256 v) {
        assembly {
            v := mload(add(add(data, 0x20), off))
        }
    }
}
