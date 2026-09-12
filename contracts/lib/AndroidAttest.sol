// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {DER} from "./DER.sol";

/// @notice Parser for the Android Key Attestation extension of a leaf cert.
///         No chain-signature math — that lives elsewhere.
///
/// Extension layout (per AOSP source / RFC):
///   OID 1.3.6.1.4.1.11129.2.1.17  ← DER:  06 0a 2b 06 01 04 01 d6 79 02 01 11
///   OCTET STRING (extnValue) wrapping
///     SEQUENCE KeyDescription {
///       0  INTEGER attestationVersion
///       1  ENUMERATED attestationSecurityLevel
///       2  INTEGER keyMintVersion
///       3  ENUMERATED keyMintSecurityLevel
///       4  OCTET STRING attestationChallenge
///       5  OCTET STRING uniqueId
///       6  SEQUENCE softwareEnforced (AuthorizationList)
///       7  SEQUENCE teeEnforced (AuthorizationList)
///     }
///
/// AuthorizationList members are EXPLICIT context tags:
///   [704] rootOfTrust  SEQUENCE { OCTET verifiedBootKey, BOOLEAN deviceLocked,
///                                 ENUMERATED verifiedBootState, OCTET verifiedBootHash }
///   [706] osPatchLevel INTEGER (YYYYMM)
///   [709] attestationApplicationId OCTET STRING wrapping
///           SEQUENCE { SET OF AttestationPackageInfo, SET OF OCTET STRING signatureDigests }
library AndroidAttest {
    bytes internal constant ATTEST_OID = hex"060a2b06010401d679020111";

    struct LeafFields {
        bytes challenge;
        uint8 attestationSecurityLevel;
        uint8 keyMintSecurityLevel;
        bool deviceLocked;
        uint8 verifiedBootState;
        bytes32 verifiedBootHash;
        bytes32 verifiedBootKey;
        uint32 osPatchLevel;
        bytes32 appCertSha256;
    }

    function parseLeaf(bytes memory cert) internal pure returns (LeafFields memory out) {
        (uint256 cur, uint256 bodyEnd) = _keyDescBody(cert);
        cur = DER.skip(cert, cur);
        (out.attestationSecurityLevel, cur) = _enum(cert, cur);
        cur = DER.skip(cert, cur);
        (out.keyMintSecurityLevel, cur) = _enum(cert, cur);
        uint256 vOff;
        uint256 vLen;
        (vOff, vLen) = _tlv(cert, cur, 0x04);
        out.challenge = DER.slice(cert, vOff, vLen);
        cur = DER.skip(cert, vOff + vLen);
        (uint256 swOff, uint256 swLen) = _tlv(cert, cur, 0x30);
        (uint256 teeOff, uint256 teeLen) = _tlv(cert, swOff + swLen, 0x30);
        require(teeOff + teeLen <= bodyEnd, "KeyDesc OOB");

        out.appCertSha256 = _appCertSha256(cert, _authField(cert, swOff, swOff + swLen, 709));
        (vOff, vLen) = _tlv(cert, _authField(cert, teeOff, teeOff + teeLen, 706), 0x02);
        out.osPatchLevel = uint32(_uint(cert, vOff, vLen));
        (cur,) = _tlv(cert, _authField(cert, teeOff, teeOff + teeLen, 704), 0x30);
        (out.verifiedBootKey, cur) = _octet32(cert, cur);
        (vOff, vLen) = _tlv(cert, cur, 0x01);
        require(vLen == 1, "deviceLocked not BOOL");
        out.deviceLocked = uint8(cert[vOff]) != 0;
        (out.verifiedBootState, cur) = _enum(cert, vOff + 1);
        (out.verifiedBootHash,) = _octet32(cert, cur);
    }

    /// Body range of the KeyDescription SEQUENCE.
    function _keyDescBody(bytes memory cert) private pure returns (uint256 bodyOff, uint256 bodyEnd) {
        uint256 oidOff = DER.find(cert, ATTEST_OID, 0);
        require(oidOff != DER.NOT_FOUND, "attest OID missing");
        (uint256 wrapOff, uint256 wrapLen) = _tlv(cert, oidOff + ATTEST_OID.length, 0x04);
        uint256 sLen;
        (bodyOff, sLen) = _tlv(cert, wrapOff, 0x30);
        require(bodyOff + sLen <= wrapOff + wrapLen, "KeyDesc OOB");
        bodyEnd = bodyOff + sLen;
    }

    /// Walk the AuthorizationList siblings for EXPLICIT [tagNum]; return the
    /// offset of its inner TLV.
    function _authField(bytes memory cert, uint256 off, uint256 end, uint256 tagNum)
        private
        pure
        returns (uint256)
    {
        while (off < end) {
            (uint256 num, uint256 lenOff) = DER.readTag(cert, off);
            (uint256 len, uint256 valOff) = DER.readLength(cert, lenOff);
            if (num == tagNum) return valOff;
            off = valOff + len;
        }
        revert("auth field missing");
    }

    /// OCTET STRING → SEQUENCE { SET OF packageInfo, SET OF OCTET STRING digests }; first digest.
    function _appCertSha256(bytes memory cert, uint256 off) private pure returns (bytes32 h) {
        (off,) = _tlv(cert, off, 0x04);
        (off,) = _tlv(cert, off, 0x30);
        (off,) = _tlv(cert, DER.skip(cert, off), 0x31);
        (h,) = _octet32(cert, off);
    }

    function _tlv(bytes memory cert, uint256 off, uint8 wantTag)
        private
        pure
        returns (uint256 valOff, uint256 valLen)
    {
        uint8 tag;
        (tag, valOff, valLen) = DER.readTLV(cert, off);
        require(tag == wantTag, "unexpected tag");
    }

    function _enum(bytes memory cert, uint256 off) private pure returns (uint8 v, uint256 next) {
        (uint256 vOff, uint256 vLen) = _tlv(cert, off, 0x0a);
        require(vLen == 1, "ENUM len");
        return (uint8(cert[vOff]), vOff + 1);
    }

    /// OCTET STRING of ≤ 32 bytes, left-aligned in a bytes32 (zero-padded).
    function _octet32(bytes memory cert, uint256 off) private pure returns (bytes32 v, uint256 next) {
        (uint256 vOff, uint256 vLen) = _tlv(cert, off, 0x04);
        require(vLen <= 32, "OCTET > 32");
        assembly { v := mload(add(add(cert, 0x20), vOff)) }
        v &= bytes32(type(uint256).max << (8 * (32 - vLen)));
        next = vOff + vLen;
    }

    function _uint(bytes memory cert, uint256 off, uint256 len) private pure returns (uint256 v) {
        require(len <= 32, "INTEGER > 256 bits");
        for (uint256 i = 0; i < len; i++) v = (v << 8) | uint8(cert[off + i]);
    }
}
