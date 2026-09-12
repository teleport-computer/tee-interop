// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {DER} from "./DER.sol";

/// @notice Parsers for Android Key Attestation leaf certs.
///         Walks the leaf to recover the attestation extension and the
///         security-relevant fields inside it. No chain-signature math —
///         that lives elsewhere.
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
/// rootOfTrust lives inside teeEnforced under context tag [704] EXPLICIT,
/// DER bytes `BF 85 40`:
///   SEQUENCE RootOfTrust {
///     0  OCTET STRING verifiedBootKey
///     1  BOOLEAN deviceLocked
///     2  ENUMERATED verifiedBootState (0=Verified,1=SelfSigned,2=Unverified,3=Failed)
///     3  OCTET STRING verifiedBootHash
///   }
library AndroidAttest {
    bytes internal constant ATTEST_OID =
        hex"060a2b06010401d679020111"; // 06 0a 2b 06 01 04 01 d6 79 02 01 11

    bytes internal constant ROOT_OF_TRUST_TAG = hex"bf8540";

    struct LeafFields {
        bytes challenge;
        bool deviceLocked;
        uint8 verifiedBootState;
    }

    /// Find the OID and return (offset of KeyDescription SEQUENCE body, end of SEQUENCE body).
    function _keyDescBody(bytes memory cert) private pure returns (uint256 bodyOff, uint256 bodyEnd) {
        uint256 oidOff = DER.find(cert, ATTEST_OID, 0);
        require(oidOff != DER.NOT_FOUND, "attest OID missing");

        (uint8 octetTag, uint256 wrapOff, uint256 wrapLen) =
            DER.readTLV(cert, oidOff + ATTEST_OID.length);
        require(octetTag == 0x04, "ext not OCTET");

        (uint8 seqTag, uint256 sOff, uint256 sLen) = DER.readTLV(cert, wrapOff);
        require(seqTag == 0x30, "KeyDesc not SEQ");
        require(sOff + sLen <= wrapOff + wrapLen, "KeyDesc OOB");
        return (sOff, sOff + sLen);
    }

    /// Read child #4 (attestationChallenge) inside KeyDescription. Returns
    /// the challenge bytes and the offset just past it.
    function _readChallenge(bytes memory cert, uint256 bodyOff, uint256 bodyEnd)
        private
        pure
        returns (bytes memory chal, uint256 nextOff)
    {
        uint256 cur = bodyOff;
        for (uint256 i = 0; i < 4; i++) {
            cur = DER.skip(cert, cur);
            require(cur < bodyEnd, "KeyDesc trunc");
        }
        (uint8 cTag, uint256 cValOff, uint256 cValLen) = DER.readTLV(cert, cur);
        require(cTag == 0x04, "challenge not OCTET");
        chal = DER.slice(cert, cValOff, cValLen);
        nextOff = cValOff + cValLen;
    }

    /// Skip uniqueId + softwareEnforced to reach teeEnforced. Returns the
    /// teeEnforced SEQUENCE body range.
    function _teeEnforcedBody(bytes memory cert, uint256 afterChal, uint256 bodyEnd)
        private
        pure
        returns (uint256 teeOff, uint256 teeEnd)
    {
        uint256 cur = afterChal;
        for (uint256 i = 0; i < 2; i++) {
            cur = DER.skip(cert, cur);
            require(cur < bodyEnd, "KeyDesc trunc 2");
        }
        (uint8 tTag, uint256 tOff, uint256 tLen) = DER.readTLV(cert, cur);
        require(tTag == 0x30, "teeEnforced not SEQ");
        require(tOff + tLen <= bodyEnd, "teeEnforced OOB");
        return (tOff, tOff + tLen);
    }

    /// Locate the rootOfTrust SEQUENCE body inside teeEnforced. Returns
    /// the SEQUENCE body offset and end.
    function _rootOfTrustBody(bytes memory cert, uint256 teeOff, uint256 teeEnd)
        private
        pure
        returns (uint256 sOff, uint256 sEnd)
    {
        uint256 rotOff = DER.find(cert, ROOT_OF_TRUST_TAG, teeOff);
        require(rotOff != DER.NOT_FOUND && rotOff < teeEnd, "no rootOfTrust");
        (uint256 rotLen, uint256 rotValOff) = DER.readLength(cert, rotOff + 3);
        require(rotValOff + rotLen <= teeEnd, "rootOfTrust OOB");
        uint8 sTag;
        uint256 sLen;
        (sTag, sOff, sLen) = DER.readTLV(cert, rotValOff);
        require(sTag == 0x30, "RoT not SEQ");
        sEnd = sOff + sLen;
    }

    /// Parse deviceLocked (child 1) and verifiedBootState (child 2) of
    /// the RootOfTrust SEQUENCE.
    function _readRootOfTrust(bytes memory cert, uint256 teeOff, uint256 teeEnd)
        private
        pure
        returns (bool deviceLocked, uint8 bootState)
    {
        (uint256 sOff, uint256 sEnd) = _rootOfTrustBody(cert, teeOff, teeEnd);

        uint256 c = DER.skip(cert, sOff);
        require(c < sEnd, "RoT trunc");
        (uint8 boolTag, uint256 boolValOff, uint256 boolValLen) = DER.readTLV(cert, c);
        require(boolTag == 0x01 && boolValLen == 1, "deviceLocked not BOOL");
        deviceLocked = uint8(cert[boolValOff]) != 0;

        c = boolValOff + boolValLen;
        require(c < sEnd, "RoT trunc 2");
        (uint8 enumTag, uint256 enumValOff, uint256 enumValLen) = DER.readTLV(cert, c);
        require(enumTag == 0x0a && enumValLen == 1, "bootState not ENUM");
        bootState = uint8(cert[enumValOff]);
    }

    /// Parse the Android Key Attestation extension out of a leaf cert DER.
    function parseLeaf(bytes memory cert) internal pure returns (LeafFields memory out) {
        (uint256 bodyOff, uint256 bodyEnd) = _keyDescBody(cert);
        uint256 afterChal;
        (out.challenge, afterChal) = _readChallenge(cert, bodyOff, bodyEnd);
        (uint256 teeOff, uint256 teeEnd) = _teeEnforcedBody(cert, afterChal, bodyEnd);
        (out.deviceLocked, out.verifiedBootState) = _readRootOfTrust(cert, teeOff, teeEnd);
    }
}
