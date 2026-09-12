// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.21;

/*
    Vendored from https://github.com/adria0/SolRsaVerify @ 2026-05-20
    Copyright 2016, Adrià Massanet — GPL-3.0-or-later

    Modifications:
    - `public` → `internal` so it inlines into our verifier
    - pragma bumped to ^0.8.21

    Validates RSA-PKCS#1 v1.5 SHA-256 signatures by deciphering through the
    `expmod` precompile (0x05) and checking the PKCS#1 v1.5 padding +
    DigestInfo + digest. Verified against FIPS 186-3 test vectors upstream.
 */

library RsaVerify {
    /// @dev Verifies a PKCS#1 v1.5 SHA256 signature.
    /// @param _sha256 SHA-256 hash of the message
    /// @param _s     signature bytes (big-endian, length == modulus length)
    /// @param _e     public exponent (big-endian)
    /// @param _m     modulus (big-endian)
    function pkcs1Sha256(bytes32 _sha256, bytes memory _s, bytes memory _e, bytes memory _m)
        internal
        view
        returns (bool)
    {
        uint8[17] memory sha256ExplicitNullParam = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00
        ];

        uint8[15] memory sha256ImplicitNullParam = [
            0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x02, 0x01
        ];

        bytes memory input = bytes.concat(
            bytes32(_s.length), bytes32(_e.length), bytes32(_m.length), _s, _e, _m
        );
        uint256 inputlen = input.length;

        uint256 decipherlen = _m.length;
        bytes memory decipher = new bytes(decipherlen);
        assembly {
            pop(staticcall(sub(gas(), 2000), 5, add(input, 0x20), inputlen, add(decipher, 0x20), decipherlen))
        }

        // Expected layout: 0x00 || 0x01 || PS || 0x00 || DigestInfo
        bool hasNullParam;
        uint256 digestAlgoWithParamLen;

        if (uint8(decipher[decipherlen - 50]) == 0x31) {
            hasNullParam = true;
            digestAlgoWithParamLen = sha256ExplicitNullParam.length;
        } else if (uint8(decipher[decipherlen - 48]) == 0x2f) {
            hasNullParam = false;
            digestAlgoWithParamLen = sha256ImplicitNullParam.length;
        } else {
            return false;
        }

        uint256 paddingLen = decipherlen - 5 - digestAlgoWithParamLen - 32;

        if (decipher[0] != 0 || decipher[1] != 0x01) {
            return false;
        }
        for (uint256 i = 2; i < 2 + paddingLen; i++) {
            if (decipher[i] != 0xff) return false;
        }
        if (decipher[2 + paddingLen] != 0) return false;

        if (hasNullParam) {
            for (uint256 i = 0; i < digestAlgoWithParamLen; i++) {
                if (decipher[3 + paddingLen + i] != bytes1(sha256ExplicitNullParam[i])) return false;
            }
        } else {
            for (uint256 i = 0; i < digestAlgoWithParamLen; i++) {
                if (decipher[3 + paddingLen + i] != bytes1(sha256ImplicitNullParam[i])) return false;
            }
        }

        if (
            decipher[3 + paddingLen + digestAlgoWithParamLen] != 0x04
                || decipher[4 + paddingLen + digestAlgoWithParamLen] != 0x20
        ) return false;

        for (uint256 i = 0; i < _sha256.length; i++) {
            if (decipher[5 + paddingLen + digestAlgoWithParamLen + i] != _sha256[i]) return false;
        }

        return true;
    }
}
