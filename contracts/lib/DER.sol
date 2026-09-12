// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/// @notice Minimal DER (Distinguished Encoding Rules) walker for X.509 parsing.
///         Tag/length reading only — no semantic interpretation. Built for the
///         Android Key Attestation leaf-cert layout used in
///         AndroidKeyAttestationVerifier; not a general DER library.
library DER {
    uint256 internal constant NOT_FOUND = type(uint256).max;

    /// Read the length octets starting at `lenOff`. Returns the parsed length
    /// and the offset of the value (i.e. lenOff + bytes consumed).
    function readLength(bytes memory data, uint256 lenOff)
        internal
        pure
        returns (uint256 length, uint256 valOff)
    {
        uint8 first = uint8(data[lenOff]);
        if (first < 0x80) {
            return (first, lenOff + 1);
        }
        uint256 n = first & 0x7F;
        require(n > 0 && n <= 4, "DER: bad len");
        uint256 acc = 0;
        for (uint256 i = 0; i < n; i++) {
            acc = (acc << 8) | uint8(data[lenOff + 1 + i]);
        }
        return (acc, lenOff + 1 + n);
    }

    /// Read the TLV starting at `off`: returns the tag byte and the value
    /// offset + value length. Caller is responsible for multi-byte tags;
    /// every tag we care about for the leaf KeyDescription fits in one byte.
    function readTLV(bytes memory data, uint256 off)
        internal
        pure
        returns (uint8 tag, uint256 valOff, uint256 valLen)
    {
        tag = uint8(data[off]);
        (valLen, valOff) = readLength(data, off + 1);
    }

    /// Read a possibly high-tag-number tag at `off`: returns the tag number and
    /// the offset of the length octets.
    function readTag(bytes memory data, uint256 off) internal pure returns (uint256 tagNum, uint256 lenOff) {
        tagNum = uint8(data[off]) & 0x1f;
        lenOff = off + 1;
        if (tagNum != 0x1f) return (tagNum, lenOff);
        tagNum = 0;
        uint8 b;
        do {
            b = uint8(data[lenOff++]);
            tagNum = (tagNum << 7) | (b & 0x7f);
        } while (b & 0x80 != 0);
    }

    /// Return the offset of the next sibling TLV.
    function skip(bytes memory data, uint256 off) internal pure returns (uint256) {
        (, uint256 lenOff) = readTag(data, off);
        (uint256 valLen, uint256 valOff) = readLength(data, lenOff);
        return valOff + valLen;
    }

    /// Locate the first occurrence of `needle` in `hay` at or after `from`.
    /// Returns NOT_FOUND if absent.
    function find(bytes memory hay, bytes memory needle, uint256 from)
        internal
        pure
        returns (uint256)
    {
        if (needle.length == 0) return from;
        if (hay.length < needle.length) return NOT_FOUND;
        uint256 limit = hay.length - needle.length;
        for (uint256 i = from; i <= limit; i++) {
            bool ok = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return i;
        }
        return NOT_FOUND;
    }

    /// Copy `len` bytes starting at `off` out of `data` as a new bytes value.
    function slice(bytes memory data, uint256 off, uint256 len)
        internal
        pure
        returns (bytes memory out)
    {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[off + i];
        }
    }
}
