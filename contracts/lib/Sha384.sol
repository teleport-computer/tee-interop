// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/// @notice SHA-384 (FIPS 180-4) in Yul — the EVM has no SHA-512-family precompile.
/// Needed for ecdsa-with-SHA384 X.509 links (Google's P-384 attestation
/// intermediates sign with it). Digest returned in the P384 hi128/lo256 convention.
library Sha384 {
    bytes private constant K =
        hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118"
        hex"d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e272be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694"
        hex"e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c652de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5"
        hex"983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e70"
        hex"27b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353b"
        hex"a2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b8"
        hex"19a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3"
        hex"748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532b"
        hex"ca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed17806f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b"
        hex"28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    bytes private constant H0 =
        hex"cbbb9d5dc1059ed8629a292a367cd5079159015a3070dd17152fecd8f70e593967332667ffc00b318eb44a8768581511db0c2e0d64f98fa747b5481dbefa4fa4";

    function hash(bytes memory m) internal pure returns (uint256 hi, uint256 lo) {
        bytes memory k = K;
        bytes memory h = H0;
        assembly {
            function rotr(x, n) -> r { r := and(or(shr(n, x), shl(sub(64, n), x)), 0xffffffffffffffff) }
            function w64(base, i) -> v { v := shr(192, mload(add(base, mul(i, 8)))) }
            function W(w, i) -> v { v := mload(add(w, mul(i, 32))) }

            let len := mload(m)
            let padded := mul(div(add(len, 144), 128), 128)
            let p := mload(0x40)
            let w := add(p, add(padded, 32))
            mstore(0x40, add(w, 2560))
            for { let i := 0 } lt(i, len) { i := add(i, 32) } { mstore(add(p, i), mload(add(add(m, 32), i))) }
            mstore(add(p, len), 0)
            mstore8(add(p, len), 0x80)
            mstore(sub(add(p, padded), 32), or(mload(sub(add(p, padded), 32)), mul(len, 8)))

            for { let off := 0 } lt(off, padded) { off := add(off, 128) } {
                for { let t := 0 } lt(t, 16) { t := add(t, 1) } { mstore(add(w, mul(t, 32)), w64(add(p, off), t)) }
                for { let t := 16 } lt(t, 80) { t := add(t, 1) } {
                    let x := W(w, sub(t, 15))
                    let s0 := xor(xor(rotr(x, 1), rotr(x, 8)), shr(7, x))
                    x := W(w, sub(t, 2))
                    let s1 := xor(xor(rotr(x, 19), rotr(x, 61)), shr(6, x))
                    mstore(add(w, mul(t, 32)), and(add(add(add(W(w, sub(t, 16)), s0), W(w, sub(t, 7))), s1), 0xffffffffffffffff))
                }
                let a := w64(add(h, 32), 0)
                let b := w64(add(h, 32), 1)
                let c := w64(add(h, 32), 2)
                let d := w64(add(h, 32), 3)
                let e := w64(add(h, 32), 4)
                let f := w64(add(h, 32), 5)
                let g := w64(add(h, 32), 6)
                let hh := w64(add(h, 32), 7)
                for { let t := 0 } lt(t, 80) { t := add(t, 1) } {
                    let t1 := add(add(hh, xor(xor(rotr(e, 14), rotr(e, 18)), rotr(e, 41))), xor(and(e, f), and(not(e), g)))
                    t1 := and(add(add(t1, w64(add(k, 32), t)), W(w, t)), 0xffffffffffffffff)
                    let t2 := and(add(xor(xor(rotr(a, 28), rotr(a, 34)), rotr(a, 39)), xor(xor(and(a, b), and(a, c)), and(b, c))), 0xffffffffffffffff)
                    hh := g
                    g := f
                    f := e
                    e := and(add(d, t1), 0xffffffffffffffff)
                    d := c
                    c := b
                    b := a
                    a := and(add(t1, t2), 0xffffffffffffffff)
                }
                let hp := add(h, 32)
                mstore(hp, or(shl(192, and(add(w64(hp, 0), a), 0xffffffffffffffff)), shr(64, mload(add(hp, 8)))))
                mstore(add(hp, 8), or(shl(192, and(add(w64(hp, 1), b), 0xffffffffffffffff)), shr(64, mload(add(hp, 16)))))
                mstore(add(hp, 16), or(shl(192, and(add(w64(hp, 2), c), 0xffffffffffffffff)), shr(64, mload(add(hp, 24)))))
                mstore(add(hp, 24), or(shl(192, and(add(w64(hp, 3), d), 0xffffffffffffffff)), shr(64, mload(add(hp, 32)))))
                mstore(add(hp, 32), or(shl(192, and(add(w64(hp, 4), e), 0xffffffffffffffff)), shr(64, mload(add(hp, 40)))))
                mstore(add(hp, 40), or(shl(192, and(add(w64(hp, 5), f), 0xffffffffffffffff)), shr(64, mload(add(hp, 48)))))
                mstore(add(hp, 48), or(shl(192, and(add(w64(hp, 6), g), 0xffffffffffffffff)), shr(64, mload(add(hp, 56)))))
                mstore(add(hp, 56), or(shl(192, and(add(w64(hp, 7), hh), 0xffffffffffffffff)), shr(64, mload(add(hp, 64)))))
            }
            hi := shr(128, mload(add(h, 32)))
            lo := mload(add(h, 48))
        }
    }
}
