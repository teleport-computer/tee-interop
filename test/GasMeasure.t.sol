// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test, console2} from "forge-std/Test.sol";
import {X509} from "../contracts/lib/X509.sol";
import {P256} from "../contracts/lib/P256.sol";
import {P384} from "../contracts/lib/P384.sol";
import {RsaVerify} from "../contracts/lib/RsaVerify.sol";
import {P256Verifier} from "../contracts/lib/P256Verifier.sol";
import {AndroidAttest} from "../contracts/lib/AndroidAttest.sol";
import {AndroidKeyAttestationVerifier} from "../contracts/AndroidKeyAttestationVerifier.sol";

contract GasMeasureTest is Test {
    P256Verifier p256;

    function setUp() public {
        p256 = new P256Verifier();
    }

    function _loadProof() internal returns (bytes[] memory certs, bytes memory challenge) {
        string[] memory cmd = new string[](4);
        cmd[0] = "python3";
        cmd[1] = "tools/android_keyattest/build_proof.py";
        cmd[2] = "test/fixtures/pixel6_strongbox.pem";
        cmd[3] = "edge-tee-pixel6-agree-key-20260524";
        bytes memory raw = vm.ffi(cmd);
        AndroidKeyAttestationVerifier.AndroidProof memory p =
            abi.decode(raw, (AndroidKeyAttestationVerifier.AndroidProof));
        certs = p.certs;
        challenge = p.challenge;
    }

    function test_MeasureLeafP256Link() public {
        (bytes[] memory certs,) = _loadProof();
        uint256 g0 = gasleft();
        bytes32 hash = X509.sha256TBS(certs[0]);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(certs[0]);
        (X509.PubkeyAlgo a, uint256 pkOff,) = X509.spki(certs[1]);
        (bytes memory r, bytes memory s) = X509.parseEcdsaSig(certs[0], sigOff, sigLen);
        (uint256 px, uint256 py) = X509.ecP256Pubkey(certs[1], pkOff);
        bool ok = P256.verifySignatureAllowMalleability(
            address(p256), hash, _b2u(r), _b2u(s), px, py
        );
        uint256 used = g0 - gasleft();
        console2.log("P-256 link total gas:", used);
        require(ok, "P256 must verify");
        assertTrue(a == X509.PubkeyAlgo.EcdsaP256);
    }

    function test_MeasureCert1P384Link() public {
        (bytes[] memory certs,) = _loadProof();
        uint256 g0 = gasleft();
        bytes32 hash = X509.sha256TBS(certs[1]);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(certs[1]);
        (, uint256 pkOff,) = X509.spki(certs[2]);
        (bytes memory r, bytes memory s) = X509.parseEcdsaSig(certs[1], sigOff, sigLen);
        (uint256 rhi, uint256 rlo) = _b2hilo(r);
        (uint256 shi, uint256 slo) = _b2hilo(s);
        (uint256 xhi, uint256 xlo, uint256 yhi, uint256 ylo) = X509.ecP384Pubkey(certs[2], pkOff);
        bool ok = P384.verify(xhi, xlo, yhi, ylo, uint256(hash), rhi, rlo, shi, slo);
        uint256 used = g0 - gasleft();
        console2.log("P-384 link total gas:", used);
        require(ok, "P384 must verify");
    }

    function test_MeasureCert2RsaLink() public view {
        // setUp doesn't deploy anything needed here; call directly
    }

    function test_MeasureCert2RsaLink_run() public {
        (bytes[] memory certs,) = _loadProof();
        uint256 g0 = gasleft();
        bytes32 hash = X509.sha256TBS(certs[2]);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(certs[2]);
        (, uint256 pkOff,) = X509.spki(certs[3]);
        bytes memory sig = X509.rsaSig(certs[2], sigOff, sigLen);
        (bytes memory m, bytes memory e) = X509.rsaPubkey(certs[3], pkOff);
        bool ok = RsaVerify.pkcs1Sha256(hash, sig, e, m);
        uint256 used = g0 - gasleft();
        console2.log("RSA link total gas:", used);
        require(ok, "RSA must verify");
    }

    function test_MeasureLeafParse() public {
        (bytes[] memory certs,) = _loadProof();
        uint256 g0 = gasleft();
        AndroidAttest.LeafFields memory lf = AndroidAttest.parseLeaf(certs[0]);
        uint256 used = g0 - gasleft();
        console2.log("leaf extension parse gas:", used);
        assertTrue(lf.deviceLocked);
    }

    function _b2u(bytes memory b) private pure returns (uint256 v) {
        for (uint256 i = 0; i < b.length; i++) v = (v << 8) | uint8(b[i]);
    }

    function _b2hilo(bytes memory b) private pure returns (uint256 hi, uint256 lo) {
        uint256 pad = 48 - b.length;
        for (uint256 i = 0; i < 48; i++) {
            uint8 bv = i < pad ? 0 : uint8(b[i - pad]);
            if (i < 16) hi = (hi << 8) | bv;
            else lo = (lo << 8) | bv;
        }
    }
}
