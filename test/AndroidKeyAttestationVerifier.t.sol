// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test, console2} from "forge-std/Test.sol";
import {AndroidKeyAttestationVerifier} from "../contracts/AndroidKeyAttestationVerifier.sol";
import {X509} from "../contracts/lib/X509.sol";
import {P256Verifier} from "./vendor/P256Verifier.sol";

/// @dev Exercises AndroidKeyAttestationVerifier against a real Pixel 6 (oriole,
/// Android 16, Titan M2 StrongBox) cert chain captured 2026-05-20.
/// The proof is built off-chain via `tools/android_keyattest/build_proof.py`
/// invoked through `forge test --ffi`. Forge ships no 0x100 precompile, so the
/// daimo/Ledger pure-Solidity RIP-7212 verifier is etched there.
contract AndroidKeyAttestationVerifierTest is Test {
    AndroidKeyAttestationVerifier verifier;

    // SHA-256 of the root cert in test/fixtures/pixel6_strongbox.pem.
    bytes32 constant PIXEL6_ROOT_FP =
        0xc1984a3ef45c1e2a918551de10603c86f7051b2249c4891cae3230eabd0c97d5;

    // Challenge string that was bound into the captured leaf.
    string constant CAPTURED_CHALLENGE =
        "edge-tee-pixel6-agree-key-20260524";

    string constant PEM_PATH = "test/fixtures/pixel6_strongbox.pem";

    // Google root the GrapheneOS appliance chain terminates at.
    bytes32 constant APPLIANCE_ROOT_FP =
        0x6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0;
    // vbmeta digest of the appliance image (GrapheneOS + baked APK).
    bytes32 constant APPLIANCE_VBH =
        0xa6f60a727d5df935040c54cdd57cd0f57d5cec6eac277586d96b3a8701295a74;
    string constant APPLIANCE_CHALLENGE = "test123";
    string constant APPLIANCE_PEM = "test/fixtures/pixel6a_appliance_yellow.pem";

    function setUp() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        bytes32[] memory roots = new bytes32[](2);
        roots[0] = PIXEL6_ROOT_FP;
        roots[1] = APPLIANCE_ROOT_FP;
        verifier = new AndroidKeyAttestationVerifier(roots, false);
    }

    function _decode(bytes memory proof) internal pure returns (AndroidKeyAttestationVerifier.AndroidProof memory) {
        return abi.decode(proof, (AndroidKeyAttestationVerifier.AndroidProof));
    }

    function _buildProof(string memory challenge) internal returns (bytes memory) {
        return _buildProofFrom(PEM_PATH, challenge);
    }

    function _buildProofFrom(string memory pem, string memory challenge) internal returns (bytes memory) {
        string[] memory inputs = new string[](3);
        inputs[0] = "tools/android_keyattest/build_proof.py";
        inputs[1] = pem;
        inputs[2] = challenge;
        // Run via the project venv where eth_abi + cryptography are installed.
        string[] memory cmd = new string[](2);
        cmd[0] = "python3";
        // Re-pack as a single ffi call: python <args>
        string[] memory full = new string[](inputs.length + 1);
        full[0] = cmd[0];
        for (uint i = 0; i < inputs.length; i++) {
            full[i + 1] = inputs[i];
        }
        return vm.ffi(full);
    }

    function test_VerifyRealPixel6Proof() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        (bytes32 codeId, bytes memory pubkey, bytes memory userData) =
            verifier.verify(proof);

        // codeId is the SHA-256 of the APK signing cert. For our debug-signed
        // edgetee-attest.apk, this is the SHA-256 of the auto-generated
        // androiddebugkey cert. We don't pin the exact value here (it depends
        // on the keystore that built the APK), only that it's non-zero.
        assertTrue(codeId != bytes32(0), "codeId must be non-zero");

        // Leaf pubkey is the SubjectPublicKeyInfo of the per-attestation key,
        // P-256. SPKI is ~91 bytes for a P-256 EC key.
        assertGt(pubkey.length, 50, "pubkey should be present");

        // userData is the challenge bound by the device.
        assertEq(userData, bytes(CAPTURED_CHALLENGE), "userData echoes the challenge");
    }

    function test_RootMustBeAllowlisted() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);

        // Deploy a fresh verifier with NO roots.
        bytes32[] memory none = new bytes32[](0);
        AndroidKeyAttestationVerifier emptyVerifier =
            new AndroidKeyAttestationVerifier(none, false);

        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.RootNotAllowed.selector,
                PIXEL6_ROOT_FP
            )
        );
        emptyVerifier.verify(proof);
    }

    function test_AppAllowlistEnforced() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        // Extract the appCertSha256 by first verifying with the allowlist off,
        // then turn the allowlist on with the wrong hash and confirm it reverts.
        (bytes32 codeId, , ) = verifier.verify(proof);
        verifier.setRequireAppAllowlist(true);
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.AppCertNotAllowed.selector,
                codeId
            )
        );
        verifier.verify(proof);
        // Adding our app cert hash should make it pass again.
        verifier.addAllowedAppCert(codeId);
        verifier.verify(proof);
    }

    // verifiedBootHash of the Pixel 6 fixture (extracted from the leaf extension).
    bytes32 constant PIXEL6_VBH =
        0xcc3c0e4ab69269c69acea5a7c578fa531c3ed0dfcf3594278e632dde38b01bbf;

    function test_VerifyWithBootHash_Match() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        verifier.verifyWithBootHash(proof, PIXEL6_VBH);
    }

    function test_VerifyWithBootHash_Mismatch() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        bytes32 wrongHash = bytes32(uint256(PIXEL6_VBH) ^ 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.VerifiedBootHashMismatch.selector,
                PIXEL6_VBH,
                wrongHash
            )
        );
        verifier.verifyWithBootHash(proof, wrongHash);
    }

    // --- Self-rooted GrapheneOS appliance (yellow / custom AVB key) ---

    function test_Appliance_PlainVerifyRejectsYellow() public {
        bytes memory proof = _buildProofFrom(APPLIANCE_PEM, APPLIANCE_CHALLENGE);
        // The default OEM-rooted path requires Verified (green). Our custom-key
        // appliance is SelfSigned (yellow, state 1) → rejected.
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.VerifiedBootStateRejected.selector,
                uint8(1)
            )
        );
        verifier.verify(proof);
    }

    function test_Appliance_AllowlistedBootHashVerifies() public {
        bytes memory proof = _buildProofFrom(APPLIANCE_PEM, APPLIANCE_CHALLENGE);
        // Not yet allow-listed → reverts.
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.BootHashNotAllowed.selector,
                APPLIANCE_VBH
            )
        );
        verifier.verifyAllowlisted(proof);

        // Allow-list the image digest → verifies, and codeId IS that digest
        // (the OS+app image identity, covering the baked-in APK via dm-verity).
        verifier.addAllowedBootHash(APPLIANCE_VBH);
        (bytes32 codeId, bytes memory pubkey, bytes memory userData) =
            verifier.verifyAllowlisted(proof);
        assertEq(codeId, APPLIANCE_VBH, "codeId is the vbmeta digest");
        assertGt(pubkey.length, 50, "leaf pubkey present");
        assertEq(userData, bytes(APPLIANCE_CHALLENGE), "challenge echoed");
    }

    function test_Appliance_DirectBootHashPinVerifies() public {
        bytes memory proof = _buildProofFrom(APPLIANCE_PEM, APPLIANCE_CHALLENGE);
        (bytes32 codeId,,) = verifier.verifyWithBootHash(proof, APPLIANCE_VBH);
        assertEq(codeId, APPLIANCE_VBH, "pinned digest returned as codeId");
    }

    function test_MinOsPatchLevelEnforced() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        // Pixel 6 patch from this capture was 2026-04-05 → osPatchLevel = 202604.
        verifier.setMinOsPatchLevel(202604);
        verifier.verify(proof);

        // Bump above the device's patch → should revert.
        verifier.setMinOsPatchLevel(202612);
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.OsPatchLevelTooLow.selector,
                202604,
                202612
            )
        );
        verifier.verify(proof);
    }

    // --- On-chain chain-signature verification ---

    function test_TamperedLinkSignatureRejected() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        // Last byte of a DER cert is the last byte of its signature (s for ECDSA).
        p.certs[1][p.certs[1].length - 1] ^= 0x01;
        vm.expectRevert(abi.encodeWithSelector(AndroidKeyAttestationVerifier.BadChain.selector, 1));
        verifier.verify(abi.encode(p));
    }

    function test_TamperedLeafSignatureRejected() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        p.certs[0][p.certs[0].length - 1] ^= 0x01;
        vm.expectRevert(abi.encodeWithSelector(AndroidKeyAttestationVerifier.BadChain.selector, 0));
        verifier.verify(abi.encode(p));
    }

    function test_ChallengeMismatchRejected() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        p.challenge = "edge-tee-pixel6-agree-key-20260525";
        vm.expectRevert(AndroidKeyAttestationVerifier.ChallengeMismatch.selector);
        verifier.verify(abi.encode(p));
    }

    function test_ParsedFieldsMustMatchLeaf() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        p.parsed.osPatchLevel = 209912;
        vm.expectRevert(AndroidKeyAttestationVerifier.ParsedMismatch.selector);
        verifier.verify(abi.encode(p));

        p = _decode(_buildProof(CAPTURED_CHALLENGE));
        p.parsed.verifiedBootHash = bytes32(uint256(PIXEL6_VBH) ^ 1);
        vm.expectRevert(AndroidKeyAttestationVerifier.ParsedMismatch.selector);
        verifier.verify(abi.encode(p));

        p = _decode(_buildProof(CAPTURED_CHALLENGE));
        p.parsed.leafPubkey[10] ^= 0x01;
        vm.expectRevert(AndroidKeyAttestationVerifier.ParsedMismatch.selector);
        verifier.verify(abi.encode(p));
    }

    function test_RootSwappedForForeignSelfSigned() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        AndroidKeyAttestationVerifier.AndroidProof memory q =
            _decode(_buildProofFrom(APPLIANCE_PEM, APPLIANCE_CHALLENGE));
        p.certs[3] = q.certs[4];

        bytes32[] memory roots = new bytes32[](1);
        roots[0] = PIXEL6_ROOT_FP;
        AndroidKeyAttestationVerifier pinned = new AndroidKeyAttestationVerifier(roots, false);
        vm.expectRevert(
            abi.encodeWithSelector(AndroidKeyAttestationVerifier.RootNotAllowed.selector, APPLIANCE_ROOT_FP)
        );
        pinned.verify(abi.encode(p));

        // Even with that root pinned too, the RSA-signed intermediate cannot chain to a P-384 root.
        vm.expectRevert(
            abi.encodeWithSelector(
                AndroidKeyAttestationVerifier.UnsupportedLink.selector,
                2,
                X509.SigAlgo.RsaPkcs1v15Sha256,
                X509.PubkeyAlgo.EcdsaP384
            )
        );
        verifier.verify(abi.encode(p));
    }

    function test_ChainTooShort() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        bytes[] memory one = new bytes[](1);
        one[0] = p.certs[3];
        p.certs = one;
        vm.expectRevert(AndroidKeyAttestationVerifier.ChainTooShort.selector);
        verifier.verify(abi.encode(p));
    }

    // --- Gas ---

    function test_GasReport() public {
        bytes memory proof = _buildProof(CAPTURED_CHALLENGE);
        uint256 g0 = gasleft();
        verifier.verify(proof);
        console2.log("verify() pixel6_strongbox (P256+P384/SHA256+RSA):", g0 - gasleft());

        g0 = gasleft();
        verifier.verifyAndCache(proof);
        console2.log("verifyAndCache() pixel6_strongbox, cold:", g0 - gasleft());
        g0 = gasleft();
        verifier.verifyAndCache(proof);
        console2.log("verifyAndCache() pixel6_strongbox, warm:", g0 - gasleft());
        g0 = gasleft();
        verifier.verify(proof);
        console2.log("verify() pixel6_strongbox after cache:", g0 - gasleft());

        proof = _buildProofFrom(APPLIANCE_PEM, APPLIANCE_CHALLENGE);
        verifier.addAllowedBootHash(APPLIANCE_VBH);
        g0 = gasleft();
        verifier.verifyAllowlisted(proof);
        console2.log("verifyAllowlisted() pixel6a_appliance_yellow (2xP256+2xP384/SHA384):", g0 - gasleft());

        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(proof);
        for (uint256 i = 1; i + 1 < p.certs.length; i++) {
            g0 = gasleft();
            verifier.cacheLink(p.certs[i], p.certs[i + 1]);
            console2.log("cacheLink() appliance link", i, g0 - gasleft());
        }
        g0 = gasleft();
        verifier.verifyAllowlisted(proof);
        console2.log("verifyAllowlisted() pixel6a_appliance_yellow after cacheLink:", g0 - gasleft());
    }

    function test_CacheLinkRejectsBadLink() public {
        AndroidKeyAttestationVerifier.AndroidProof memory p = _decode(_buildProof(CAPTURED_CHALLENGE));
        vm.expectRevert(abi.encodeWithSelector(AndroidKeyAttestationVerifier.BadChain.selector, 0));
        verifier.cacheLink(p.certs[0], p.certs[2]);
        assertEq(verifier.linkCache(keccak256(p.certs[0])), bytes32(0));
    }
}
