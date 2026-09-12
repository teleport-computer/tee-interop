// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IVerifier} from "./IVerifier.sol";
import {X509} from "./lib/X509.sol";
import {P256} from "./lib/P256.sol";
import {P384} from "./lib/P384.sol";
import {RsaVerify} from "./lib/RsaVerify.sol";
import {Sha384} from "./lib/Sha384.sol";
import {AndroidAttest} from "./lib/AndroidAttest.sol";

/// @title AndroidKeyAttestationVerifier
/// @notice IVerifier adapter for Android Key Attestation (Pixel 6+ Titan M2 / StrongBox).
///
/// The proof is the device-produced cert chain (leaf with attestation extension,
/// intermediates, root) plus the host's parse of the extension. The verifier:
///   1. Requires the top cert to be an owner-pinned Google attestation root.
///   2. Parses the leaf's Android Key Attestation extension
///      (OID 1.3.6.1.4.1.11129.2.1.17) on-chain and requires the host's parse
///      to match it exactly.
///   3. Enforces policy: verifiedBootState == Verified, deviceLocked == true.
///   4. Verifies every chain link's signature on-chain
///      (ECDSA-P256/SHA-256, ECDSA-P384/SHA-256 or SHA-384, RSA-4096 PKCS#1v1.5/SHA-256).
///   5. Returns:
///        codeId   = sha256 of attestationApplicationId.signingCert     (identifies the app)
///        pubkey   = leaf's SubjectPublicKeyInfo                        (the per-node key)
///        userData = the attestation challenge                          (replay-protection)
contract AndroidKeyAttestationVerifier is IVerifier {
    /// RIP-7212 secp256r1 verification precompile.
    address constant P256_VERIFY = address(0x100);

    /// SHA-256 fingerprint of each pinned Google attestation root certificate.
    /// Pinned in storage so the owner can rotate as Google rotates roots.
    mapping(bytes32 => bool) public allowedRootFingerprints;

    /// Optional allow-list of app signing-cert SHA-256s. If `requireAppAllowlist`
    /// is true, only proofs whose attestationApplicationId.signingCert matches
    /// an entry here will verify. Useful for pinning a specific signed APK.
    mapping(bytes32 => bool) public allowedAppCertHashes;
    bool public requireAppAllowlist;

    /// Minimum osPatchLevel (YYYYMM) the proof must declare. 0 disables.
    uint32 public minOsPatchLevel;

    /// Allow-list of accepted AVB vbmeta digests (verifiedBootHash). Each entry
    /// is the measurement of one exact OS+app image. Like an MRENCLAVE set: the
    /// owner adds the next image's digest before a rollout and retires the old
    /// one afterwards, so multiple legitimate versions can be live at once.
    mapping(bytes32 => bool) public allowedBootHashes;

    /// keccak256(child DER) → keccak256(parent DER) for chain links whose
    /// signature has already been verified on-chain. Records only the fact
    /// "child is validly signed by parent"; root pinning and the leaf link are
    /// re-checked on every proof, so anyone may populate it.
    mapping(bytes32 => bytes32) public linkCache;

    address public owner;

    /// When true this is an explicitly-marked TESTNET instance: it still runs
    /// the full validation path (genuine chain, StrongBox, challenge binding,
    /// verifiedBootHash) but RECORDS an unlocked / non-green boot state instead
    /// of reverting. The true posture is packed into the returned userData so
    /// the on-chain member record cannot be mistaken for a locked device.
    /// A production instance sets this false and rejects unlocked devices.
    bool public immutable testnetMode;

    struct AndroidProof {
        /// The full cert chain, leaf-first. Each entry is the DER encoding
        /// of one X.509 certificate. `certs[0]` is the leaf carrying the
        /// Android Key Attestation extension.
        bytes[] certs;
        /// The challenge bytes that the verifier expects to find at
        /// `KeyDescription.attestationChallenge` in the leaf's extension.
        bytes challenge;
        /// Host-side parse of the leaf's KeyDescription. Must equal the
        /// on-chain parse of `certs[0]` field for field, else the proof reverts.
        ParsedKeyDescription parsed;
    }

    /// Subset of the Android KeyDescription struct needed for policy decisions.
    /// Names match the AOSP spec at
    /// https://source.android.com/docs/security/features/keystore/attestation
    struct ParsedKeyDescription {
        /// 0 = Software, 1 = TrustedEnvironment, 2 = StrongBox.
        uint8 attestationSecurityLevel;
        /// Same encoding as above; should equal attestationSecurityLevel
        /// for hardware-backed keys.
        uint8 keyMintSecurityLevel;
        /// 0 = Verified, 1 = SelfSigned, 2 = Unverified, 3 = Failed.
        uint8 verifiedBootState;
        bool deviceLocked;
        /// First 32 bytes of the verifiedBootHash (full digest of the AVB
        /// vbmeta partition tree). Useful for code-identity policy.
        bytes32 verifiedBootHash;
        /// Boot-key AVB pinned in the leaf — empty / zero for Google root key.
        bytes32 verifiedBootKey;
        /// sha256 of the package signing cert (taken from
        /// attestationApplicationId.signature_digests[0]).
        bytes32 appCertSha256;
        /// YYYYMM packed into a uint32 (e.g. 202604).
        uint32 osPatchLevel;
        /// Leaf's SubjectPublicKeyInfo, DER-encoded.
        bytes leafPubkey;
    }

    event RootAllowed(bytes32 indexed sha256Fingerprint);
    event RootRemoved(bytes32 indexed sha256Fingerprint);
    event AppCertAllowed(bytes32 indexed certSha256);
    event AppCertRemoved(bytes32 indexed certSha256);
    event AppAllowlistToggled(bool required);
    event MinOsPatchLevelSet(uint32 level);
    event BootHashAllowed(bytes32 indexed verifiedBootHash);
    event BootHashRemoved(bytes32 indexed verifiedBootHash);

    error NotOwner();
    error ChainTooShort();
    error RootNotAllowed(bytes32 sha256Fingerprint);
    error BadChain(uint256 link);
    error UnsupportedLink(uint256 link, X509.SigAlgo sig, X509.PubkeyAlgo key);
    error ParsedMismatch();
    error VerifiedBootStateRejected(uint8 state);
    error DeviceNotLocked();
    error AppCertNotAllowed(bytes32 certSha256);
    error OsPatchLevelTooLow(uint32 got, uint32 want);
    error ChallengeMismatch();
    error VerifiedBootHashMismatch(bytes32 got, bytes32 want);
    error BootHashNotAllowed(bytes32 verifiedBootHash);

    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }

    constructor(bytes32[] memory initialRoots, bool _testnetMode) {
        owner = msg.sender;
        testnetMode = _testnetMode;
        for (uint256 i = 0; i < initialRoots.length; i++) {
            allowedRootFingerprints[initialRoots[i]] = true;
            emit RootAllowed(initialRoots[i]);
        }
    }

    // --- Admin ---

    function addRoot(bytes32 sha256Fingerprint) external onlyOwner {
        allowedRootFingerprints[sha256Fingerprint] = true;
        emit RootAllowed(sha256Fingerprint);
    }

    function removeRoot(bytes32 sha256Fingerprint) external onlyOwner {
        allowedRootFingerprints[sha256Fingerprint] = false;
        emit RootRemoved(sha256Fingerprint);
    }

    function addAllowedAppCert(bytes32 certSha256) external onlyOwner {
        allowedAppCertHashes[certSha256] = true;
        emit AppCertAllowed(certSha256);
    }

    function removeAllowedAppCert(bytes32 certSha256) external onlyOwner {
        allowedAppCertHashes[certSha256] = false;
        emit AppCertRemoved(certSha256);
    }

    function setRequireAppAllowlist(bool required) external onlyOwner {
        requireAppAllowlist = required;
        emit AppAllowlistToggled(required);
    }

    function setMinOsPatchLevel(uint32 level) external onlyOwner {
        minOsPatchLevel = level;
        emit MinOsPatchLevelSet(level);
    }

    function addAllowedBootHash(bytes32 verifiedBootHash) external onlyOwner {
        allowedBootHashes[verifiedBootHash] = true;
        emit BootHashAllowed(verifiedBootHash);
    }

    function removeAllowedBootHash(bytes32 verifiedBootHash) external onlyOwner {
        allowedBootHashes[verifiedBootHash] = false;
        emit BootHashRemoved(verifiedBootHash);
    }

    // --- IVerifier ---

    function verify(bytes calldata proof)
        external
        view
        override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        return _verifyProof(proof, bytes32(0));
    }

    /// @notice `verify()` plus caching of every intermediate link, so later
    /// proofs under the same intermediates pay only for the leaf link.
    function verifyAndCache(bytes calldata proof)
        external
        override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        (codeId, pubkey, userData) = _verifyProof(proof, bytes32(0));
        bytes[] memory certs = abi.decode(proof, (AndroidProof)).certs;
        for (uint256 i = 1; i + 1 < certs.length; i++) {
            linkCache[keccak256(certs[i])] = keccak256(certs[i + 1]);
        }
    }

    /// @notice Verify and cache a single link, for chains too expensive to
    /// cache in one transaction.
    function cacheLink(bytes calldata child, bytes calldata parent) external {
        if (!_verifyLink(0, child, parent)) revert BadChain(0);
        linkCache[keccak256(child)] = keccak256(parent);
    }

    /// @notice Pin the exact OS image. `expectedVerifiedBootHash` is the AVB
    /// vbmeta digest; via dm-verity it covers the whole system partition,
    /// including an app baked into /system/priv-app. A device flashed with a
    /// custom AVB key reports SelfSigned (yellow) boot state — so this path
    /// accepts yellow and derives all trust from the pinned digest, not from
    /// Google's factory key. The returned codeId is the vbmeta digest itself:
    /// the identity of the OS+app image actually measured by Titan M2.
    function verifyWithBootHash(bytes calldata proof, bytes32 expectedVerifiedBootHash)
        external
        view
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        if (expectedVerifiedBootHash == bytes32(0)) revert VerifiedBootHashMismatch(bytes32(0), bytes32(0));
        return _verifyProof(proof, expectedVerifiedBootHash);
    }

    /// @notice Self-rooted appliance path against the owner-maintained allow-list.
    /// The proof's verifiedBootHash must be a currently-allowed image digest.
    /// Returns codeId = the matched vbmeta digest (the OS+app code identity).
    function verifyAllowlisted(bytes calldata proof)
        external
        view
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        bytes32 vbh = abi.decode(proof, (AndroidProof)).parsed.verifiedBootHash;
        if (!allowedBootHashes[vbh]) revert BootHashNotAllowed(vbh);
        return _verifyProof(proof, vbh);
    }

    function _verifyProof(bytes calldata proof, bytes32 expectedVerifiedBootHash)
        internal
        view
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        AndroidProof memory p = abi.decode(proof, (AndroidProof));

        if (p.certs.length < 2) revert ChainTooShort();

        bytes32 rootFp = sha256(p.certs[p.certs.length - 1]);
        if (!allowedRootFingerprints[rootFp]) revert RootNotAllowed(rootFp);

        (ParsedKeyDescription memory kd, bytes memory challenge) = _parseLeaf(p.certs[0]);
        if (keccak256(abi.encode(kd)) != keccak256(abi.encode(p.parsed))) revert ParsedMismatch();
        if (keccak256(challenge) != keccak256(p.challenge)) revert ChallengeMismatch();

        if (expectedVerifiedBootHash == bytes32(0)) {
            // OEM-rooted path: require Verified (green) — Google/OEM factory key.
            if (kd.verifiedBootState != 0 && !testnetMode) revert VerifiedBootStateRejected(kd.verifiedBootState);
        } else {
            // Self-rooted appliance path. Trust model is MRENCLAVE, NOT MRSIGNER:
            // the ONLY anchors are deviceLocked (below) + verifiedBootHash on the
            // allow-list. The signing key (verifiedBootKey) is never read — a
            // custom AVB key reports SelfSigned (yellow) and that is fine.
            //
            // NOTE: the verifiedBootState <= 1 line is a VESTIGIAL, redundant
            // guard — deviceLocked == true already implies state is green(0) or
            // yellow(1) (orange/red come with unlocked/failed boots). It is kept
            // only as defense-in-depth and is NOT a trust input; do not read it
            // as "we care which key signed." Dropping it would not weaken the
            // model. Left in to avoid a redeploy; see docs/android for the model.
            if (kd.verifiedBootState > 1 && !testnetMode) revert VerifiedBootStateRejected(kd.verifiedBootState);
            // OS binding is NEVER relaxed: the measured image must match the pin.
            if (kd.verifiedBootHash != expectedVerifiedBootHash) {
                revert VerifiedBootHashMismatch(kd.verifiedBootHash, expectedVerifiedBootHash);
            }
        }
        if (!kd.deviceLocked && !testnetMode) revert DeviceNotLocked();

        if (requireAppAllowlist && !allowedAppCertHashes[kd.appCertSha256]) {
            revert AppCertNotAllowed(kd.appCertSha256);
        }

        if (kd.osPatchLevel < minOsPatchLevel) {
            revert OsPatchLevelTooLow(kd.osPatchLevel, minOsPatchLevel);
        }

        _verifyChain(p.certs);

        // Code identity: the OS+app image digest for the pinned path; the app
        // signing-cert hash for the OEM-rooted path.
        codeId = expectedVerifiedBootHash == bytes32(0) ? kd.appCertSha256 : kd.verifiedBootHash;
        // Production: userData = challenge only. Testnet: also commit the true,
        // possibly-downgraded security posture so the member record is explicit.
        userData = testnetMode
            ? abi.encode(p.challenge, kd.verifiedBootHash, kd.appCertSha256, kd.deviceLocked, kd.verifiedBootState)
            : p.challenge;
        return (codeId, kd.leafPubkey, userData);
    }

    function _parseLeaf(bytes memory leaf)
        private
        pure
        returns (ParsedKeyDescription memory kd, bytes memory challenge)
    {
        AndroidAttest.LeafFields memory lf = AndroidAttest.parseLeaf(leaf);
        kd = ParsedKeyDescription({
            attestationSecurityLevel: lf.attestationSecurityLevel,
            keyMintSecurityLevel: lf.keyMintSecurityLevel,
            verifiedBootState: lf.verifiedBootState,
            deviceLocked: lf.deviceLocked,
            verifiedBootHash: lf.verifiedBootHash,
            verifiedBootKey: lf.verifiedBootKey,
            appCertSha256: lf.appCertSha256,
            osPatchLevel: lf.osPatchLevel,
            leafPubkey: X509.spkiDer(leaf)
        });
        challenge = lf.challenge;
    }

    /// Every link child=certs[i] must be signed by parent=certs[i+1]; the root
    /// itself is trusted by fingerprint only. Cached links are skipped.
    function _verifyChain(bytes[] memory certs) private view {
        for (uint256 i = 0; i + 1 < certs.length; i++) {
            if (linkCache[keccak256(certs[i])] == keccak256(certs[i + 1])) continue;
            if (!_verifyLink(i, certs[i], certs[i + 1])) revert BadChain(i);
        }
    }

    function _verifyLink(uint256 i, bytes memory child, bytes memory parent) private view returns (bool) {
        X509.SigAlgo sig = X509.sigAlgo(child);
        (X509.PubkeyAlgo key, uint256 pkOff,) = X509.spki(parent);
        (uint256 sigOff, uint256 sigLen) = X509.sigContent(child);
        bytes memory tbs = X509.tbs(child);

        if (sig == X509.SigAlgo.RsaPkcs1v15Sha256 && key == X509.PubkeyAlgo.Rsa) {
            (bytes memory m, bytes memory e) = X509.rsaPubkey(parent, pkOff);
            return RsaVerify.pkcs1Sha256(sha256(tbs), X509.rsaSig(child, sigOff, sigLen), e, m);
        }
        if (sig == X509.SigAlgo.EcdsaSha256 && key == X509.PubkeyAlgo.EcdsaP256) {
            (bytes memory r, bytes memory s) = X509.parseEcdsaSig(child, sigOff, sigLen);
            (uint256 x, uint256 y) = X509.ecP256Pubkey(parent, pkOff);
            return P256.verifySignatureAllowMalleability(P256_VERIFY, sha256(tbs), X509.u256(r), X509.u256(s), x, y);
        }
        if (key == X509.PubkeyAlgo.EcdsaP384 && (sig == X509.SigAlgo.EcdsaSha256 || sig == X509.SigAlgo.EcdsaSha384)) {
            (uint256 ehi, uint256 elo) = sig == X509.SigAlgo.EcdsaSha384 ? Sha384.hash(tbs) : (uint256(0), uint256(sha256(tbs)));
            (bytes memory r, bytes memory s) = X509.parseEcdsaSig(child, sigOff, sigLen);
            (uint256 rhi, uint256 rlo) = X509.hilo384(r);
            (uint256 shi, uint256 slo) = X509.hilo384(s);
            (uint256 xhi, uint256 xlo, uint256 yhi, uint256 ylo) = X509.ecP384Pubkey(parent, pkOff);
            return P384.verify(xhi, xlo, yhi, ylo, ehi, elo, rhi, rlo, shi, slo);
        }
        revert UnsupportedLink(i, sig, key);
    }
}
