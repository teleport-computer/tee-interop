#!/usr/bin/env python3
"""Verify an Android Key Attestation cert chain against Google's published roots.

Vendored from edge-tee/pixel-attest/verifier/verify.py for verify_capture.py, which needs
this module's return shapes (base64 challenge, attestationApplicationId.packages[]) rather
than tools/android_keyattest/verify.py's. Roots are shared with that tool.

Usage:
    verify_keyattest.py <chain.pem>

Outputs the parsed Android Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
including verifiedBootState, deviceLocked, attestationChallenge, etc.
"""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

KEY_ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")

SECURITY_LEVEL = {0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}
VERIFIED_BOOT_STATE = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}

GOOGLE_ROOTS_JSON = Path(__file__).resolve().parents[1] / "android_keyattest" / "roots.json"


def load_chain(path: Path) -> list[x509.Certificate]:
    pem_text = path.read_text()
    blocks, cur = [], []
    for line in pem_text.splitlines():
        cur.append(line)
        if line.startswith("-----END CERTIFICATE"):
            blocks.append("\n".join(cur))
            cur = []
    return [x509.load_pem_x509_certificate(b.encode()) for b in blocks]


def load_google_roots() -> list[x509.Certificate]:
    roots_pems = json.loads(GOOGLE_ROOTS_JSON.read_text())
    return [x509.load_pem_x509_certificate(r.encode()) for r in roots_pems]


def verify_chain(chain: list[x509.Certificate], roots: list[x509.Certificate]) -> str:
    """Verify chain[i] is signed by chain[i+1]; chain[-1] is signed by some root."""
    for i in range(len(chain) - 1):
        verify_signed_by(chain[i], chain[i + 1])
    # Top of chain must be signed by one of the published roots
    last = chain[-1]
    for r in roots:
        try:
            verify_signed_by(last, r)
            return r.subject.rfc4514_string()
        except Exception:
            continue
    raise SystemExit("chain top is not signed by any Google attestation root")


def verify_signed_by(child: x509.Certificate, parent: x509.Certificate) -> None:
    pub = parent.public_key()
    sig = child.signature
    tbs = child.tbs_certificate_bytes
    algo = child.signature_hash_algorithm
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig, tbs, padding.PKCS1v15(), algo)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(sig, tbs, ec.ECDSA(algo))
    else:
        raise SystemExit(f"unsupported pubkey type {type(pub).__name__}")


def _parse_length(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    n = first & 0x7F
    length = int.from_bytes(data[offset:offset + n], "big")
    return length, offset + n


def _walk_tlvs(data: bytes):
    """Yield (tag_class, constructed, tag_number, value_bytes) tuples for the
    top-level TLVs in a DER blob."""
    offset = 0
    while offset < len(data):
        first = data[offset]
        offset += 1
        tag_class = (first >> 6) & 0x3
        constructed = bool((first >> 5) & 0x1)
        tag_number = first & 0x1F
        if tag_number == 0x1F:  # multi-byte tag
            tag_number = 0
            while True:
                b = data[offset]; offset += 1
                tag_number = (tag_number << 7) | (b & 0x7F)
                if not (b & 0x80):
                    break
        length, offset = _parse_length(data, offset)
        yield tag_class, constructed, tag_number, data[offset:offset + length]
        offset += length


TAG_MAP = {
    # Canonical from android/keyattestation/src/main/kotlin/Extension.kt
    1: "purpose", 2: "algorithm", 3: "keySize", 4: "blockMode", 5: "digest",
    6: "padding", 10: "ecCurve", 11: "mlDsaVariant",
    200: "rsaPublicExponent", 203: "rsaOaepMgfDigest",
    400: "activeDateTime", 401: "originationExpireDateTime",
    402: "usageExpireDateTime",
    503: "noAuthRequired", 504: "userAuthType", 505: "authTimeout",
    506: "allowWhileOnBody", 507: "trustedUserPresenceRequired",
    509: "unlockedDeviceRequired",
    701: "creationDateTime", 702: "origin", 703: "rollbackResistant",
    704: "rootOfTrust", 705: "osVersion", 706: "osPatchLevel",
    709: "attestationApplicationId",
    710: "attestationIdBrand", 711: "attestationIdDevice",
    712: "attestationIdProduct", 713: "attestationIdSerial",
    714: "attestationIdImei", 715: "attestationIdMeid",
    716: "attestationIdManufacturer", 717: "attestationIdModel",
    718: "vendorPatchLevel", 719: "bootPatchLevel",
    723: "attestationIdSecondImei", 724: "moduleHash",
}


def parse_attestation_application_id(octet: bytes) -> dict:
    """Decode the DER AttestationApplicationId carried by tag 709.

    SEQUENCE { packageInfos SET OF SEQUENCE { name OCTET_STRING, version INT },
               signatureDigests SET OF OCTET_STRING }
    The digests are SHA-256 over each signing certificate's DER.
    """
    body = list(_walk_tlvs(octet))[0][3]
    pkg_set, sig_set = list(_walk_tlvs(body))
    packages = []
    for _, _, _, rec in _walk_tlvs(pkg_set[3]):
        name, version = list(_walk_tlvs(rec))
        packages.append({"name": name[3].decode(),
                         "version": int.from_bytes(version[3], "big") if version[3] else 0})
    digests = [d.hex() for _, _, _, d in _walk_tlvs(sig_set[3])]
    return {"packages": packages, "signatureDigests": digests}


def parse_authlist(authlist_bytes: bytes) -> dict:
    """Decode an AuthorizationList SEQUENCE body (without outer SEQ header) by walking tagged TLVs."""
    out = {}
    for tag_class, constructed, tag_number, value in _walk_tlvs(authlist_bytes):
        if tag_class != 2:  # context-specific
            continue
        name = TAG_MAP.get(tag_number, f"tag{tag_number}")
        # value is [tag] EXPLICIT <inner>; walk one more TLV inside
        inner = list(_walk_tlvs(value))
        if not inner:
            out[name] = True  # NULL or empty boolean-true marker
            continue
        _, _, inner_tag, inner_val = inner[0]
        if name == "attestationApplicationId":
            out[name] = parse_attestation_application_id(inner_val)
        elif name == "rootOfTrust":
            # SEQUENCE { OCTET_STRING, BOOLEAN, ENUMERATED, OCTET_STRING }
            rot_parts = list(_walk_tlvs(inner_val))
            out[name] = {
                "verifiedBootKey": base64.b64encode(rot_parts[0][3]).decode(),
                "deviceLocked": bool(rot_parts[1][3][0]),
                "verifiedBootState": VERIFIED_BOOT_STATE.get(rot_parts[2][3][0], "?"),
                "verifiedBootHash": base64.b64encode(rot_parts[3][3]).decode(),
            }
        elif inner_tag == 5:   # NULL — Android convention for "boolean true marker"
            out[name] = True
        elif inner_tag == 2:   # INTEGER
            out[name] = int.from_bytes(inner_val, "big", signed=True) if inner_val else 0
        elif inner_tag == 4:   # OCTET STRING — try to decode as UTF-8 for ID fields
            try:
                s = inner_val.decode("utf-8")
                if s.isprintable():
                    out[name] = s
                    continue
            except UnicodeDecodeError:
                pass
            out[name] = base64.b64encode(inner_val).decode()
        elif inner_tag == 1:   # BOOLEAN
            out[name] = bool(inner_val[0]) if inner_val else False
        elif inner_tag == 17:  # SET OF
            out[name] = [int.from_bytes(v, "big") for _, _, _, v in _walk_tlvs(inner_val)]
        elif inner_tag == 16:  # SEQUENCE (e.g. attestationApplicationId)
            out[name] = f"<SEQUENCE, {len(inner_val)} bytes>"
        else:
            out[name] = f"<tag={inner_tag}, {len(inner_val)} bytes>"
    return out


def parse_attestation_ext(cert: x509.Certificate) -> dict:
    ext = cert.extensions.get_extension_for_oid(KEY_ATTESTATION_OID)
    raw = ext.value.value  # raw bytes (the extnValue OCTET STRING contents)
    # The contents are a DER-encoded SEQUENCE. Strip the outer SEQUENCE header.
    outer = list(_walk_tlvs(raw))
    assert len(outer) == 1 and outer[0][2] == 16, "expected outer SEQUENCE"
    body = outer[0][3]
    fields = list(_walk_tlvs(body))
    # Order: INTEGER, ENUMERATED, INTEGER, ENUMERATED, OCTET_STRING, OCTET_STRING, SEQUENCE, SEQUENCE
    return {
        "attestationVersion": int.from_bytes(fields[0][3], "big"),
        "attestationSecurityLevel": SECURITY_LEVEL.get(fields[1][3][0], "?"),
        "keyMintVersion": int.from_bytes(fields[2][3], "big"),
        "keyMintSecurityLevel": SECURITY_LEVEL.get(fields[3][3][0], "?"),
        "attestationChallenge": base64.b64encode(fields[4][3]).decode(),
        "uniqueId": base64.b64encode(fields[5][3]).decode(),
        "softwareEnforced": parse_authlist(fields[6][3]),
        "hardwareEnforced": parse_authlist(fields[7][3]),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("chain", type=Path, help="PEM file containing the full attestation chain (leaf first)")
    ap.add_argument("--challenge", help="Expected attestation challenge (base64); fail if mismatch")
    ap.add_argument("--require-strongbox", action="store_true", help="require StrongBox security level")
    ap.add_argument("--require-verified-boot", action="store_true", help="require verifiedBootState=Verified or SelfSigned (locked bootloader)")
    ap.add_argument("--expect-vbhash", help="require this exact verifiedBootHash (base64); pins the OS image")
    ap.add_argument("--expect-apkhash", help="require this APK SHA-256 (hex); verify it is bound into the attestation challenge")
    ap.add_argument("--challenge-nonce", help="nonce sent to the service (required with --expect-apkhash to verify challenge binding)")
    ap.add_argument("--expect-package", help="require this package name in attestationApplicationId")
    ap.add_argument("--expect-signer", help="require this signing-cert SHA-256 (hex) in attestationApplicationId")
    args = ap.parse_args()

    chain = load_chain(args.chain)
    roots = load_google_roots()
    print(f"loaded {len(chain)} certs in chain, {len(roots)} Google roots")

    matched_root = verify_chain(chain, roots)
    print(f"chain verified against root: {matched_root}")

    attest = parse_attestation_ext(chain[0])
    print(json.dumps(attest, indent=2))

    failures = []
    if args.expect_apkhash:
        if not args.challenge_nonce:
            raise SystemExit("--challenge-nonce required with --expect-apkhash")
        nonce_bytes = args.challenge_nonce.encode("utf-8")
        apk_hash_bytes = bytes.fromhex(args.expect_apkhash)
        expected_cert_challenge = base64.b64encode(
            hashlib.sha256(nonce_bytes + apk_hash_bytes).digest()
        ).decode()
        if attest["attestationChallenge"] != expected_cert_challenge:
            failures.append(
                f"apk_hash not bound in challenge: cert has {attest['attestationChallenge']}, "
                f"expected SHA256({args.challenge_nonce!r} || {args.expect_apkhash})"
            )
    if args.challenge and attest["attestationChallenge"] != args.challenge:
        failures.append(f"challenge mismatch: got {attest['attestationChallenge']}, want {args.challenge}")
    if args.require_strongbox and attest["attestationSecurityLevel"] != "StrongBox":
        failures.append(f"not StrongBox (got {attest['attestationSecurityLevel']})")
    rot = attest["hardwareEnforced"].get("rootOfTrust", {})
    if args.require_verified_boot:
        if rot.get("verifiedBootState") not in ("Verified", "SelfSigned"):
            failures.append(f"verifiedBootState not locked (got {rot.get('verifiedBootState')})")
        if not rot.get("deviceLocked"):
            failures.append("deviceLocked != True")
    if args.expect_vbhash and rot.get("verifiedBootHash") != args.expect_vbhash:
        failures.append(f"verifiedBootHash mismatch: got {rot.get('verifiedBootHash')}, want {args.expect_vbhash}")
    if args.expect_package or args.expect_signer:
        aaid = attest["softwareEnforced"].get("attestationApplicationId") or {}
        pkgs = [p["name"] for p in aaid.get("packages", [])]
        digs = [d.lower() for d in aaid.get("signatureDigests", [])]
        if args.expect_package and args.expect_package not in pkgs:
            failures.append(f"package mismatch: got {pkgs}, want {args.expect_package}")
        if args.expect_signer and args.expect_signer.lower() not in digs:
            failures.append(f"signer mismatch: got {digs}, want {args.expect_signer}")

    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
