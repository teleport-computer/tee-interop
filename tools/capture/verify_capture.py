#!/usr/bin/env python3
"""Offline verifier for an attested capture directory.

  verify_capture.py <capture-dir> [expected-challenge]

No network, and no trust in the device that produced the directory. Frame pixels are
hashed from the PNGs on disk, so a swapped frame breaks the chain instead of the
manifest quietly agreeing with itself. transcript.json is a claim to be checked, never
a source of truth.

Mirrors Canon.java / Transcript.java exactly:
  field(b)      = 4-byte big-endian length || b        (strings UTF-8, longs decimal)
  start head    = SHA256(field(DOMAIN) || field(session) || field(t))
  extend(entry) = SHA256(field(head) || field(entry))
  frame entry   = field("frame")  || field(t) || field(PNG bytes)
                  || field(foreground) || field(overlays) || field(accessibility)
                  || field(signer) || field(source)
  action entry  = field("action") || field(t) || field(app_hash) || field(verb) || field(detail)
  gap entry     = field("gap")    || field(t) || field(reason) || field(requested_by)
  blind entry   = field("blind")  || field(t) || field(foreground) || field(why)
  head message  = field(HEAD_DOMAIN) || field(session) || field(challenge) || field(head)
  img link msg  = field(IMG_LINK_DOMAIN) || field(node_pub_der) || field(img_pub_der) || field(vbmeta_digest)

Signature artifacts, when the node key has signed the finished head:
  attestation.json  session, challenge, and the signer's own stated limitation
  head.signed       the canonical head message (recomputed here, never trusted)
  head.sig          raw DER ECDSA signature over it
  chain.pem         the node key's attestation chain, leaf first (image the key was BORN under)
  img_chain.pem     the per-image key's attestation chain (image running NOW)
  link.signed       the canonical node<->img link message, recomputed here, never trusted
  link.sig          node-key signature over it; attestation.json.img carries the pubkeys + digest
Their absence is reported as absence. It is never treated as a pass.

Vendored from edge-tee/pixel-attest/supervisor/tools/verify_capture.py for the claim judge
(.github/workflows/judge_claim.yml). One divergence: upstream only NOTES a missing signature
or img-link file set and still exits 0. Here, once argv[2] (challenge) or argv[3] (running
digest) is given, the corresponding file set is REQUIRED and its absence is a FAIL — the
judge pins both, and a zip of transcript.json + head.txt must not score as a pass.
"""
import base64
import glob
import hashlib
import pathlib
import json
import os
import statistics
import struct
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import verify_keyattest as V

DOMAIN = "edgetee-capture-v1"
HEAD_DOMAIN = "edgetee-capture-head-v1"
IMG_LINK_DOMAIN = "edgetee-img-link-v1"
EXPECT_PACKAGE = "com.edgetee.supervisor"
ATTEST_OID = "1.3.6.1.4.1.11129.2.1.17"


def field(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    elif isinstance(b, int):
        b = str(b).encode("utf-8")
    return struct.pack(">I", len(b)) + b


def canon(*parts):
    return b"".join(field(p) for p in parts)


def sha256(b):
    return hashlib.sha256(b).digest()


def ts(millis):
    return time.strftime("%H:%M:%S", time.localtime(millis / 1000)) + ".%03d" % (millis % 1000)


class Report:
    failed = False

    def check(self, ok, name, detail=""):
        Report.failed |= not ok
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name, "  " + detail if detail else ""))
        return ok

    def require(self, ok, name, detail=""):
        """A precondition. Silent when it holds; per-frame passes would drown the report."""
        return ok or self.check(False, name, detail)

    def note(self, text):
        print("       %s" % text)


rep = Report()


def verify_chain(d, entries):
    print("\n1. Hash chain")
    start = entries[0]
    if not rep.require(start["type"] == "start", "first entry is a start record",
                       "got type=%r" % start["type"]):
        return None, None
    head = sha256(canon(DOMAIN, start["session"], start["t"]))
    rep.check(head.hex() == start["head"], "start head", start["head"][:16] + "...")

    n = 0
    png_ok = 0
    for i, e in enumerate(entries[1:], 1):
        t = e["type"]
        if t == "frame":
            path = os.path.join(d, "frame-%03d.png" % n)
            if not rep.require(os.path.exists(path), "frame file present", path):
                return None, None
            pixels = open(path, "rb").read()
            if sha256(pixels).hex() == e["sha256"]:
                png_ok += 1
            else:
                rep.check(False, "frame-%03d.png matches its recorded sha256" % n)
            if "signer" not in e or "source" not in e:
                if not rep.require(False, "frame carries signer+source (capture format v2)",
                                   "frame %d predates the signer binding" % n):
                    return None, None
            entry = canon("frame", e["t"], pixels, e["foreground"], e["overlay_capable"],
                          e["accessibility"], e["signer"], e["source"])
            n += 1
        elif t == "action":
            entry = canon("action", e["t"], e["by"], e["verb"], e["detail"])
        elif t == "blind":
            # A frame arrived (or failed to arrive) carrying no visible content: a
            # FLAG_SECURE window composites as black, and a null image means the display
            # produced nothing. Recorded rather than skipped, so the transcript never has
            # an interval it cannot account for.
            entry = canon("blind", e["t"], e["foreground"], e["why"])
        elif t == "gap":
            entry = canon("gap", e["t"], e["reason"], e["requested_by"])
        else:
            rep.check(False, "known entry type at index %d" % i, repr(t))
            return None, None
        head = sha256(canon(head, entry))
        if head.hex() != e["head"]:
            rep.check(False, "entry %d (%s) head" % (i, t),
                      "recomputed %s…, transcript claims %s…" % (head.hex()[:16], e["head"][:16]))
            return None, None

    rep.check(True, "all %d entries chain" % len(entries),
              "nothing added, dropped or reordered")

    print("\n2. Frame bytes")
    rep.check(png_ok == n, "%d/%d frame PNGs match their recorded sha256" % (png_ok, n))
    on_disk = glob.glob(os.path.join(d, "frame-*.png"))
    rep.check(len(on_disk) == n, "no unreferenced frame files",
              "%d on disk, %d in transcript" % (len(on_disk), n))
    return head, start["session"]


def verify_head_file(d, head):
    print("\n3. Final head")
    claimed = open(os.path.join(d, "head.txt")).read().strip()
    rep.check(claimed == head.hex(), "head.txt matches the recomputed chain head", head.hex())


def verify_signature(d, head, session, expect_challenge):
    print("\n4. Signature over the head")
    names = ["attestation.json", "head.signed", "head.sig", "chain.pem"]
    present = [n for n in names if os.path.exists(os.path.join(d, n))]
    if not present and expect_challenge is not None:
        rep.check(False, "signature artifacts present",
                  "a challenge was given; none of %s" % ", ".join(names))
        return
    if not present:
        rep.note("ABSENT — none of %s in this directory." % ", ".join(names))
        rep.note("The chain above is self-consistent, but nothing binds it to any device.")
        rep.note("UNVERIFIED: who recorded this, and on what hardware. Not a pass.")
        return
    missing = [n for n in names if n not in present]
    if not rep.check(not missing, "all signature artifacts present",
                     "missing " + ", ".join(missing) if missing else ""):
        return

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives import hashes, serialization

    att = json.load(open(os.path.join(d, "attestation.json")))
    sig = open(os.path.join(d, "head.sig"), "rb").read()
    rep.check(att["domain"] == HEAD_DOMAIN, "signed under the head domain", att["domain"])
    rep.check(att["session"] == session, "attestation names this capture session", session)
    rep.check(att["head"] == head.hex(), "attestation names the recomputed head")
    rep.check(base64.b64decode(att["sig"]) == sig, "attestation.json sig equals head.sig")
    # Verify under the algorithm the signer DECLARES, so a mismatch surfaces here rather
    # than being quietly accommodated by whatever the leaf cert happens to be signed with.
    rep.check(att["alg"] == "SHA256withECDSA", "declared algorithm is SHA256withECDSA",
              att["alg"])

    signed = canon(HEAD_DOMAIN, att["session"], att["challenge"], head)
    rep.check(signed == open(os.path.join(d, "head.signed"), "rb").read(),
              "head.signed on disk equals the recomputed canonical message")

    if expect_challenge is None:
        rep.note("challenge = %r" % att["challenge"])
        rep.note("UNCHECKED: no expected challenge given, so this proves nothing fresh —")
        rep.note("pass the challenge you chose as argv[2] to make the signature evidence of")
        rep.note("liveness rather than of a signature that may predate your interest.")
    else:
        rep.check(att["challenge"] == expect_challenge, "challenge is the one you chose",
                  repr(att["challenge"]))

    chain = x509.load_pem_x509_certificates(open(os.path.join(d, "chain.pem"), "rb").read())
    try:
        chain[0].public_key().verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        ok, why = True, ""
    except Exception as x:
        ok, why = False, type(x).__name__
    rep.check(ok, "leaf key signs the recomputed head message", why)

    # Cryptographic link, not a subject/issuer string comparison: matching DNs are
    # trivially forgeable and prove nothing about who issued what.
    for i in range(len(chain) - 1):
        parent = chain[i + 1].public_key()
        try:
            if isinstance(parent, rsa.RSAPublicKey):
                parent.verify(chain[i].signature, chain[i].tbs_certificate_bytes,
                              padding.PKCS1v15(), chain[i].signature_hash_algorithm)
            else:
                parent.verify(chain[i].signature, chain[i].tbs_certificate_bytes,
                              ec.ECDSA(chain[i].signature_hash_algorithm))
            ok, why = True, ""
        except Exception as x:
            ok, why = False, type(x).__name__
        rep.check(ok, "cert[%d] is signed by cert[%d]" % (i, i + 1), why)

    anchor_to_google(chain, att)


def anchor_to_google(chain, att):
    """Decide whether the signer is a real StrongBox key on a real locked Pixel.

    Without this the whole tool is theatre: anyone can mint an EC key with openssl,
    self-sign a cert carrying an EMPTY attestation extension, sign the verifier's own
    nonce with it, and every other check in this file passes. A present-but-empty OID
    is not an attestation. An unanchored chain is not a chain.
    """
    print("\n   Is the signer a real StrongBox key on a real locked device?")

    roots = V.load_google_roots()
    try:
        root_name = V.verify_chain(chain, roots)
        rep.check(True, "chain is anchored to a published Google attestation root", root_name)
    except BaseException as x:
        rep.check(False, "chain is anchored to a published Google attestation root", str(x))
        rep.note("The signing key is not attested by Google. Everything above describes a")
        rep.note("self-consistent file set that no hardware vouches for.")
        return

    try:
        attest = V.parse_attestation_ext(chain[0])
    except BaseException as x:
        rep.check(False, "leaf carries a parseable key attestation extension", str(x))
        return
    rep.check(True, "leaf carries a parseable key attestation extension " + ATTEST_OID)

    rep.check(attest["attestationSecurityLevel"] == "StrongBox",
              "key lives in StrongBox", attest["attestationSecurityLevel"])

    rot = attest["hardwareEnforced"].get("rootOfTrust", {})
    rep.check(rot.get("verifiedBootState") in ("Verified", "SelfSigned"),
              "device booted a verified image", str(rot.get("verifiedBootState")))
    rep.check(bool(rot.get("deviceLocked")), "bootloader is locked",
              str(rot.get("deviceLocked")))
    rep.note("verifiedBootHash: %s" % rot.get("verifiedBootHash"))
    rep.note("  ^ this is WHICH OS image ran. Compare it to the image you authorised;")
    rep.note("    a locked device running someone else's image is still 'locked'.")

    aaid = attest["softwareEnforced"].get("attestationApplicationId") or {}
    pkgs = [p["name"] for p in aaid.get("packages", [])]
    rep.check(EXPECT_PACKAGE in pkgs,
              "the key belongs to %s" % EXPECT_PACKAGE, str(pkgs))
    rep.note("Without this, any attested key on the device would pass — including one")
    rep.note("minted by a hostile app on the same phone.")

    if att.get("limitation"):
        rep.note("signer states: %s" % att["limitation"])


def report_gaps(entries):
    print("\n5. When the recording was blind")
    frames = [e for e in entries if e["type"] == "frame"]
    blinds = [e for e in entries if e["type"] == "blind"]
    if blinds:
        why = {}
        for b in blinds:
            why[b["why"]] = why.get(b["why"], 0) + 1
        rep.note("%d frame(s) carried no visible content:" % len(blinds))
        for k, v in sorted(why.items()):
            rep.note("  %-34s x%d" % (k, v))
        rep.note("These are recorded, not skipped — the screen was not observed here.")
    gaps = [(i, e) for i, e in enumerate(entries) if e["type"] == "gap"]
    if not gaps:
        print("       No gap records: nothing in the transcript claims capture ever stopped.")
    for i, g in gaps:
        after = next((e for e in entries[i + 1:] if e["type"] == "frame"), None)
        print("       %s  %s" % (ts(g["t"]),
              "blind %.1fs, resumed %s" % ((after["t"] - g["t"]) / 1000, ts(after["t"]))
              if after else "capture ended here; never resumed"))
        print("         reason:       %s" % g["reason"])
        print("         requested by: %s" % g["requested_by"])

    if len(frames) < 3:
        return
    idx = [i for i, e in enumerate(entries) if e["type"] == "frame"]
    deltas = [b["t"] - a["t"] for a, b in zip(frames, frames[1:])]
    median = statistics.median(deltas)
    # A gap record is only worth as much as the assumption that nothing ELSE stalled the
    # capture. Flag long stalls, but only where no gap record sits between the two frames
    # — a stall a gap already explains is accounted for, not unattributed.
    stalls = [(a, b, x) for a, b, i, j, x in
              zip(frames, frames[1:], idx, idx[1:], deltas)
              if x > median * 3 and not any(e["type"] == "gap" for e in entries[i + 1:j])]
    print("       Frame cadence: median %dms across %d frames." % (median, len(frames)))
    if stalls:
        print("       %d stall(s) over %dms that NO gap record accounts for:"
              % (len(stalls), median * 3))
        for a, b, x in stalls:
            print("         %s -> %s  (%.1fs unexplained)" % (ts(a["t"]), ts(b["t"]), x / 1000))
    else:
        print("       No unattributed stalls: every long interval has a gap record.")


def _b64_to_hex(b64s):
    return base64.b64decode(b64s).hex()


def verify_img_link(d, expect_running):
    """Separate 'the key was born under an allowlisted image' from 'an allowlisted image is
    running NOW'. The node key's RootOfTrust is frozen at its first boot and survives OTAs, so
    on its own it proves only the former. The img key is minted UNDER the running image, so its
    RootOfTrust reports what is executing now; the node key signs a link over both public keys.

    Absence is reported as absence: a capture without img artifacts proves nothing about the
    running image, and that is said plainly rather than passed over."""
    print("\n4b. Which image is running NOW (per-image key)")
    names = ["img_chain.pem", "link.signed", "link.sig"]
    att_path = os.path.join(d, "attestation.json")
    att = json.load(open(att_path)) if os.path.exists(att_path) else {}
    present = all(os.path.exists(os.path.join(d, n)) for n in names) and "img" in att
    if not present and expect_running is not None:
        rep.check(False, "img-link artifacts present",
                  "a running digest was given; need %s + attestation.json.img" % ", ".join(names))
        return
    if not present:
        rep.note("ABSENT — no img_chain.pem/link, or attestation.json has no 'img' block.")
        rep.note("The node key attests only the image it was BORN under; nothing here proves")
        rep.note("which image is running now. UNVERIFIED, not a pass. (Pre-img-link capture.)")
        return

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization

    img = att["img"]
    node_chain = x509.load_pem_x509_certificates(open(os.path.join(d, "chain.pem"), "rb").read())
    img_chain = x509.load_pem_x509_certificates(open(os.path.join(d, "img_chain.pem"), "rb").read())
    node_pub = base64.b64decode(img["node_pubkey"])
    img_pub = base64.b64decode(img["img_pubkey"])
    vbhash = img["vbmeta_digest"]
    link_sig = base64.b64decode(img["link_sig"])

    rep.check(img["link_domain"] == IMG_LINK_DOMAIN, "link under the img-link domain",
              img["link_domain"])
    link = canon(IMG_LINK_DOMAIN, node_pub, img_pub, vbhash)
    rep.check(link == open(os.path.join(d, "link.signed"), "rb").read(),
              "link.signed equals the recomputed canonical link message")
    rep.check(link_sig == open(os.path.join(d, "link.sig"), "rb").read(),
              "attestation.json link_sig equals link.sig")

    def der(cert):
        return cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    rep.check(der(node_chain[0]) == node_pub,
              "link's node pubkey is the same key that signed the head")
    rep.check(der(img_chain[0]) == img_pub, "link's img pubkey is img_chain's leaf")

    try:
        node_chain[0].public_key().verify(link_sig, link, ec.ECDSA(hashes.SHA256()))
        ok, why = True, ""
    except Exception as x:
        ok, why = False, type(x).__name__
    rep.check(ok, "node key signs the node<->img link", why)

    # The img chain must itself be a real StrongBox chain, or its RootOfTrust is just a claim.
    try:
        root_name = V.verify_chain(img_chain, V.load_google_roots())
        rep.check(True, "img chain anchored to a published Google root", root_name)
    except BaseException as x:
        rep.check(False, "img chain anchored to a published Google root", str(x))
        return
    img_attest = V.parse_attestation_ext(img_chain[0])
    rep.check(img_attest["attestationSecurityLevel"] == "StrongBox",
              "img key lives in StrongBox", img_attest["attestationSecurityLevel"])

    img_rot = img_attest["hardwareEnforced"].get("rootOfTrust", {})
    img_vbh = _b64_to_hex(img_rot.get("verifiedBootHash", ""))
    node_attest = V.parse_attestation_ext(node_chain[0])
    node_vbh = _b64_to_hex(node_attest["hardwareEnforced"].get("rootOfTrust", {}).get(
        "verifiedBootHash", ""))

    rep.check(img_vbh == vbhash, "img RootOfTrust digest equals the linked digest", img_vbh)
    rep.check(_b64_to_hex(img_attest["attestationChallenge"]) == vbhash,
              "img key's attestation challenge burns in the running digest")
    if expect_running is not None:
        rep.check(img_vbh == expect_running, "running image is the one you expect", img_vbh)
    else:
        rep.note("UNCHECKED running image: pass the expected digest as argv[3] to pin it.")

    rep.note("node key born under : %s" % node_vbh)
    rep.note("img key proves NOW  : %s   (StrongBox, this-boot)" % img_vbh)
    if node_vbh != img_vbh:
        rep.note("These differ — the node key predates the running image (e.g. survived an OTA).")
        rep.note("The link is what lets you trust the img digest despite the stale node cert.")


def report_provenance(entries):
    print("\n5b. What the pixels were signed by")
    seen = {}
    for f in (e for e in entries if e["type"] == "frame"):
        k = (f.get("foreground", "?"), f.get("source", "?"), f.get("signer", "?"))
        seen[k] = seen.get(k, 0) + 1
    for (fg, src, sig), n in sorted(seen.items(), key=lambda kv: -kv[1]):
        print("       %s  (%d frame%s)" % (fg, n, "" if n == 1 else "s"))
        print("         install source: %s" % src)
        print("         signer sha256:  %s" % sig)
    rep.note("This binds the on-screen app's SIGNING KEY, not merely its package name.")
    rep.note("To trust WHICH app this was, compare 'signer sha256' to that app's known cert.")
    rep.note("A /data app is not covered by verifiedBootHash — its signer is the only anchor.")


def main():
    d = sys.argv[1]
    expect_challenge = sys.argv[2] if len(sys.argv) > 2 else None
    expect_running = sys.argv[3] if len(sys.argv) > 3 else None
    doc = json.load(open(os.path.join(d, "transcript.json")))
    entries = doc["entries"]

    print("Capture: %s" % os.path.abspath(d))
    print("Domain:  %s" % doc["domain"])
    print("Entries: %d (%d frames)"
          % (len(entries), sum(1 for e in entries if e["type"] == "frame")))
    if doc["domain"] != DOMAIN:
        rep.check(False, "domain is %s" % DOMAIN, "got %r" % doc["domain"])
        sys.exit(1)

    head, session = verify_chain(d, entries)
    if head is None:
        print("\nVERDICT: FAIL — the chain is broken. Nothing below it would mean anything.")
        sys.exit(1)
    verify_head_file(d, head)
    verify_signature(d, head, session, expect_challenge)
    verify_img_link(d, expect_running)

    report_gaps(entries)
    report_provenance(entries)
    print("\n6. Verdict")
    print("  %s" % ("FAIL — this recording is not evidence."
                    if Report.failed else
                    "PASS — every check recomputed from the files in this directory."))
    sys.exit(1 if Report.failed else 0)


main()
