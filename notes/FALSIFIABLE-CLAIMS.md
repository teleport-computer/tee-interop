# Falsifiable claims

`THREAT-MODEL.md` says what the design protects against in prose. This file states the
same things as claims someone can try to break, each with the inputs they get, the keys
they hold, and what counts as a win. A claim with no public attempt against it is a claim,
not a result. Attempts go in an issue titled `Cn: <what you tried>`; judged results get
linked here.

Form:

- **Public inputs** — everything the solver is given.
- **Adversary holds / does not hold** — keys and access, stated explicitly. This is where
  bugs hide: C1 was found by writing this line down.
- **Claim** — one sentence, negated by a concrete artifact.
- **Win** — the artifact and the check that accepts it.
- **Judge** — who or what runs the check today.

---

## C1 — `codeId` = vbmeta digest identifies the supervisor code (Pixel 6a appliance)

**Status: open.** AOSP baseline confirmed 2026-09-12 on an API-34 userdebug emulator: a same-signer APK with the same versionCode installs over the `/system/priv-app` copy (`adb install -r` → Success), `codePath` moves to `/data/app/…`, `UPDATED_SYSTEM_APP` is set, the appId is unchanged and its keystore rows remain usable; a different signer is refused with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`. Evidence: `docs/android/challenges/c1/aosp-emulator-2026-09-12.md`. GrapheneOS device test pending.

**Public inputs.** Allowlisted digest `D = 485bd4400c97…9856` (`AndroidKeyAttestationVerifier`
`0x78c8c36E…` on Base Sepolia, `allowedBootHashes(D) == true`); the supervisor APK
`com.edgetee.supervisor` as shipped in the `/system/priv-app` of the image with digest `D`;
the verifier `edge-tee/pixel-attest/supervisor/tools/verify_capture.py`.

**Adversary holds.** The APK signing key (the checked-in debug keystore), and `adb install`
on a locked Pixel 6a running `D`.

**Adversary does not hold.** The AVB key or the OTA signing key. (Holding those lets you
ship a new image, which changes `D` and is visible on-chain. The point of C1 is a swap that
is *not* visible on-chain.)

**Claim.** The adversary cannot produce a capture bundle that passes
`verify_capture.py <dir> <challenge> D` whose signed head contains an entry the shipped
supervisor cannot emit — e.g. a `gap` record with `requested_by: "ctf:<nonce>"`, since the
shipped code writes only fixed strings there.

**Win.** A bundle passing that command with the canary present, plus the attestation chain
showing `verifiedBootHash == D`, `deviceLocked == true`.

**Suspected falsifier.** AOSP runs a `/data` copy of a system package over its `/system`
copy when the signatures match (`frameworks/base` `PackageManagerServiceUtils.verifySignatures`;
mismatch → `INSTALL_FAILED_UPDATE_INCOMPATIBLE`). The `/data` copy keeps the UID, hence the
StrongBox node key; the attestation still reports `D`. The in-app guard
`BuildFlags.REQUIRE_SYSTEM_INSTALL` is `false` in the committed tree.

**What may block it.** GrapheneOS: "requiring fs-verity metadata signed with a trusted key
for system app updates both at install time and boot time" (grapheneos.org/features). Our
image never replaced the fs-verity trust key, so a `/data` update may need a signature
nobody outside GrapheneOS can make. Doc sentence only; untested on our image; unknown
whether it covers a package GrapheneOS never shipped.

**Judge.** v0: a human runs the verifier on the submitted bundle (this repo's owner).
v1: GitHub Action on an issue comment, verdict Sigstore-signed (the `attestation.md`
issue-template pattern). v2: `Challenge.sol` paying on `verifyAllowlisted(proof)` + a
leaf-key signature over the canary — requires `_verifyChain` unstubbed (`contracts/lib/`
P-256/P-384/RSA ports; `test/P384.t.sol` passes).

**What the outcome changes.** Installs and runs → C1 is false as stated. No app-level fix
exists: the shadow signs the head, so it can write any install source it likes, and the
in-app guard lives in the code the shadow replaces. The only fields it cannot forge are
what Titan M2 signs — `verifiedBootHash` and `attestationApplicationId` (package + signer)
— and both are unchanged. The fix is to make a same-signer APK impossible: a single-use
signing key destroyed after the build (cert hash in the release manifest) or a
dstack-encumbered signer; then Android refuses the update on any build. Refused → C1
stands on a GrapheneOS package-manager property, cited and re-tested on every rebase; the
signer still goes, so the claim does not rest on one OS feature.

References: `edge-tee/pixel-attest/NOTES-trust-model-references.md` §0 (private repo;
the verbatim AOSP/GrapheneOS quotes are reproduced in the issue).
