# verifiedBootHash derivation — pinned values

The on-chain allow-listed digest and every input needed to check what it measures.

| field | value |
|---|---|
| **verifiedBootHash (on-chain)** | `a6f60a727d5df935040c54cdd57cd0f57d5cec6eac277586d96b3a8701295a74` |
| base OS | GrapheneOS factory **`2026052400`**, `google/bluejay/bluejay:16/BP4A.251205.006` |
| factory vbmeta digest (stock device) | `cde89fc6d52a77c1f996800ab6c097cde98d810e3cd8c8d8097be89dd6276c8f` |
| our AVB key (sha1) | `c56a818127034a004360949919082adc4082d5be` |
| our AVB key (`our_avb_pkmd.bin` sha256) | `8cc41c74f9e9c4597ae04f476047c7de40327001c92f03bc8f7a180e57c5de67` |
| rollback index | `1777939200` |
| dm-verity salt (all partitions) | `31e9460bd1d64690e5465480f14278473dc1b5ea7adc73b7518bda65e7bdc492` |
| factory `system` root | `193d263754a736d6ed6021ff792fa0e21a1e34f0480ef9d863e7b6fd9d16345d` |
| **attested `system` root** (in our vbmeta) | `e27216f6a4e5f20fd441a7b785b91b114b6cd2ba43c458c9a36bf5a43de2e9d1` |
| baked APK | `com.edgetee.attest` at `/system/priv-app/com.edgetee.attest/base.apk` |

## What `verify.sh` proves (fully reproducible here)

1. `0xa6f6…` = `calculate_vbmeta_digest(new_vbmeta.img)` — the allow-listed number is the digest of this exact vbmeta.
2. `new_vbmeta.img` is signed by **our** AVB key (sha1 above).
3. Against GrapheneOS factory `2026052400`, **exactly one** descriptor differs — the `system` dm-verity root. boot, dtbo, pvmfw, vendor_boot, product, system_ext, vendor, vendor_dlkm digests and every build prop are **bit-identical to factory**.

⇒ `0xa6f6…` provably measures *stock GrapheneOS `2026052400` with only the `system` partition replaced, signed by our key.* It is not an opaque number.

## The one remaining link (NOT yet closed)

To prove *which code* is in `system` — i.e. that the attested `system` root `e27216f6…` is exactly *factory `system` + the published `com.edgetee.attest` APK and nothing else* — a verifier needs the `system` image that hashtrees to `e27216f6…`, built reproducibly.

**Status: open, but the path is de-risked.** The pipeline that produced `e27216f6…` rebuilt the `system` image non-reproducibly (a non-deterministic APK build + unpinned inode times), and that exact image is no longer retained — the current staging image hashtrees to a *different* root (`b0ea9215…`), so it does **not** reproduce the attested digest.

Determinism has since been confirmed: debugfs injection is byte-stable given a fixed base image + fixed APK bytes + identical command order + explicitly pinned inode times, so `system` image → dm-verity root → vbmeta digest is reproducible. Closing the link therefore means: (a) a reproducible APK build (fixed zip mtimes + sorted entries + deterministic signer) → stable APK sha256; (b) deterministic injection into factory `system`; (c) re-attest the device under the frozen image and re-allow-list the resulting digest; (d) publish the image (or its build recipe) so a third party recomputes the root. Until that republish, this artifact proves (1)–(3) but not the `system`→exact-APK preimage.
