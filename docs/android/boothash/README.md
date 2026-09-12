# Is `0xa6f6…` a real image, or a number we made up?

The demo verifier accepts a Pixel attestation when its `verifiedBootHash` is on an
owner-curated allow-list. The only allow-listed entry is
`0xa6f60a72…95a74`. For the "**MRENCLAVE: measure the code, trust no signer**"
claim to mean anything, you must be able to recompute that digest from auditable
inputs — otherwise it's just a number we asserted. This directory lets you.

```bash
cd docs/android/boothash
./verify.sh            # needs python3; uses the bundled avbtool.py
```

It recomputes, locally:

1. `0xa6f6…` is the AVB vbmeta digest of `new_vbmeta.img` (the value Titan M2 signs).
2. `new_vbmeta.img` is signed by our published AVB key (`our_avb_pkmd.bin`).
3. Diffed against GrapheneOS factory `2026052400` (`factory_vbmeta.img`), **only the
   `system` partition root differs** — everything else is bit-identical to factory.

So `0xa6f6…` is *stock GrapheneOS `2026052400`, only the `system` partition
changed, our key* — verifiable without trusting us.

## What this does and does not establish

- **Does:** the signer is irrelevant (our key is published; substituting it changes
  the digest), the rest of the OS is unmodified factory GrapheneOS, and the digest
  is the measurement of that image — the parts of MRENCLAVE that the prior page
  asserted but never let you check.
- **Does not yet:** prove *which APK* lives in `system`. That needs the `system`
  image that hashtrees to the attested root, built reproducibly. See
  [`MANIFEST.md`](./MANIFEST.md) → "The one remaining link" for the exact values and
  why it's still open.

## Files

| file | what |
|---|---|
| `new_vbmeta.img` | our re-signed vbmeta (6 KB); its digest is the on-chain value |
| `factory_vbmeta.img` | GrapheneOS factory `2026052400` vbmeta, for the diff |
| `our_avb_pkmd.bin` | our AVB **public** key |
| `avbtool.py` | AVB tool 1.4.0, for `calculate_vbmeta_digest` / `info_image` |
| `verify.sh` | recomputes (1)–(3) above |
| `MANIFEST.md` | every pinned value + status of the open link |
