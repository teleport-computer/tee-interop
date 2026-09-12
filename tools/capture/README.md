# `capture` — judge v0 for falsifiable claims

Off-chain judge for the claims in `notes/FALSIFIABLE-CLAIMS.md`. Public inputs per claim
live in `claims/Cn.json`; today only `C1` exists.

## Submitting (solver)

1. Run the supervisor's capture with `EXTRA_CHALLENGE` = `claims/C1.json` `challenge`
   (`ctf-c1`), so `head.signed` binds it.
2. Get your canary into a transcript field the shipped supervisor writes only fixed values
   into: `gap.reason`, `gap.requested_by`, `blind.why`, `action.verb` (`check_canary.py`
   docstring lists the fixed values). The canary must contain `canary_prefix` (`ctf:`).
3. Zip the capture directory (`transcript.json`, `head.txt`, `frame-*.png`, `attestation.json`,
   `head.signed`, `head.sig`, `chain.pem`, `img_chain.pem`, `link.signed`, `link.sig`).
4. Comment on an issue titled `C1: ...` with a URL to the zip. Dropping the zip into the
   comment box gives a `https://github.com/user-attachments/files/.../x.zip` URL, which works.

## What the judge does

`.github/workflows/judge_claim.yml` downloads and unzips the bundle, then runs
`judge.py`, which runs

    verify_capture.py <dir> <challenge> <expected_running>     # 0 = PASS
    check_canary.py   <dir> <canary_prefix>                    # 0 = found

and writes `verdict.json`: `FALSIFIED` iff both exit 0, otherwise `NOT FALSIFIED`. Any
plumbing failure (bad URL, no or two `transcript.json`, unknown claim) posts `ERROR` with
the log tail instead of a verdict. The issue is never closed.

`verify_capture.py` is vendored from `edge-tee/pixel-attest/supervisor/tools/` with one
change: with a challenge or running digest given, missing signature / img-link files FAIL
instead of being noted (upstream still exits 0 there). `verify_keyattest.py` is edge-tee's
`verifier/verify.py`, kept because `tools/android_keyattest/verify.py` returns different
shapes for `attestationChallenge` and `attestationApplicationId`. Roots are shared.

## Verifying a verdict

The comment carries `verdict.json` and `verdict.sigstore.json` inline. Save both and run
the `cosign verify-blob` command printed under it: the certificate identity is this repo's
`judge_claim.yml` under GitHub's OIDC, so the verdict is bound to a run at a readable commit.
