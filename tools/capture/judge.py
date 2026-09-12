#!/usr/bin/env python3
"""Judge one unzipped capture bundle against a claim's public inputs.

  judge.py <unzip-root> <claims/Cn.json> <verdict.json>

Verdict is FALSIFIED iff verify_capture.py exits 0 AND the canary is present, else NOT
FALSIFIED. Any plumbing failure (no transcript, two transcripts, bad claim file) raises, so
the caller sees a nonzero exit and must report ERROR, never a verdict.
"""
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
root, claim_path, out = sys.argv[1:4]
claim = json.load(open(claim_path))

found = glob.glob(os.path.join(root, "**", "transcript.json"), recursive=True)
if len(found) != 1:
    raise SystemExit("expected exactly one transcript.json under %s, found %d" % (root, len(found)))
d = os.path.dirname(found[0])

ver = subprocess.run([sys.executable, os.path.join(HERE, "verify_capture.py"), d,
                      claim["challenge"], claim["expected_running"]],
                     capture_output=True, text=True)
can = subprocess.run([sys.executable, os.path.join(HERE, "check_canary.py"), d, claim["canary_prefix"]],
                     capture_output=True, text=True)
if can.returncode not in (0, 1):
    raise SystemExit("check_canary.py crashed:\n" + can.stderr)

verdict = {
    "claim": claim["claim"],
    "issue": os.environ.get("ISSUE"),
    "comment_id": os.environ.get("COMMENT_ID"),
    "bundle_sha256": os.environ.get("BUNDLE_SHA256"),
    "verifier_exit": ver.returncode,
    "canary_found": can.returncode == 0,
    "verdict": "FALSIFIED" if ver.returncode == 0 and can.returncode == 0 else "NOT FALSIFIED",
    "verifier_output": ver.stdout + ver.stderr,
    "canary_output": can.stdout,
}
json.dump(verdict, open(out, "w"), indent=2)
print(verdict["verifier_output"])
print(verdict["canary_output"])
print("VERDICT: %s (verifier_exit=%d canary_found=%s)"
      % (verdict["verdict"], ver.returncode, verdict["canary_found"]))
