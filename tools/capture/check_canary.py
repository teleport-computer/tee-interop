#!/usr/bin/env python3
"""Look for a solver's canary in transcript fields the shipped supervisor cannot free-write.

  check_canary.py <capture-dir> <canary>      exit 0 iff found, 1 if not

Only fields that the supervisor as shipped (edge-tee pixel-attest/supervisor, Transcript.java +
CaptureService.java + CaptureCallback.java) writes FIXED values into count. A canary there means
code other than the shipped supervisor produced the signed head:

  gap.reason        "frame_budget_reached" | "projection_stopped_by_user_or_system"
  gap.requested_by  "supervisor"
  blind.why         "no_frame_available" | "no_visible_content:<N>pct_dark"
  action.verb       "start_capture"

Excluded, because the shipped code copies them from outside itself: action.by (an intent
extra from the companion), action.detail (the session id), frame.foreground / signer /
source / accessibility (package manager and settings state).
"""
import json
import os
import sys

FIXED = {"gap": ("reason", "requested_by"), "blind": ("why",), "action": ("verb",)}

d, canary = sys.argv[1], sys.argv[2]
hits = [(i, e["type"], f) for i, e in enumerate(json.load(open(os.path.join(d, "transcript.json")))["entries"])
        for f in FIXED.get(e["type"], ()) if canary in str(e[f])]
for i, t, f in hits:
    print("canary %r in entry %d %s.%s" % (canary, i, t, f))
print("canary found" if hits else "canary not found in any fixed-value field")
sys.exit(0 if hits else 1)
