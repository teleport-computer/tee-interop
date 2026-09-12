#!/usr/bin/env bash
# Re-verify an Android Key Attestation chain against the live Base Sepolia
# verifier as a view call. Anyone with the proof bytes and `cast` can
# reproduce the verification — no trust in our infra needed beyond the
# Base Sepolia state of the deployed contract.
#
# Usage:
#   verify_onchain.sh <chain.pem> <challenge>
#
# Returns:
#   codeId   (bytes32) — keccak256 of the leaf cert DER
#   pubkey   (bytes)   — leaf cert DER (caller can extract SPKI)
#   challenge (bytes)  — the on-chain-derived attestation challenge

set -euo pipefail

VERIFIER="${VERIFIER:-0x82e52495773245d5246f55dbba9cc3149cf57644}"
RPC="${RPC:-https://sepolia.base.org}"

if [ $# -lt 2 ]; then
    echo "usage: $0 <chain.pem> <challenge>" >&2
    exit 1
fi

PEM="$1"
CHALLENGE="$2"

cd "$(dirname "$0")/../.."

PROOF=$(python3 tools/android_keyattest/build_proof.py "$PEM" "$CHALLENGE")

echo "Calling ${VERIFIER}.verify(...) on Base Sepolia..."
echo
cast call --rpc-url "$RPC" "$VERIFIER" \
    "verify(bytes)(bytes32,bytes,bytes)" "$PROOF"
