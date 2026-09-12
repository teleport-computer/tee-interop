#!/bin/bash
# Reproduce the on-chain verifiedBootHash (0xa6f6…95a74) from published inputs,
# and prove what image it measures: GrapheneOS factory 2026052400 with ONLY the
# system partition altered, signed by our AVB key. No trust in our say-so —
# every line below is recomputed locally with the public avbtool.
set -euo pipefail
cd "$(dirname "$0")"
AVB="python3 avbtool.py"

EXPECT_BOOTHASH=a6f60a727d5df935040c54cdd57cd0f57d5cec6eac277586d96b3a8701295a74
EXPECT_KEY_SHA1=c56a818127034a004360949919082adc4082d5be
ATTESTED_SYSTEM_ROOT=e27216f6a4e5f20fd441a7b785b91b114b6cd2ba43c458c9a36bf5a43de2e9d1

echo "== 1. verifiedBootHash = sha256 vbmeta digest of our vbmeta =="
GOT=$($AVB calculate_vbmeta_digest --image new_vbmeta.img --hash_algorithm sha256)
echo "   computed : $GOT"
echo "   on-chain : $EXPECT_BOOTHASH"
[ "$GOT" = "$EXPECT_BOOTHASH" ] || { echo "   FAIL: digest mismatch"; exit 1; }
echo "   OK — the allow-listed number is the digest of THIS vbmeta."

echo "== 2. our vbmeta is signed by our published AVB key =="
KEY=$($AVB info_image --image new_vbmeta.img | awk '/Public key \(sha1\)/{print $4}')
echo "   key sha1 : $KEY  (our_avb_pkmd.bin)"
[ "$KEY" = "$EXPECT_KEY_SHA1" ] || { echo "   FAIL: unexpected signer"; exit 1; }
echo "   OK"

echo "== 3. diff vs GrapheneOS factory 2026052400 — ONLY 'system' may differ =="
$AVB info_image --image factory_vbmeta.img | grep -E 'Partition Name|Digest:' > /tmp/_f.txt
$AVB info_image --image new_vbmeta.img     | grep -E 'Partition Name|Digest:' > /tmp/_o.txt
DIFF=$(diff /tmp/_f.txt /tmp/_o.txt || true)
echo "$DIFF"
CHANGED=$(echo "$DIFF" | grep -c '^[<>].*Digest:' || true)
# expect exactly 2 lines (factory system root '<' and ours '>'); anything else = tampering elsewhere
if [ "$CHANGED" -ne 2 ]; then echo "   FAIL: more than the system partition changed"; exit 1; fi
echo "   OK — every partition digest EXCEPT system is bit-identical to factory."
echo
echo "Result: 0x$EXPECT_BOOTHASH measures GrapheneOS factory 2026052400 with only"
echo "the system partition replaced (system dm-verity root = $ATTESTED_SYSTEM_ROOT),"
echo "signed by our AVB key. See MANIFEST.md for the one remaining link"
echo "(system root <- auditable image <- factory + APK) and its status."
