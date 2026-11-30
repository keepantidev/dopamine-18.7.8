#!/usr/bin/env bash
# Wait for the latest avetest.yml run to succeed, then download AVETest.ipa
# to ~/Downloads/AVETest-ipa/. Usage: bash tools/fetch_ipa.sh [timeout_sec]
set -u
REPO="keepantidev/dopamine-18.7.8"
OUT="/c/Users/keepa/Downloads/AVETest-ipa"
TIMEOUT="${1:-600}"

echo "[*] waiting for latest avetest build (timeout ${TIMEOUT}s)..."
ELAPSED=0
while [ "$ELAPSED" -lt "$TIMEOUT" ]; do
  STATUS=$(gh run list --repo "$REPO" --workflow avetest.yml --limit 1 \
    --json status,conclusion,databaseId --jq '.[0] | "\(.status) \(.conclusion) \(.databaseId)"')
  read -r st concl id <<< "$STATUS"
  echo "    run $id: $st $concl"
  if [ "$st" = "completed" ]; then
    if [ "$concl" = "success" ]; then
      rm -rf "$OUT"
      gh run download "$id" --repo "$REPO" -n AVETest-ipa -D "$OUT"
      ls -la "$OUT/"
      exit 0
    else
      echo "[!] build failed ($concl) - check: gh run view $id --log-failed"
      exit 1
    fi
  fi
  sleep 20
  ELAPSED=$((ELAPSED + 20))
done
echo "[!] timeout waiting for build"
exit 1
