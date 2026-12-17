#!/usr/bin/env bash
# Renders the store screenshots (1280x800) and promo tiles (440x280) for every language.
# Usage: bash store/harness/render.sh   (needs google-chrome)
set -euo pipefail
H="$(cd "$(dirname "$0")" && pwd)"; OUT="$H/.."
for lang in en es fr de it pt; do
  mkdir -p "$OUT/screenshots/$lang"
  n=1
  for shot in amber red green ms; do
    google-chrome --headless=new --disable-gpu --no-sandbox --allow-file-access-from-files --hide-scrollbars \
      --virtual-time-budget=1500 --window-size=1280,800 --screenshot="$OUT/screenshots/$lang/$n-$shot.png" "file://$H/shot.html#$shot-$lang" 2>/dev/null
    n=$((n + 1))
  done
  mkdir -p "$OUT/promo"
  google-chrome --headless=new --disable-gpu --no-sandbox --allow-file-access-from-files --hide-scrollbars \
    --virtual-time-budget=1000 --window-size=440,280 --screenshot="$OUT/promo/small-$lang.png" "file://$H/promo.html#$lang" 2>/dev/null
done
