#!/usr/bin/env bash
# Run after `cargo package`: every .crate must carry the canonical LICENSE and NOTICE.
set -euo pipefail
dir=$(realpath "${1:-$(dirname "$0")/../target/package}")
cd "$(dirname "$0")/.."

# https://www.apache.org/licenses/LICENSE-2.0.txt
echo "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  LICENSE" | sha256sum -c --quiet
for text in "EarthScope libslink" "Chad Trabant"; do
  grep -q "$text" NOTICE || { echo "NOTICE lost: $text" >&2; exit 1; }
done

for manifest in crates/*/Cargo.toml; do
  name=$(basename "$(dirname "$manifest")")
  for crate in "$dir/$name"-[0-9]*.crate; do
    for file in LICENSE NOTICE; do
      tar -xzOf "$crate" "$(basename "$crate" .crate)/$file" | cmp - "$file" ||
        { echo "$crate: $file missing or differs" >&2; exit 1; }
    done
  done
done
echo "package licence files OK"
