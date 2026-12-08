#!/usr/bin/env bash
# Points every link at your GitHub repository and website.
#   ./scripts/set-repo.sh OWNER/REPO [SITE_URL]
# Example: ./scripts/set-repo.sh topo/postlock https://postlock.onrender.com
set -euo pipefail
repo=${1:?usage: set-repo.sh OWNER/REPO [SITE_URL]}
site=${2:-}
[[ $repo =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || { echo "OWNER/REPO looks wrong: $repo" >&2; exit 1; }
cd "$(dirname "$0")/.."
files=$(grep -rIl --exclude-dir=node_modules --exclude-dir=.git -e 'YOUR_GITHUB/postlock' -e 'https://postlock.onrender.com' . || true)
for f in $files; do
  [ "$f" = "./scripts/set-repo.sh" ] && continue
  sed -i.bak "s#YOUR_GITHUB/postlock#${repo}#g" "$f"
  if [ -n "$site" ]; then sed -i.bak "s#https://postlock.onrender.com#${site%/}#g" "$f"; fi
  rm -f "$f.bak"
  echo "updated $f"
done
