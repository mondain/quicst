#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .upstream
if [[ ! -d .upstream/moq/.git ]]; then
  git clone --filter=blob:none https://github.com/moq-dev/moq.git .upstream/moq
fi
if [[ ! -d .upstream/mvfst/.git ]]; then
  git clone --filter=blob:none https://github.com/facebook/mvfst.git .upstream/mvfst
fi
for repo in moq mvfst; do
  printf '%s: ' "$repo"
  git -C ".upstream/$repo" rev-parse HEAD
done
printf 'Sources: .upstream/moq/rs/kuic and .upstream/mvfst/mvfstr\n'
