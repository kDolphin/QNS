#!/bin/bash
# Squash local commits since the last GitHub push into ONE commit, then push.
# Usage:
#   bash scripts/publish-to-github.sh "release: v0.1.1 — short summary"
#   PUBLISH_MSG="docs: ..." bash scripts/publish-to-github.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BRANCH="${PUBLISH_BRANCH:-main}"
REMOTE="${PUBLISH_REMOTE:-origin}"
UPSTREAM="${REMOTE}/${BRANCH}"
MSG="${1:-${PUBLISH_MSG:-}}"

git fetch "$REMOTE"

if ! git rev-parse "$UPSTREAM" >/dev/null 2>&1; then
    echo "error: upstream $UPSTREAM not found (first push? use git push -u origin $BRANCH)" >&2
    exit 1
fi

if [ "$(git rev-parse HEAD)" = "$(git rev-parse "$UPSTREAM")" ]; then
    echo "Nothing to publish — already in sync with $UPSTREAM."
    exit 0
fi

COUNT="$(git rev-list --count "${UPSTREAM}..HEAD")"
echo "Squashing ${COUNT} local commit(s) on top of ${UPSTREAM} into one…"

if [ -z "$MSG" ]; then
    echo "Enter commit message for this GitHub publish:"
    read -r MSG
    if [ -z "$MSG" ]; then
        echo "error: empty message" >&2
        exit 1
    fi
fi

git reset --soft "$UPSTREAM"
git commit -m "$MSG"
git push "$REMOTE" "HEAD:${BRANCH}"

echo "Published 1 squashed commit to ${UPSTREAM}"