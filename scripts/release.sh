#!/usr/bin/env bash
# Releases the version at the top of CHANGELOG.md, unless its tag is already
# there: the tag and the GitHub release, on the commit CI has just passed on
# main. Adding a "## [X.Y.Z] - date" section in a pull request is therefore
# what makes a release, and that section its notes.
#
#   GH_TOKEN=… GITHUB_REPOSITORY=owner/name GITHUB_SHA=… scripts/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}"

version="$(sed -n 's/^## \[\([0-9][0-9.]*\)\] - .*$/\1/p' CHANGELOG.md | head -n 1)"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "release: CHANGELOG.md names no version" >&2
  exit 1
fi
tag="v$version"

# only a clear "not found" means the tag is still to be made
if answer="$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag" 2>&1)"; then
  echo "release: $tag is already there"
  exit 0
elif [[ "$answer" != *"HTTP 404"* ]]; then
  echo "release: cannot tell whether $tag is there: $answer" >&2
  exit 1
fi

# the section's own text; GitHub's list of what was merged follows it
notes="$(awk -v head="## [$version] - " '
  index($0, "## [") == 1 { on = index($0, head) == 1; next }
  on { print }
' CHANGELOG.md)"

gh release create "$tag" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \
  --title "$tag" --notes "$notes" --generate-notes
