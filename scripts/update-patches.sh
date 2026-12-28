#!/bin/sh
# Regenerate patches/<name>/ from the commits on top of the pinned commit in
# vendor/<name>. Usage: scripts/update-patches.sh [name...] (default: all)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

if [ $# -eq 0 ]; then
  for dir in patches/*/; do set -- "$@" "$(basename "$dir")"; done
fi

for name in "$@"; do
  sub=vendor/$name
  # From the index, not HEAD, so that a bump counts once it is staged.
  base=$(git rev-parse ":$sub")

  [ -z "$(git -C "$sub" status --porcelain)" ] ||
    die "$sub has uncommitted changes. Commit them there, or drop them with: git submodule update --force $sub"
  git -C "$sub" merge-base --is-ancestor "$base" HEAD 2>/dev/null ||
    die "$sub is not on top of the pinned $base. To pin a new version, check it out and git add $sub before adding commits."
  [ "$(git -C "$sub" rev-list --count "$base..HEAD")" -gt 0 ] ||
    die "$sub has no commits on top of the pinned one, so this would delete every patch. Start with: git -C $sub am $root/patches/$name/*.patch"

  git -C "$sub" format-patch -q --full-index -k --no-signature --no-stat --zero-commit \
    -o "$tmp/$name" "$base..HEAD"
  mkdir -p "patches/$name"
  rm -f "patches/$name"/*.patch
  mv "$tmp/$name"/*.patch "patches/$name/"
  ls "patches/$name"
done
