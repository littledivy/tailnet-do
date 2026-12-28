#!/bin/sh
# Put each vendor/<name> submodule at its pinned commit, with
# patches/<name>/*.patch applied but not committed. Safe to re-run. It moves on
# by itself when the pin changes, but stops if the submodule holds commits or
# edits that didn't come from patches/.
set -eu
cd "$(dirname "$0")/.."
root=$PWD
index=$(mktemp)
trap 'rm -f "$index"' EXIT

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

# Prints the tree ID of a submodule's files, uncommitted changes included.
tree_of_files() {
  cp "$(git -C "$1" rev-parse --absolute-git-dir)/index" "$index"
  GIT_INDEX_FILE=$index git -C "$1" add -A
  GIT_INDEX_FILE=$index git -C "$1" write-tree
}

# Prints the tree ID of a submodule's HEAD plus patches, or nothing if they
# don't apply to it.
tree_of_patches() {
  sub=$1
  shift
  GIT_INDEX_FILE=$index git -C "$sub" read-tree HEAD
  if GIT_INDEX_FILE=$index git -C "$sub" apply --cached "$@" 2>/dev/null; then
    GIT_INDEX_FILE=$index git -C "$sub" write-tree
  fi
}

for dir in patches/*/; do
  sub=vendor/$(basename "$dir")
  set -- "$root/$dir"*.patch
  [ -e "$1" ] || continue
  [ -e "$sub/.git" ] || git submodule update --init --depth 1 -- "$sub"

  # From the index, not HEAD, so that a bump counts once it is staged.
  pinned=$(git rev-parse ":$sub")
  head=$(git -C "$sub" rev-parse HEAD)
  files=$(tree_of_files "$sub")

  if [ "$files" = "$(tree_of_patches "$sub" "$@")" ]; then
    if [ "$head" = "$pinned" ]; then
      echo "$sub: patches already applied"
      continue
    fi
    # Left by an earlier run, before the pin moved.
    git -C "$sub" reset -q --hard
    git submodule update --depth 1 -- "$sub"
  elif [ "$files" != "$(git -C "$sub" rev-parse 'HEAD^{tree}')" ]; then
    die "$sub has edits that aren't in $dir.
  To build it as it is: scripts/build-wasm.sh
  To drop the edits:    git submodule update --force $sub"
  elif [ "$head" != "$pinned" ]; then
    die "$sub is at $(git -C "$sub" log -1 --format='%h (%s)'), not at the pinned $(echo "$pinned" | cut -c1-9).
  To build it as it is: scripts/build-wasm.sh
  To pin this commit:   git add $sub
  To go back:           git submodule update $sub"
  fi

  git -C "$sub" reset -q --hard # nothing to lose here; refreshes the index
  git -C "$sub" apply --index --whitespace=nowarn "$@"
  echo "$sub: applied $# patch(es)"
done
