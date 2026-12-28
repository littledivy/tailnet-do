#!/bin/sh
# Move vendor/tailscale to a release and update what depends on it: the patches,
# go/go.mod and go/tags.txt. Stages the new commit but commits nothing.
# Usage: scripts/bump-tailscale.sh [v1.2.3] (default: the latest stable release)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
sub=vendor/tailscale

# The Tailscale features the engine needs. All others, including any that a new
# release adds, are left out to keep the wasm small.
keep=advertiseexitnode,advertiseroutes,c2n,dns,health,netstack,peerapiserver

scripts/apply-patches.sh # stops if the submodule holds work of yours

version=${1:-}
if [ -z "$version" ]; then
  # Stable releases have an even minor version.
  version=$(git -C "$sub" ls-remote --tags origin |
    sed -n 's#.*refs/tags/\(v[0-9]*\.[0-9]*[02468]\.[0-9]*\)$#\1#p' | sort -V | tail -n 1)
fi
echo "$sub: moving to $version"
git -C "$sub" fetch -q --depth 1 origin "refs/tags/$version:refs/tags/$version"
git -C "$sub" reset -q --hard
git -C "$sub" checkout -q --detach "$version"
git add "$sub"

if ! git -C "$sub" am -q -3 "$root"/patches/tailscale/*.patch; then
  cat >&2 <<END
The patches need changes for $version. Fix the conflict in $sub, then run:
  git -C $sub am --continue
  scripts/update-patches.sh tailscale
  git submodule update --force $sub
  scripts/bump-tailscale.sh $version
END
  exit 1
fi
scripts/update-patches.sh tailscale
git submodule update --force -- "$sub" >/dev/null

cd go
go mod tidy
go run tailscale.com/cmd/featuretags --min --add="$keep" >"$root/go/tags.txt.new"
mv tags.txt.new tags.txt
echo "Now on $version. Run npm run build, test, and commit."
