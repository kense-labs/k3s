#!/usr/bin/env bash
# Run in a workspace with the three sibling repositories at the pinned commits.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
for project in krun knix kcli; do
    dir="$root/../$project"
    expected=$(awk -v name="$project" '$1==name {print $2}' "$root/.github/runtime/revisions")
    if [[ $(git -C "$dir" rev-parse HEAD) != "$expected" ]]; then
        echo "$project must be checked out at $expected" >&2
        exit 1
    fi
    for patch in "$root/.github/runtime/$project.patch" "$root/.github/runtime/$project"-*.patch; do
        [[ -f "$patch" ]] || continue
        if ! git -C "$dir" apply --reverse --check "$patch" 2>/dev/null; then
            git -C "$dir" apply --check "$patch"
            git -C "$dir" apply "$patch"
        fi
    done
done

# The packaged core must be the exact src tree compiled into the knix executable.
for name in krun_client knix_core; do
    expected=$(awk -v name="$name" '$1=="git" && $2==name {print $5}' "$root/k.lock")
    dir="$root/../${name%_client}"
    if [[ $(git -C "$dir" rev-parse HEAD) != "$expected" ]]; then
        echo "$name does not match k.lock" >&2
        exit 1
    fi
done
if [[ $(git -C "$root/../knix" rev-parse HEAD:src) != $(git -C "$root/../knix_core" rev-parse 'HEAD^{tree}') ]]; then
    echo "knix_core differs from the pinned knix source tree" >&2
    exit 1
fi
