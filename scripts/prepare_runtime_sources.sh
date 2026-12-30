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

# Compare the two lockfiles and the checked-out source, including local edits.
python3 -B "$root/tests/runtime_pins.py"
