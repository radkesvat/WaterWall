#!/usr/bin/env bash
# HEAD is the trusted default branch at workflow_run time. CI may have tested an earlier commit.
set -euo pipefail

sha=$1
version=$(cat "$2")
if ! git merge-base --is-ancestor "$sha" HEAD; then
    echo "The CI commit is outside the default branch history." >&2
    exit 1
fi
if [[ ! $version =~ ^[0-9]+(\.[0-9]+){0,3}$ ]]; then
    echo "Invalid CMake project version." >&2
    exit 1
fi

tag="v$version"
if git show-ref --verify --quiet "refs/tags/$tag"; then
    if [[ $(git rev-parse "refs/tags/$tag^{commit}") != "$sha" ]]; then
        echo "$tag already belongs to another commit." >&2
        exit 0
    fi
fi
echo "tag=$tag"
